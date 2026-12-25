//! PreToolUse hook for AI coding agents (starting with Claude Code).
//!
//! Reads the hook JSON payload from standard input and checks text that `gh`
//! commands are about to publish to GitHub.
//!
//! Claude Code hook contract (verified against the official docs):
//! - Event and tool names (`Bash`, `PowerShell`):
//!   https://code.claude.com/docs/en/hooks#pretooluse
//!   https://code.claude.com/docs/en/hooks#pretooluse-input
//! - Common input fields (`cwd`, `hook_event_name`):
//!   https://code.claude.com/docs/en/hooks#common-input-fields
//! - Blocking with `hookSpecificOutput.permissionDecision = "deny"` and
//!   `permissionDecisionReason`, and passing warnings via `systemMessage` +
//!   `hookSpecificOutput.additionalContext` while leaving `permissionDecision`
//!   unset so normal permission prompts still apply:
//!   https://code.claude.com/docs/en/hooks#pretooluse-decision-control
//!   https://code.claude.com/docs/en/hooks#json-output

use crate::{
    config,
    git::Repo,
    report,
    scan::{self, Finding, Kind},
    shell::{self, Command, Input, Shell, Word},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    env, fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

/// Upper bound on hook stdin read so pathological input cannot exhaust memory.
const MAX_STDIN: u64 = 16 * 1024 * 1024;
/// Upper bound on files read via `--body-file`, `--notes-file`, `gist create`, or `gh api`.
const MAX_FILE: u64 = 10 * 1024 * 1024;
/// Keep messages comfortably below Claude Code's 10,000-character hook output cap.
const MAX_ITEMS_SHOWN: usize = 6;

#[derive(Deserialize)]
struct HookInput {
    #[serde(default)]
    tool_name: String,
    #[serde(default)]
    tool_input: ToolInput,
    #[serde(default)]
    cwd: Option<String>,
}

#[derive(Deserialize, Default)]
struct ToolInput {
    #[serde(default)]
    command: Option<String>,
}

#[derive(Serialize)]
struct HookResponse {
    #[serde(rename = "systemMessage", skip_serializing_if = "Option::is_none")]
    system_message: Option<String>,
    #[serde(rename = "hookSpecificOutput")]
    hook_specific_output: PreToolUseOutput,
}

#[derive(Serialize)]
struct PreToolUseOutput {
    #[serde(rename = "hookEventName")]
    hook_event_name: &'static str,
    #[serde(rename = "permissionDecision", skip_serializing_if = "Option::is_none")]
    permission_decision: Option<&'static str>,
    #[serde(
        rename = "permissionDecisionReason",
        skip_serializing_if = "Option::is_none"
    )]
    permission_decision_reason: Option<String>,
    #[serde(rename = "additionalContext", skip_serializing_if = "Option::is_none")]
    additional_context: Option<String>,
}

/// Entry point for `lastlook hook agent`.
///
/// Never blocks on crashes, bad JSON, broken config or missing files: any internal
/// failure lets the agent's tool call continue.
pub fn run() {
    let _ = std::panic::catch_unwind(|| {
        if let Some(output) = check_stdin() {
            println!("{output}");
        }
    });
}

fn check_stdin() -> Option<String> {
    let mut raw = Vec::new();
    io::stdin().take(MAX_STDIN).read_to_end(&mut raw).ok()?;
    if raw.is_empty() {
        return None;
    }
    let input: HookInput = serde_json::from_slice(&raw).ok()?;
    let shell = match input.tool_name.as_str() {
        "Bash" => Shell::Bash,
        "PowerShell" => Shell::PowerShell,
        _ => return None,
    };
    let command = input.tool_input.command.as_deref()?;
    if command.trim().is_empty() {
        return None;
    }

    // Fast path: parse the command line before touching disk, Git or settings.
    let commands = shell::parse(shell, command);
    let base_cwd = input
        .cwd
        .as_deref()
        .filter(|c| !c.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));

    let targets = extract_gh_targets(shell, &commands, &base_cwd);
    if targets.is_empty() {
        return None;
    }

    let personal = match config::personal() {
        Ok(personal) => personal,
        Err(_) => {
            return Some(notice_json(
                "LastLook did not check this gh command because its settings file could not be read.",
            ));
        }
    };

    let mut blocking: Vec<Finding> = Vec::new();
    let mut warnings: Vec<Finding> = Vec::new();
    let mut unchecked: Vec<String> = Vec::new();

    for target in targets {
        unchecked.extend(target.unchecked);
        if target.texts.is_empty() {
            continue;
        }
        let policy = target_policy(&personal, target.cwd.as_deref(), target.repo.as_deref());
        for text_item in target.texts {
            let Ok(report) = scan::text(&text_item.text, &policy, &personal) else {
                unchecked.push(format!("{} could not be scanned", text_item.label));
                continue;
            };
            let single_line = !text_item.text.contains('\n');
            for mut finding in report.findings {
                finding.place = if single_line {
                    text_item.label.clone()
                } else {
                    format!("{} {}", text_item.label, finding.place)
                };
                if finding.blocks {
                    blocking.push(finding);
                } else {
                    warnings.push(finding);
                }
            }
        }
    }

    if !blocking.is_empty() {
        return Some(deny_json(&format_deny(&blocking, &warnings)));
    }
    if !warnings.is_empty() || !unchecked.is_empty() {
        return Some(notice_json(&format_notice(&warnings, &unchecked)));
    }
    None
}

fn target_policy(
    personal: &config::Personal,
    cwd: Option<&Path>,
    repo_flag: Option<&str>,
) -> scan::Policy {
    let dir = cwd.unwrap_or_else(|| Path::new("."));
    let local_repo = Repo::at(dir);
    let local_origin = local_repo.ask(&["remote", "get-url", "origin"]);

    let (project, url) = if let Some(explicit) = repo_flag {
        let url = normalize_repo_url(explicit);
        let same_as_local = local_origin
            .as_deref()
            .is_some_and(|o| o.to_lowercase().contains(&explicit.to_lowercase()));
        let project = if same_as_local {
            local_repo
                .top()
                .ok()
                .and_then(|top| config::project(&top).ok())
                .unwrap_or_default()
        } else {
            config::Project::default()
        };
        (project, Some(url))
    } else {
        let project = local_repo
            .top()
            .ok()
            .and_then(|top| config::project(&top).ok())
            .unwrap_or_default();
        (project, local_origin)
    };
    scan::policy(personal, &project, url.as_deref())
}

fn normalize_repo_url(repo: &str) -> String {
    if repo.contains("://") {
        repo.to_string()
    } else if repo.matches('/').count() == 1 {
        format!("https://github.com/{repo}")
    } else {
        format!("https://{repo}")
    }
}

fn deny_json(reason: &str) -> String {
    serde_json::to_string(&HookResponse {
        system_message: None,
        hook_specific_output: PreToolUseOutput {
            hook_event_name: "PreToolUse",
            permission_decision: Some("deny"),
            permission_decision_reason: Some(reason.to_string()),
            additional_context: None,
        },
    })
    .unwrap_or_default()
}

fn notice_json(message: &str) -> String {
    serde_json::to_string(&HookResponse {
        system_message: Some(message.to_string()),
        hook_specific_output: PreToolUseOutput {
            hook_event_name: "PreToolUse",
            permission_decision: None,
            permission_decision_reason: None,
            additional_context: Some(message.to_string()),
        },
    })
    .unwrap_or_default()
}

fn format_deny(blocking: &[Finding], warnings: &[Finding]) -> String {
    let mut lines = vec![format!(
        "LastLook blocked this gh command before it could publish ({}):",
        report::count(blocking.len(), "problem")
    )];
    for finding in blocking.iter().take(MAX_ITEMS_SHOWN) {
        lines.push(format!(
            "- {} (in {}): {}",
            report::clean(&finding.what),
            report::clean(&finding.place),
            fix_hint(finding.kind)
        ));
    }
    if blocking.len() > MAX_ITEMS_SHOWN {
        lines.push(format!(
            "- ... and {} more.",
            blocking.len() - MAX_ITEMS_SHOWN
        ));
    }
    if !warnings.is_empty() {
        lines.push(format!(
            "Also {} (warning only): {}",
            report::count(warnings.len(), "warning"),
            summarize_findings(warnings)
        ));
    }
    lines.push("Fix the text and run the command again.".into());
    lines.join("\n")
}

fn format_notice(warnings: &[Finding], unchecked: &[String]) -> String {
    let mut parts = Vec::new();
    if !warnings.is_empty() {
        parts.push(format!(
            "LastLook warning on gh command (allowed through): {}.",
            summarize_findings(warnings)
        ));
    }
    if !unchecked.is_empty() {
        let shown: Vec<_> = unchecked
            .iter()
            .take(MAX_ITEMS_SHOWN)
            .map(|u| report::clean(u))
            .collect();
        parts.push(format!(
            "LastLook did not check all text in this gh command: {}.",
            shown.join("; ")
        ));
    }
    parts.join(" ")
}

fn summarize_findings(findings: &[Finding]) -> String {
    let mut items: Vec<String> = findings
        .iter()
        .take(MAX_ITEMS_SHOWN)
        .map(|f| {
            format!(
                "{} (in {})",
                report::clean(&f.what),
                report::clean(&f.place)
            )
        })
        .collect();
    if findings.len() > MAX_ITEMS_SHOWN {
        items.push(format!("and {} more", findings.len() - MAX_ITEMS_SHOWN));
    }
    items.join(", ")
}

fn fix_hint(kind: Kind) -> &'static str {
    match kind {
        Kind::Credit => {
            "remove the AI credit, unless this project asks for AI help to be credited."
        }
        Kind::Path => "use an example name instead, such as C:\\Users\\you.",
        Kind::Email => "use an address you do not mind sharing, or you@example.com in an example.",
        _ => "remove this private detail before publishing.",
    }
}

// ---------------------------------------------------------------------------
// Extracting publishable text from `gh` commands
// ---------------------------------------------------------------------------

struct TextItem {
    label: String,
    text: String,
}

struct GhTarget {
    cwd: Option<PathBuf>,
    repo: Option<String>,
    texts: Vec<TextItem>,
    unchecked: Vec<String>,
}

#[derive(Clone, Copy)]
enum GhAction {
    /// `pr create/edit`, `issue create/edit`
    TitleAndBody,
    /// `pr comment/review`, `issue comment`
    BodyOnly,
    /// `pr merge`
    Merge,
    /// `release create/edit`
    Release,
    /// `gist create` / `gist new`
    GistCreate,
    /// `api` (only when sending a body)
    Api,
}

fn extract_gh_targets(shell: Shell, commands: &[Command], base_cwd: &Path) -> Vec<GhTarget> {
    let mut cwd: Option<PathBuf> = Some(base_cwd.to_path_buf());
    let mut targets = Vec::new();

    for cmd in commands {
        if cmd.words.is_empty() {
            continue;
        }
        if update_cwd(shell, &cmd.words, &mut cwd) {
            continue;
        }
        if let Some(target) = inspect_gh_command(shell, cmd, cwd.as_deref()) {
            targets.push(target);
        }
    }
    targets
}

fn update_cwd(shell: Shell, words: &[Word], cwd: &mut Option<PathBuf>) -> bool {
    let first = &words[0];
    if first.is_dynamic() {
        return false;
    }
    let is_cd = match shell {
        Shell::Bash => first.text == "cd",
        Shell::PowerShell => {
            first.text.eq_ignore_ascii_case("cd")
                || first.text.eq_ignore_ascii_case("Set-Location")
                || first.text.eq_ignore_ascii_case("sl")
        }
    };
    if !is_cd {
        return false;
    }
    let Some(arg) = words.get(1) else {
        *cwd = None;
        return true;
    };
    if arg.is_dynamic() || arg.text == "-" || arg.text.starts_with('~') {
        *cwd = None;
        return true;
    }
    // Skip flags like `cd -P dir` or `Set-Location -Path dir`.
    let path_word = if arg.text.starts_with('-') {
        words.get(2)
    } else {
        Some(arg)
    };
    match path_word {
        Some(w) if !w.is_dynamic() && !w.text.starts_with('~') && w.text != "-" => {
            if let Some(current) = cwd.as_ref() {
                *cwd = Some(current.join(&w.text));
            }
        }
        _ => *cwd = None,
    }
    true
}

fn inspect_gh_command(shell: Shell, cmd: &Command, cwd: Option<&Path>) -> Option<GhTarget> {
    let start = find_gh_index(shell, &cmd.words)?;
    let args = &cmd.words[start + 1..];
    if args.is_empty() {
        return None;
    }

    // `--help` or `-h` never publishes anything.
    if args
        .iter()
        .any(|w| !w.is_dynamic() && matches!(w.text.as_str(), "--help" | "-h"))
    {
        return None;
    }

    let first = &args[0];
    if first.is_dynamic() {
        return None;
    }

    let (action, rest) = if first.text == "api" {
        (GhAction::Api, &args[1..])
    } else {
        let second = args.get(1)?;
        if second.is_dynamic() {
            return None;
        }
        let action = match (first.text.as_str(), second.text.as_str()) {
            ("pr", "create" | "edit") | ("issue", "create" | "edit") => GhAction::TitleAndBody,
            ("pr", "comment" | "review") | ("issue", "comment") => GhAction::BodyOnly,
            ("pr", "merge") => GhAction::Merge,
            ("release", "create" | "edit") => GhAction::Release,
            ("gist", "create" | "new") => GhAction::GistCreate,
            _ => return None,
        };
        (action, &args[2..])
    };

    let mut target = GhTarget {
        cwd: cwd.map(Path::to_path_buf),
        repo: None,
        texts: Vec::new(),
        unchecked: Vec::new(),
    };

    match action {
        GhAction::Api => {
            if !extract_api(rest, cmd.stdin.as_ref(), cwd, &mut target) {
                return None;
            }
        }
        GhAction::GistCreate => {
            extract_gist(rest, cmd.stdin.as_ref(), cwd, &mut target);
        }
        GhAction::TitleAndBody | GhAction::BodyOnly | GhAction::Merge | GhAction::Release => {
            extract_standard_flags(action, rest, cmd.stdin.as_ref(), cwd, &mut target);
        }
    }

    Some(target)
}

fn find_gh_index(shell: Shell, words: &[Word]) -> Option<usize> {
    let mut i = 0;
    while i < words.len() {
        let w = &words[i];
        if w.is_dynamic() {
            return None;
        }
        if shell == Shell::Bash && is_env_assignment(&w.text) {
            i += 1;
            continue;
        }
        if shell == Shell::Bash
            && matches!(
                w.text.as_str(),
                "env" | "command" | "exec" | "nohup" | "time"
            )
        {
            i += 1;
            while i < words.len()
                && !words[i].is_dynamic()
                && (words[i].text.starts_with('-') || is_env_assignment(&words[i].text))
            {
                i += 1;
            }
            continue;
        }
        return is_gh_program(&w.text).then_some(i);
    }
    None
}

fn is_env_assignment(text: &str) -> bool {
    let Some((name, _)) = text.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name
            .bytes()
            .enumerate()
            .all(|(idx, b)| b == b'_' || (idx > 0 && b.is_ascii_digit()) || b.is_ascii_alphabetic())
}

fn is_gh_program(text: &str) -> bool {
    let base = text.rsplit(['/', '\\']).next().unwrap_or(text);
    base.eq_ignore_ascii_case("gh") || base.eq_ignore_ascii_case("gh.exe")
}

struct FlagValue<'a> {
    text: &'a str,
    dynamic: bool,
}

/// Splits `--flag=value` or `--flag value` (or short `-fvalue` / `-f=value` / `-f value`).
fn take_flag_value<'a>(
    args: &'a [Word],
    idx: &mut usize,
    long: &[&str],
    short: Option<char>,
) -> Option<(String, Option<FlagValue<'a>>)> {
    let w = &args[*idx];
    // Long flags
    for &name in long {
        if !w.is_dynamic() && w.text == name {
            *idx += 1;
            let val = args.get(*idx).map(|next| {
                *idx += 1;
                FlagValue {
                    text: &next.text,
                    dynamic: next.is_dynamic(),
                }
            });
            return Some((name.to_string(), val));
        }
        let prefix = format!("{name}=");
        if w.text.starts_with(&prefix) && !w.is_dynamic_at_or_before(name.len()) {
            let val = &w.text[prefix.len()..];
            let dynamic = w.is_dynamic();
            *idx += 1;
            return Some((name.to_string(), Some(FlagValue { text: val, dynamic })));
        }
    }
    // Short flag
    if let Some(ch) = short {
        let mut short_buf = [0u8; 2];
        short_buf[0] = b'-';
        short_buf[1] = ch as u8;
        let short_str = std::str::from_utf8(&short_buf).unwrap();
        if !w.is_dynamic() && w.text == short_str {
            *idx += 1;
            let val = args.get(*idx).map(|next| {
                *idx += 1;
                FlagValue {
                    text: &next.text,
                    dynamic: next.is_dynamic(),
                }
            });
            return Some((short_str.to_string(), val));
        }
        if w.text.starts_with(short_str) && w.text.len() > 2 && !w.is_dynamic_at_or_before(1) {
            let rest = &w.text[2..];
            let val = rest.strip_prefix('=').unwrap_or(rest);
            let dynamic = w.is_dynamic();
            *idx += 1;
            return Some((
                short_str.to_string(),
                Some(FlagValue { text: val, dynamic }),
            ));
        }
    }
    None
}

fn push_inline_value(flag: &str, val: Option<FlagValue<'_>>, target: &mut GhTarget) {
    let Some(val) = val else {
        target
            .unchecked
            .push(format!("{flag} had no readable argument"));
        return;
    };
    if !val.text.is_empty() {
        target.texts.push(TextItem {
            label: flag.to_string(),
            text: val.text.to_string(),
        });
    }
    if val.dynamic {
        target.unchecked.push(format!(
            "{flag} uses a shell variable or command substitution, which LastLook does not expand"
        ));
    }
}

fn push_file_value(
    flag: &str,
    val: Option<FlagValue<'_>>,
    stdin: Option<&Input>,
    cwd: Option<&Path>,
    json_mode: bool,
    target: &mut GhTarget,
) {
    let Some(val) = val else {
        target
            .unchecked
            .push(format!("{flag} had no readable file path"));
        return;
    };
    if val.dynamic {
        target.unchecked.push(format!(
            "{flag} path uses a shell variable or command substitution, which LastLook does not expand"
        ));
        return;
    }
    if val.text == "-" {
        push_stdin(flag, stdin, cwd, json_mode, target);
    } else {
        read_and_push_file(flag, val.text, cwd, json_mode, target);
    }
}

fn push_stdin(
    flag: &str,
    stdin: Option<&Input>,
    cwd: Option<&Path>,
    json_mode: bool,
    target: &mut GhTarget,
) {
    match stdin {
        Some(Input::Text {
            text,
            dynamic,
            label,
        }) => {
            if !text.is_empty() {
                let text = if json_mode {
                    extract_json_strings(text).unwrap_or_else(|| text.clone())
                } else {
                    text.clone()
                };
                target.texts.push(TextItem {
                    label: (*label).to_string(),
                    text,
                });
            }
            if *dynamic {
                target.unchecked.push(format!(
                    "{label} uses shell expansion, which LastLook does not evaluate"
                ));
            }
        }
        Some(Input::File { path, dynamic }) => {
            if *dynamic {
                target.unchecked.push(format!(
                    "redirected input for {flag} uses a shell variable, which LastLook does not expand"
                ));
            } else {
                read_and_push_file(flag, path, cwd, json_mode, target);
            }
        }
        Some(Input::PipeCommand) => {
            target.unchecked.push(format!(
                "{flag} reads piped output from another command, which LastLook does not run"
            ));
        }
        None => {
            target.unchecked.push(format!(
                "{flag} reads from standard input, which was not inline in the command"
            ));
        }
    }
}

fn read_and_push_file(
    flag: &str,
    raw_path: &str,
    cwd: Option<&Path>,
    json_mode: bool,
    target: &mut GhTarget,
) {
    let path = Path::new(raw_path);
    let full = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let Some(base) = cwd else {
            target.unchecked.push(format!(
                "{flag} {raw_path} could not be located after a dynamic directory change"
            ));
            return;
        };
        base.join(path)
    };
    let Ok(meta) = fs::metadata(&full) else {
        target
            .unchecked
            .push(format!("{flag} {raw_path} could not be read"));
        return;
    };
    if !meta.is_file() {
        target
            .unchecked
            .push(format!("{flag} {raw_path} is not a regular file"));
        return;
    }
    if meta.len() > MAX_FILE {
        target
            .unchecked
            .push(format!("{flag} {raw_path} is over 10 MB and was skipped"));
        return;
    }
    let Ok(bytes) = fs::read(&full) else {
        target
            .unchecked
            .push(format!("{flag} {raw_path} could not be read"));
        return;
    };
    let Some(decoded) = scan::decode(&bytes) else {
        target
            .unchecked
            .push(format!("{flag} {raw_path} is not plain text"));
        return;
    };
    let text = if json_mode {
        extract_json_strings(&decoded).unwrap_or(decoded)
    } else {
        decoded
    };
    target.texts.push(TextItem {
        label: raw_path.to_string(),
        text,
    });
}

fn extract_json_strings(raw: &str) -> Option<String> {
    let value: Value = serde_json::from_str(raw).ok()?;
    let mut parts = Vec::new();
    let mut stack = vec![&value];
    while let Some(node) = stack.pop() {
        match node {
            Value::String(s) => parts.push(s.as_str()),
            Value::Array(items) => {
                for item in items.iter().rev() {
                    stack.push(item);
                }
            }
            Value::Object(map) => {
                for v in map.values().rev() {
                    stack.push(v);
                }
            }
            _ => {}
        }
    }
    Some(parts.join("\n"))
}

fn extract_standard_flags(
    action: GhAction,
    args: &[Word],
    stdin: Option<&Input>,
    cwd: Option<&Path>,
    target: &mut GhTarget,
) {
    let mut i = 0;
    while i < args.len() {
        if !args[i].is_dynamic() && args[i].text == "--" {
            break;
        }
        if let Some((_, val)) = take_flag_value(args, &mut i, &["--repo"], Some('R')) {
            if let Some(v) = val
                && !v.dynamic
                && !v.text.is_empty()
            {
                target.repo = Some(v.text.to_string());
            }
            continue;
        }
        match action {
            GhAction::TitleAndBody => {
                if let Some((flag, val)) = take_flag_value(args, &mut i, &["--title"], Some('t')) {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if let Some((flag, val)) = take_flag_value(args, &mut i, &["--body"], Some('b')) {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--body-file"], Some('F'))
                {
                    push_file_value(&flag, val, stdin, cwd, false, target);
                    continue;
                }
            }
            GhAction::BodyOnly => {
                if let Some((flag, val)) = take_flag_value(args, &mut i, &["--body"], Some('b')) {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--body-file"], Some('F'))
                {
                    push_file_value(&flag, val, stdin, cwd, false, target);
                    continue;
                }
            }
            GhAction::Merge => {
                if let Some((flag, val)) = take_flag_value(args, &mut i, &["--subject"], Some('t'))
                {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if let Some((flag, val)) = take_flag_value(args, &mut i, &["--body"], Some('b')) {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--body-file"], Some('F'))
                {
                    push_file_value(&flag, val, stdin, cwd, false, target);
                    continue;
                }
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--author-email"], Some('A'))
                {
                    push_inline_value(&flag, val, target);
                    continue;
                }
            }
            GhAction::Release => {
                if let Some((flag, val)) = take_flag_value(args, &mut i, &["--title"], Some('t')) {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if let Some((flag, val)) = take_flag_value(args, &mut i, &["--notes"], Some('n')) {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--notes-file"], Some('F'))
                {
                    push_file_value(&flag, val, stdin, cwd, false, target);
                    continue;
                }
            }
            GhAction::GistCreate | GhAction::Api => unreachable!(),
        }

        if args[i].is_dynamic() {
            target.unchecked.push(
                "an argument uses a shell variable or command substitution, which LastLook does not expand"
                    .into(),
            );
        }
        i += 1;
    }
}

fn extract_gist(args: &[Word], stdin: Option<&Input>, cwd: Option<&Path>, target: &mut GhTarget) {
    let mut i = 0;
    let mut end_of_flags = false;
    let mut files = Vec::new();
    while i < args.len() {
        if !end_of_flags {
            if !args[i].is_dynamic() && args[i].text == "--" {
                end_of_flags = true;
                i += 1;
                continue;
            }
            if let Some((flag, val)) = take_flag_value(args, &mut i, &["--desc"], Some('d')) {
                push_inline_value(&flag, val, target);
                continue;
            }
            if let Some((_, _)) = take_flag_value(args, &mut i, &["--filename"], Some('f')) {
                continue;
            }
            if !args[i].is_dynamic()
                && (matches!(args[i].text.as_str(), "-p" | "--public" | "-w" | "--web")
                    || args[i].text.starts_with("--public=")
                    || args[i].text.starts_with("--web="))
            {
                i += 1;
                continue;
            }
        }
        files.push(&args[i]);
        i += 1;
    }

    if files.is_empty() {
        if stdin.is_some() {
            push_stdin("gist input", stdin, cwd, false, target);
        }
        return;
    }
    for file in files {
        if file.is_dynamic() {
            target.unchecked.push(
                "a gist file argument uses shell expansion, which LastLook does not evaluate"
                    .into(),
            );
        } else if file.text == "-" {
            push_stdin("gist input", stdin, cwd, false, target);
        } else if !file.quoted && file.text.contains(['*', '?', '[']) {
            target
                .unchecked
                .push(format!("gist file pattern {} was not expanded", file.text));
        } else {
            read_and_push_file("gist file", &file.text, cwd, false, target);
        }
    }
}

/// Returns true only when `gh api` sends a request body.
fn extract_api(
    args: &[Word],
    stdin: Option<&Input>,
    cwd: Option<&Path>,
    target: &mut GhTarget,
) -> bool {
    let mut method: Option<String> = None;
    let mut has_input = false;
    let mut fields: Vec<(String, bool, Option<FlagValue<'_>>)> = Vec::new(); // (flag, typed_F, val)
    let mut input_files: Vec<(String, Option<FlagValue<'_>>)> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        if !args[i].is_dynamic() && args[i].text == "--" {
            break;
        }
        if let Some((_, val)) = take_flag_value(args, &mut i, &["--method"], Some('X')) {
            if let Some(v) = val
                && !v.dynamic
            {
                method = Some(v.text.to_string());
            }
            continue;
        }
        if let Some((flag, val)) = take_flag_value(args, &mut i, &["--raw-field"], Some('f')) {
            fields.push((flag, false, val));
            continue;
        }
        if let Some((flag, val)) = take_flag_value(args, &mut i, &["--field"], Some('F')) {
            fields.push((flag, true, val));
            continue;
        }
        if let Some((flag, val)) = take_flag_value(args, &mut i, &["--input"], None) {
            has_input = true;
            input_files.push((flag, val));
            continue;
        }
        // Extract `repos/owner/repo/...` endpoint as a hint for AI credit policy.
        if target.repo.is_none()
            && !args[i].is_dynamic()
            && !args[i].text.starts_with('-')
            && let Some(rest) = args[i].text.trim_start_matches('/').strip_prefix("repos/")
        {
            let mut parts = rest.split('/');
            if let (Some(owner), Some(repo)) = (parts.next(), parts.next())
                && !owner.is_empty()
                && !repo.is_empty()
                && !owner.starts_with('{')
            {
                target.repo = Some(format!("{owner}/{repo}"));
            }
        }
        i += 1;
    }

    if !has_input && fields.is_empty() {
        return false;
    }
    if !has_input
        && method
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("GET") || m.eq_ignore_ascii_case("HEAD"))
    {
        return false;
    }

    for (flag, val) in input_files {
        push_file_value(&flag, val, stdin, cwd, true, target);
    }

    for (flag, is_typed, val) in fields {
        let Some(val) = val else {
            target
                .unchecked
                .push(format!("{flag} had no readable argument"));
            continue;
        };
        let (label, value_text) = match val.text.split_once('=') {
            Some((k, v)) if !k.is_empty() => (format!("{flag} {k}"), v),
            _ => (flag.clone(), val.text),
        };
        if is_typed && let Some(at_path) = value_text.strip_prefix('@') {
            if val.dynamic {
                target.unchecked.push(format!(
                    "{label} uses a shell variable or command substitution, which LastLook does not expand"
                ));
            } else if at_path == "-" {
                push_stdin(&label, stdin, cwd, false, target);
            } else {
                read_and_push_file(&label, at_path, cwd, false, target);
            }
            continue;
        }
        if !value_text.is_empty() {
            target.texts.push(TextItem {
                label: label.clone(),
                text: value_text.to_string(),
            });
        }
        if val.dynamic {
            target.unchecked.push(format!(
                "{label} uses a shell variable or command substitution, which LastLook does not expand"
            ));
        }
    }

    true
}
