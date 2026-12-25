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
    email::{self, Listed},
    files::Weight,
    git::Repo,
    report,
    scan::{self, Finding, Kind},
    shell::{self, Command, Input, Shell, Word},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashMap,
    env, fs,
    io::{self, Read},
    path::{Component, Path, PathBuf},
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
/// failure lets the agent's tool call continue, prints nothing to stderr, and emits
/// a "not checked" notice if the command mentions `gh`.
pub fn run() {
    // Silence the default panic printer so caught panics never leak to stderr.
    std::panic::set_hook(Box::new(|_| {}));

    let mut raw = Vec::new();
    if io::stdin().take(MAX_STDIN).read_to_end(&mut raw).is_err() || raw.is_empty() {
        return;
    }

    match std::panic::catch_unwind(|| check_raw(&raw)) {
        Ok(Some(output)) => println!("{output}"),
        Ok(None) => {}
        Err(_) => {
            if let Some(output) = panic_fallback(&raw) {
                println!("{output}");
            }
        }
    }
}

fn panic_fallback(raw: &[u8]) -> Option<String> {
    let input: HookInput = serde_json::from_slice(raw).ok()?;
    if !matches!(input.tool_name.as_str(), "Bash" | "PowerShell") {
        return None;
    }
    let command = input.tool_input.command.as_deref()?;
    contains_gh_token(command)
        .then(|| notice_json("LastLook hit an internal error and did not check this gh command."))
}

fn contains_gh_token(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i].eq_ignore_ascii_case(&b'g') && bytes[i + 1].eq_ignore_ascii_case(&b'h') {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let after = bytes.get(i + 2).copied();
            let after_ok = match after {
                None => true,
                Some(b) if !b.is_ascii_alphanumeric() => true,
                _ => false,
            };
            if before_ok && after_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn check_raw(raw: &[u8]) -> Option<String> {
    let input: HookInput = serde_json::from_slice(raw).ok()?;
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
    let emails = Listed::new(&personal).ok();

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
            let Ok(mut report) = scan::text(&text_item.text, &policy, &personal) else {
                unchecked.push(format!("{} could not be scanned", text_item.label));
                continue;
            };
            // Personal emails are checked here (matching file pushes) rather than in
            // `scan::text`, so `commit-msg` is never stricter than `pre-push`.
            if let Some(emails) = &emails {
                for (number, line) in (1..).zip(text_item.text.lines()) {
                    if emails.find(line.as_bytes()) {
                        report.findings.push(Finding {
                            kind: Kind::Email,
                            blocks: emails.weight == Weight::Stops,
                            commit: String::new(),
                            place: format!("line {number}"),
                            what: email::FOUND.into(),
                            id: String::new(),
                        });
                    }
                }
            }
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
// Path normalization & in-command written file tracking
// ---------------------------------------------------------------------------

enum WrittenFile {
    Known { text: String, dynamic: bool },
    Unknown { reason: String },
}

/// Maps Git Bash drive paths (`/c/foo` -> `C:\foo`) on Windows. Leaves `/tmp/...`
/// untouched so it falls through to an honest "not checked" notice if absent.
fn translate_shell_path(shell: Shell, raw: &str) -> PathBuf {
    #[cfg(windows)]
    if shell == Shell::Bash {
        let bytes = raw.as_bytes();
        if bytes.len() >= 2
            && bytes[0] == b'/'
            && bytes[1].is_ascii_alphabetic()
            && (bytes.len() == 2 || bytes[2] == b'/')
        {
            let drive = (bytes[1] as char).to_ascii_uppercase();
            let rest = if bytes.len() > 3 {
                raw[3..].replace('/', "\\")
            } else {
                String::new()
            };
            return PathBuf::from(format!("{drive}:\\{rest}"));
        }
    }
    let _ = shell;
    PathBuf::from(raw)
}

fn resolve_path(shell: Shell, raw: &str, cwd: Option<&Path>) -> Option<PathBuf> {
    let path = translate_shell_path(shell, raw);
    if path.is_absolute() {
        Some(clean_path(&path))
    } else {
        cwd.map(|base| clean_path(&base.join(path)))
    }
}

fn clean_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn path_key(path: &Path) -> String {
    let raw = clean_path(path).to_string_lossy().replace('\\', "/");
    if cfg!(windows) {
        raw.to_lowercase()
    } else {
        raw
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
    /// `pr create/new/edit/revert`, `issue create/new/edit`
    TitleAndBody,
    /// `pr comment/review`, `issue comment`
    BodyOnly,
    /// `pr merge`
    Merge,
    /// `pr close/reopen`, `issue close/reopen`
    CommentFlag,
    /// `release create/new/edit`
    Release,
    /// `gist create/new`
    GistCreate,
    /// `gist edit`
    GistEdit,
    /// `repo create/new/edit`
    RepoDesc,
    /// `api` (only when sending a body)
    Api,
}

impl GhAction {
    /// Known boolean short flags for Go `pflag` combined short-flag clusters (e.g. `-db`).
    fn bool_short_flags(self) -> &'static [char] {
        match self {
            GhAction::TitleAndBody => &['d', 'f', 'w', 'e'],
            GhAction::BodyOnly => &['a', 'c', 'r', 'e', 'w'],
            GhAction::Merge => &['d', 'm', 'r', 's'],
            GhAction::CommentFlag => &['d'],
            GhAction::Release => &['d', 'p'],
            GhAction::GistCreate => &['p', 'w'],
            GhAction::GistEdit => &[],
            GhAction::RepoDesc => &['c'],
            GhAction::Api => &['i', 'S'],
        }
    }
}

struct WalkState {
    shell: Shell,
    cwd: Option<PathBuf>,
    written: HashMap<String, WrittenFile>,
}

fn extract_gh_targets(shell: Shell, commands: &[Command], base_cwd: &Path) -> Vec<GhTarget> {
    let mut state = WalkState {
        shell,
        cwd: Some(clean_path(base_cwd)),
        written: HashMap::new(),
    };
    let mut targets = Vec::new();
    walk_commands(commands, &mut state, &mut targets, 0);
    targets
}

fn walk_commands(
    commands: &[Command],
    state: &mut WalkState,
    targets: &mut Vec<GhTarget>,
    eval_depth: u8,
) {
    for cmd in commands {
        if cmd.words.is_empty() {
            continue;
        }
        if update_cwd(state.shell, &cmd.words, &mut state.cwd) {
            continue;
        }
        record_written_file(cmd, state);
        if let Some(target) = inspect_gh_command(cmd, state) {
            targets.push(target);
            continue;
        }
        // Inspect shell wrappers like `bash -c 'gh ...'`, `pwsh -Command 'gh ...'`, `eval 'gh ...'`.
        if eval_depth < 4
            && let Some((inner_shell, script)) = extract_eval_script(state.shell, &cmd.words)
        {
            match script {
                EvalScript::Static(code) => {
                    let sub_cmds = shell::parse(inner_shell, &code);
                    let prev_shell = state.shell;
                    state.shell = inner_shell;
                    walk_commands(&sub_cmds, state, targets, eval_depth + 1);
                    state.shell = prev_shell;
                }
                EvalScript::Dynamic(raw) => {
                    if contains_gh_token(&raw) {
                        targets.push(GhTarget {
                            cwd: state.cwd.clone(),
                            repo: None,
                            texts: Vec::new(),
                            unchecked: vec![
                                "a shell wrapper command uses dynamic text that mentions gh, which LastLook does not expand"
                                    .into(),
                            ],
                        });
                    }
                }
            }
        }
    }
}

enum EvalScript {
    Static(String),
    Dynamic(String),
}

fn extract_eval_script(shell: Shell, words: &[Word]) -> Option<(Shell, EvalScript)> {
    let idx = skip_command_prefixes(shell, words)?;
    let w = words.get(idx)?;
    if w.is_dynamic() {
        return None;
    }
    let base = w.text.rsplit(['/', '\\']).next().unwrap_or(&w.text);
    if base == "eval" {
        let rest = &words[idx + 1..];
        if rest.is_empty() {
            return None;
        }
        let joined = rest
            .iter()
            .map(|w| w.text.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        return Some((
            shell,
            if rest.iter().any(Word::is_dynamic) {
                EvalScript::Dynamic(joined)
            } else {
                EvalScript::Static(joined)
            },
        ));
    }
    let inner_shell = if matches!(base, "sh" | "bash" | "zsh" | "dash")
        || base.eq_ignore_ascii_case("bash.exe")
        || base.eq_ignore_ascii_case("sh.exe")
    {
        Shell::Bash
    } else if base.eq_ignore_ascii_case("pwsh")
        || base.eq_ignore_ascii_case("pwsh.exe")
        || base.eq_ignore_ascii_case("powershell")
        || base.eq_ignore_ascii_case("powershell.exe")
    {
        Shell::PowerShell
    } else {
        return None;
    };

    let mut i = idx + 1;
    while i < words.len() {
        let arg = &words[i];
        if arg.is_dynamic() {
            return None;
        }
        let is_cmd_flag = match inner_shell {
            Shell::Bash => {
                arg.text == "-c"
                    || (arg.text.starts_with('-')
                        && arg.text.ends_with('c')
                        && !arg.text.starts_with("--"))
            }
            Shell::PowerShell => {
                arg.text.eq_ignore_ascii_case("-c") || arg.text.eq_ignore_ascii_case("-Command")
            }
        };
        if is_cmd_flag {
            let code = words.get(i + 1)?;
            return Some((
                inner_shell,
                if code.is_dynamic() {
                    EvalScript::Dynamic(code.text.clone())
                } else {
                    EvalScript::Static(code.text.clone())
                },
            ));
        }
        i += 1;
    }
    None
}

fn record_written_file(cmd: &Command, state: &mut WalkState) {
    // 1. Shell stdout redirection (`>`, `>>`, `>|`)
    if let Some(redir) = &cmd.stdout_redirect {
        if !redir.dynamic
            && let Some(full) = resolve_path(state.shell, &redir.path, state.cwd.as_deref())
        {
            let key = path_key(&full);
            let content = static_stdout_of(state.shell, cmd);
            store_written(
                &mut state.written,
                key,
                &full,
                &redir.path,
                redir.append,
                content,
            );
        }
        return;
    }

    let Some(idx) = skip_command_prefixes(state.shell, &cmd.words) else {
        return;
    };
    let Some(prog) = cmd.words.get(idx) else {
        return;
    };
    if prog.is_dynamic() {
        return;
    }
    let rest = &cmd.words[idx + 1..];

    // 2. Bash `tee [-a] file...`
    if state.shell == Shell::Bash && prog.text == "tee" {
        let mut append = false;
        let mut paths = Vec::new();
        for w in rest {
            if !w.is_dynamic() && matches!(w.text.as_str(), "-a" | "--append") {
                append = true;
            } else if !w.text.starts_with('-') {
                paths.push(w);
            }
        }
        let content = static_input_text(cmd.stdin.as_ref());
        for p in paths {
            if !p.is_dynamic()
                && let Some(full) = resolve_path(state.shell, &p.text, state.cwd.as_deref())
            {
                let key = path_key(&full);
                store_written(
                    &mut state.written,
                    key,
                    &full,
                    &p.text,
                    append,
                    content.clone(),
                );
            }
        }
        return;
    }

    // 3. PowerShell `Set-Content` / `sc`, `Add-Content` / `ac`, `Out-File`, `Tee-Object`
    if state.shell == Shell::PowerShell {
        let name = prog.text.as_str();
        let append = name.eq_ignore_ascii_case("Add-Content") || name.eq_ignore_ascii_case("ac");
        let is_writer = append
            || name.eq_ignore_ascii_case("Set-Content")
            || name.eq_ignore_ascii_case("sc")
            || name.eq_ignore_ascii_case("Out-File")
            || name.eq_ignore_ascii_case("Tee-Object");
        if !is_writer {
            return;
        }
        let mut target_path: Option<&Word> = None;
        let mut value_word: Option<&Word> = None;
        let mut positionals: Vec<&Word> = Vec::new();
        let mut is_append = append;
        let mut i = 0;
        while i < rest.len() {
            let w = &rest[i];
            if !w.is_dynamic() && w.text.starts_with('-') {
                if w.text.eq_ignore_ascii_case("-Path")
                    || w.text.eq_ignore_ascii_case("-LiteralPath")
                    || w.text.eq_ignore_ascii_case("-FilePath")
                {
                    target_path = rest.get(i + 1);
                    i += 2;
                    continue;
                }
                if w.text.eq_ignore_ascii_case("-Value")
                    || w.text.eq_ignore_ascii_case("-InputObject")
                {
                    value_word = rest.get(i + 1);
                    i += 2;
                    continue;
                }
                if w.text.eq_ignore_ascii_case("-Append") {
                    is_append = true;
                    i += 1;
                    continue;
                }
                // Skip value of other common flags like `-Encoding utf8`.
                if w.text.eq_ignore_ascii_case("-Encoding") || w.text.eq_ignore_ascii_case("-Width")
                {
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            positionals.push(w);
            i += 1;
        }
        let path_word = target_path.or_else(|| positionals.first().copied());
        let val_word = value_word.or_else(|| {
            if target_path.is_none() {
                positionals.get(1).copied()
            } else {
                positionals.first().copied()
            }
        });
        let content = if let Some(v) = val_word {
            Some((v.text.clone(), v.is_dynamic()))
        } else {
            static_input_text(cmd.stdin.as_ref())
        };
        if let Some(p) = path_word
            && !p.is_dynamic()
            && let Some(full) = resolve_path(state.shell, &p.text, state.cwd.as_deref())
        {
            let key = path_key(&full);
            store_written(&mut state.written, key, &full, &p.text, is_append, content);
        }
    }
}

fn store_written(
    written: &mut HashMap<String, WrittenFile>,
    key: String,
    full: &Path,
    display_path: &str,
    append: bool,
    content: Option<(String, bool)>,
) {
    let entry = match content {
        Some((mut text, mut dynamic)) => {
            if append {
                match written.get(&key) {
                    Some(WrittenFile::Known {
                        text: prev,
                        dynamic: prev_dyn,
                    }) => {
                        text = format!("{prev}\n{text}");
                        dynamic |= *prev_dyn;
                    }
                    Some(WrittenFile::Unknown { .. }) => {
                        dynamic = true;
                    }
                    None => {
                        if let Ok(bytes) = fs::read(full)
                            && let Some(old) = scan::decode(&bytes)
                        {
                            text = format!("{old}\n{text}");
                        }
                    }
                }
            }
            WrittenFile::Known { text, dynamic }
        }
        None => WrittenFile::Unknown {
            reason: format!(
                "{display_path} is written earlier in this command with output LastLook cannot read"
            ),
        },
    };
    written.insert(key, entry);
}

fn static_input_text(stdin: Option<&Input>) -> Option<(String, bool)> {
    match stdin {
        Some(Input::Text { text, dynamic, .. }) => Some((text.clone(), *dynamic)),
        _ => None,
    }
}

fn static_stdout_of(shell: Shell, cmd: &Command) -> Option<(String, bool)> {
    let idx = skip_command_prefixes(shell, &cmd.words)?;
    let words = &cmd.words[idx..];
    let first = words.first()?;
    if shell == Shell::PowerShell && words.len() == 1 && first.quoted {
        return Some((first.text.clone(), first.is_dynamic()));
    }
    if first.is_dynamic() {
        return None;
    }
    if shell == Shell::Bash && first.text == "cat" && words.len() == 1 {
        return static_input_text(cmd.stdin.as_ref());
    }
    if first.text.eq_ignore_ascii_case("echo")
        || (shell == Shell::PowerShell && first.text.eq_ignore_ascii_case("Write-Output"))
    {
        let args = &words[1..];
        if args.is_empty() {
            return Some((String::new(), false));
        }
        if shell == Shell::Bash && args[0].text.starts_with('-') {
            return None;
        }
        let dynamic = args.iter().any(Word::is_dynamic);
        let text = args
            .iter()
            .map(|w| w.text.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        return Some((text, dynamic));
    }
    None
}

fn update_cwd(shell: Shell, words: &[Word], cwd: &mut Option<PathBuf>) -> bool {
    let Some(idx) = skip_command_prefixes(shell, words) else {
        return false;
    };
    let words = &words[idx..];
    let Some(first) = words.first() else {
        return false;
    };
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
    let path_word = if arg.text.starts_with('-') {
        words.get(2)
    } else {
        Some(arg)
    };
    match path_word {
        Some(w) if !w.is_dynamic() && !w.text.starts_with('~') && w.text != "-" => {
            *cwd = resolve_path(shell, &w.text, cwd.as_deref());
        }
        _ => *cwd = None,
    }
    true
}

/// Skips shell keywords, assignments, negation, and command wrappers (`timeout`, `env`, etc.)
/// to find the index of the actual command word.
fn skip_command_prefixes(shell: Shell, words: &[Word]) -> Option<usize> {
    let mut i = 0;
    while i < words.len() {
        let w = &words[i];
        match shell {
            Shell::Bash => {
                if !w.is_dynamic() && is_env_assignment(&w.text) {
                    i += 1;
                    continue;
                }
                // `var=$(...)` or `var=$x` assignment before a command
                if w.text.contains('=')
                    && let Some(eq) = w.text.find('=')
                    && !w.is_dynamic_at_or_before(eq)
                    && is_env_assignment(&w.text[..=eq])
                {
                    i += 1;
                    continue;
                }
                if w.is_dynamic() {
                    return Some(i);
                }
                if matches!(
                    w.text.as_str(),
                    "then" | "do" | "else" | "elif" | "!" | "coproc" | "nohup" | "builtin"
                ) {
                    i += 1;
                    continue;
                }
                if matches!(w.text.as_str(), "command" | "exec" | "time") {
                    i += 1;
                    while i < words.len()
                        && !words[i].is_dynamic()
                        && words[i].text.starts_with('-')
                    {
                        i += 1;
                    }
                    continue;
                }
                if w.text == "env" {
                    i += 1;
                    while i < words.len() && !words[i].is_dynamic() {
                        let a = words[i].text.as_str();
                        if matches!(a, "-u" | "-C" | "-S" | "--unset" | "--chdir") {
                            i += 2;
                        } else if a.starts_with('-') || is_env_assignment(a) {
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    continue;
                }
                if w.text == "timeout" {
                    i += 1;
                    while i < words.len()
                        && !words[i].is_dynamic()
                        && words[i].text.starts_with('-')
                    {
                        let a = words[i].text.as_str();
                        if matches!(a, "-k" | "-s" | "--kill-after" | "--signal") {
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    // Skip the duration argument (e.g. `60`, `30s`).
                    if i < words.len() {
                        i += 1;
                    }
                    continue;
                }
                if w.text == "nice" {
                    i += 1;
                    while i < words.len()
                        && !words[i].is_dynamic()
                        && words[i].text.starts_with('-')
                    {
                        if words[i].text == "-n" || words[i].text == "--adjustment" {
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    continue;
                }
                return Some(i);
            }
            Shell::PowerShell => {
                // PowerShell variable assignment: `$url = gh ...`, `[string]$url = gh ...`, `$a += gh ...`
                if i + 1 < words.len()
                    && !words[i + 1].is_dynamic()
                    && matches!(words[i + 1].text.as_str(), "=" | "+=")
                {
                    i += 2;
                    continue;
                }
                if w.is_dynamic() {
                    return Some(i);
                }
                if matches!(w.text.as_str(), "&" | ".")
                    || w.text.eq_ignore_ascii_case("else")
                    || w.text.eq_ignore_ascii_case("try")
                    || w.text.eq_ignore_ascii_case("finally")
                {
                    i += 1;
                    continue;
                }
                return Some(i);
            }
        }
    }
    None
}

fn find_gh_index(shell: Shell, words: &[Word]) -> Option<usize> {
    let idx = skip_command_prefixes(shell, words)?;
    let w = words.get(idx)?;
    (!w.is_dynamic() && is_gh_program(&w.text)).then_some(idx)
}

fn inspect_gh_command(cmd: &Command, state: &WalkState) -> Option<GhTarget> {
    let start = find_gh_index(state.shell, &cmd.words)?;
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

    let mut target = GhTarget {
        cwd: state.cwd.clone(),
        repo: None,
        texts: Vec::new(),
        unchecked: Vec::new(),
    };

    // Locate the command group (`pr`, `issue`, `api`, ...) and subcommand (`create`, `comment`, ...),
    // allowing flags such as `-R owner/repo` before or between them (`gh pr -R o/r comment ...`).
    let mut group: Option<&Word> = None;
    let mut sub: Option<&Word> = None;
    let mut remaining: Vec<Word> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        if group.is_none() {
            if let Some((_, val)) = take_flag_value(args, &mut i, &["--repo"], Some('R'), &[]) {
                if let Some(v) = val
                    && !v.dynamic
                    && !v.text.is_empty()
                {
                    target.repo = Some(v.text.to_string());
                }
                continue;
            }
            if !args[i].is_dynamic() && args[i].text.starts_with('-') {
                remaining.push(args[i].clone());
                i += 1;
                continue;
            }
            group = Some(&args[i]);
            i += 1;
            if group.is_some_and(|g| !g.is_dynamic() && g.text == "api") {
                remaining.extend_from_slice(&args[i..]);
                break;
            }
            continue;
        }
        if sub.is_none() {
            if let Some((_, val)) = take_flag_value(args, &mut i, &["--repo"], Some('R'), &[]) {
                if let Some(v) = val
                    && !v.dynamic
                    && !v.text.is_empty()
                {
                    target.repo = Some(v.text.to_string());
                }
                continue;
            }
            if !args[i].is_dynamic() && args[i].text.starts_with('-') {
                remaining.push(args[i].clone());
                i += 1;
                continue;
            }
            sub = Some(&args[i]);
            i += 1;
            remaining.extend_from_slice(&args[i..]);
            break;
        }
    }

    let first = group?;
    if first.is_dynamic() {
        target.unchecked.push(
            "gh subcommand uses a shell variable or command substitution, which LastLook does not expand"
                .into(),
        );
        return Some(target);
    }

    let action = if first.text == "api" {
        GhAction::Api
    } else {
        let second = sub?;
        if second.is_dynamic() {
            if matches!(
                first.text.as_str(),
                "pr" | "issue" | "release" | "gist" | "repo"
            ) {
                target.unchecked.push(format!(
                    "gh {} subcommand uses a shell variable or command substitution, which LastLook does not expand",
                    first.text
                ));
                return Some(target);
            }
            return None;
        }
        match (first.text.as_str(), second.text.as_str()) {
            ("pr", "create" | "new" | "edit" | "revert") | ("issue", "create" | "new" | "edit") => {
                GhAction::TitleAndBody
            }
            ("pr", "comment" | "review") | ("issue", "comment") => GhAction::BodyOnly,
            ("pr", "merge") => GhAction::Merge,
            ("pr" | "issue", "close" | "reopen") => GhAction::CommentFlag,
            ("release", "create" | "new" | "edit") => GhAction::Release,
            ("gist", "create" | "new") => GhAction::GistCreate,
            ("gist", "edit") => GhAction::GistEdit,
            ("repo", "create" | "new" | "edit") => GhAction::RepoDesc,
            _ => return None,
        }
    };

    match action {
        GhAction::Api => {
            if !extract_api(&remaining, cmd.stdin.as_ref(), state, &mut target) {
                return None;
            }
        }
        GhAction::GistCreate => {
            extract_gist_create(&remaining, cmd.stdin.as_ref(), state, &mut target);
        }
        GhAction::GistEdit => {
            extract_gist_edit(&remaining, state, &mut target);
        }
        GhAction::TitleAndBody
        | GhAction::BodyOnly
        | GhAction::Merge
        | GhAction::CommentFlag
        | GhAction::Release
        | GhAction::RepoDesc => {
            extract_standard_flags(action, &remaining, cmd.stdin.as_ref(), state, &mut target);
        }
    }

    Some(target)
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

/// Splits `--flag=value`, `--flag value`, `-f value`, `-f=value`, `-fvalue`,
/// and combined Go `pflag` short-flag clusters such as `-db value` (where `d` is a
/// known boolean short flag for the subcommand).
fn take_flag_value<'a>(
    args: &'a [Word],
    idx: &mut usize,
    long: &[&str],
    short: Option<char>,
    bool_shorts: &[char],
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
    // Short flag (single or combined cluster after known boolean short flags)
    if let Some(ch) = short
        && w.text.starts_with('-')
        && !w.text.starts_with("--")
        && w.text.len() >= 2
    {
        let bytes = w.text.as_bytes();
        let mut pos = 1;
        while pos < bytes.len() && bytes[pos].is_ascii_alphabetic() {
            if w.is_dynamic_at_or_before(pos) {
                break;
            }
            let c = bytes[pos] as char;
            if c == ch {
                let flag_name = format!("-{ch}");
                if pos + 1 == bytes.len() {
                    *idx += 1;
                    let val = args.get(*idx).map(|next| {
                        *idx += 1;
                        FlagValue {
                            text: &next.text,
                            dynamic: next.is_dynamic(),
                        }
                    });
                    return Some((flag_name, val));
                }
                let rest = &w.text[pos + 1..];
                let val = rest.strip_prefix('=').unwrap_or(rest);
                let dynamic = w.is_dynamic();
                *idx += 1;
                return Some((flag_name, Some(FlagValue { text: val, dynamic })));
            }
            if bool_shorts.contains(&c) {
                pos += 1;
                continue;
            }
            break;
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
    state: &WalkState,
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
        push_stdin(flag, stdin, state, json_mode, target);
    } else {
        read_and_push_file(flag, val.text, state, json_mode, target);
    }
}

fn push_stdin(
    flag: &str,
    stdin: Option<&Input>,
    state: &WalkState,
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
                read_and_push_file(flag, path, state, json_mode, target);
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
    state: &WalkState,
    json_mode: bool,
    target: &mut GhTarget,
) {
    let Some(full) = resolve_path(state.shell, raw_path, state.cwd.as_deref()) else {
        target.unchecked.push(format!(
            "{flag} {raw_path} could not be located after a dynamic directory change"
        ));
        return;
    };

    // If an earlier part of the same command wrote this file, never trust the old file on disk.
    let key = path_key(&full);
    if let Some(written) = state.written.get(&key) {
        match written {
            WrittenFile::Known { text, dynamic } => {
                if !text.is_empty() {
                    let text = if json_mode {
                        extract_json_strings(text).unwrap_or_else(|| text.clone())
                    } else {
                        text.clone()
                    };
                    target.texts.push(TextItem {
                        label: raw_path.to_string(),
                        text,
                    });
                }
                if *dynamic {
                    target.unchecked.push(format!(
                        "{raw_path} is written earlier in this command using shell expansion"
                    ));
                }
            }
            WrittenFile::Unknown { reason } => {
                target.unchecked.push(reason.clone());
            }
        }
        return;
    }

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
    state: &WalkState,
    target: &mut GhTarget,
) {
    let bools = action.bool_short_flags();
    let mut i = 0;
    while i < args.len() {
        if !args[i].is_dynamic() && args[i].text == "--" {
            break;
        }
        if let Some((_, val)) = take_flag_value(args, &mut i, &["--repo"], Some('R'), bools) {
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
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--title"], Some('t'), bools)
                {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--body"], Some('b'), bools)
                {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--body-file"], Some('F'), bools)
                {
                    push_file_value(&flag, val, stdin, state, false, target);
                    continue;
                }
            }
            GhAction::BodyOnly => {
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--body"], Some('b'), bools)
                {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--body-file"], Some('F'), bools)
                {
                    push_file_value(&flag, val, stdin, state, false, target);
                    continue;
                }
            }
            GhAction::Merge => {
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--subject"], Some('t'), bools)
                {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--body"], Some('b'), bools)
                {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--body-file"], Some('F'), bools)
                {
                    push_file_value(&flag, val, stdin, state, false, target);
                    continue;
                }
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--author-email"], Some('A'), bools)
                {
                    push_inline_value(&flag, val, target);
                    continue;
                }
            }
            GhAction::CommentFlag => {
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--comment"], Some('c'), bools)
                {
                    push_inline_value(&flag, val, target);
                    continue;
                }
            }
            GhAction::Release => {
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--title"], Some('t'), bools)
                {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--notes"], Some('n'), bools)
                {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--notes-file"], Some('F'), bools)
                {
                    push_file_value(&flag, val, stdin, state, false, target);
                    continue;
                }
            }
            GhAction::RepoDesc => {
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--description"], Some('d'), bools)
                {
                    push_inline_value(&flag, val, target);
                    continue;
                }
            }
            GhAction::GistCreate | GhAction::GistEdit | GhAction::Api => unreachable!(),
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

fn extract_gist_create(
    args: &[Word],
    stdin: Option<&Input>,
    state: &WalkState,
    target: &mut GhTarget,
) {
    let bools = GhAction::GistCreate.bool_short_flags();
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
            if let Some((flag, val)) = take_flag_value(args, &mut i, &["--desc"], Some('d'), bools)
            {
                push_inline_value(&flag, val, target);
                continue;
            }
            if let Some((_, _)) = take_flag_value(args, &mut i, &["--filename"], Some('f'), bools) {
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
            push_stdin("gist input", stdin, state, false, target);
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
            push_stdin("gist input", stdin, state, false, target);
        } else if !file.quoted && file.text.contains(['*', '?', '[']) {
            target
                .unchecked
                .push(format!("gist file pattern {} was not expanded", file.text));
        } else {
            read_and_push_file("gist file", &file.text, state, false, target);
        }
    }
}

fn extract_gist_edit(args: &[Word], state: &WalkState, target: &mut GhTarget) {
    let bools = GhAction::GistEdit.bool_short_flags();
    let mut i = 0;
    while i < args.len() {
        if !args[i].is_dynamic() && args[i].text == "--" {
            break;
        }
        if let Some((flag, val)) = take_flag_value(args, &mut i, &["--desc"], Some('d'), bools) {
            push_inline_value(&flag, val, target);
            continue;
        }
        if let Some((flag, val)) = take_flag_value(args, &mut i, &["--add"], Some('a'), bools) {
            push_file_value(&flag, val, None, state, false, target);
            continue;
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

/// Returns true only when `gh api` sends a request body (or has unreadable dynamic args).
fn extract_api(
    args: &[Word],
    stdin: Option<&Input>,
    state: &WalkState,
    target: &mut GhTarget,
) -> bool {
    let bools = GhAction::Api.bool_short_flags();
    let mut method: Option<String> = None;
    let mut has_input = false;
    let mut has_dynamic_arg = false;
    let mut fields: Vec<(String, bool, Option<FlagValue<'_>>)> = Vec::new();
    let mut input_files: Vec<(String, Option<FlagValue<'_>>)> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        if !args[i].is_dynamic() && args[i].text == "--" {
            break;
        }
        if let Some((_, val)) = take_flag_value(args, &mut i, &["--method"], Some('X'), bools) {
            if let Some(v) = val
                && !v.dynamic
            {
                method = Some(v.text.to_string());
            }
            continue;
        }
        if let Some((flag, val)) = take_flag_value(args, &mut i, &["--raw-field"], Some('f'), bools)
        {
            fields.push((flag, false, val));
            continue;
        }
        if let Some((flag, val)) = take_flag_value(args, &mut i, &["--field"], Some('F'), bools) {
            fields.push((flag, true, val));
            continue;
        }
        if let Some((flag, val)) = take_flag_value(args, &mut i, &["--input"], None, bools) {
            has_input = true;
            input_files.push((flag, val));
            continue;
        }
        if args[i].is_dynamic() {
            has_dynamic_arg = true;
        } else if target.repo.is_none()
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
        if has_dynamic_arg
            && !method
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case("GET") || m.eq_ignore_ascii_case("HEAD"))
        {
            target.unchecked.push(
                "gh api arguments use a shell variable or command substitution, which LastLook does not expand"
                    .into(),
            );
            return true;
        }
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
        push_file_value(&flag, val, stdin, state, true, target);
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
                push_stdin(&label, stdin, state, false, target);
            } else {
                read_and_push_file(&label, at_path, state, false, target);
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

#[cfg(test)]
mod tests {
    use super::panic_fallback;

    #[test]
    fn caught_panic_reports_not_checked_when_command_mentions_gh() {
        let with_gh = br#"{"tool_name":"Bash","tool_input":{"command":"gh pr create --body x"}}"#;
        let out = panic_fallback(with_gh).expect("should report not checked");
        assert!(out.contains("did not check"), "{out}");
        assert!(!out.contains("\"deny\""), "{out}");

        let without_gh = br#"{"tool_name":"Bash","tool_input":{"command":"cargo test"}}"#;
        assert!(panic_fallback(without_gh).is_none());
    }
}
