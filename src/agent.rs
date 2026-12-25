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
    secrets,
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
    tool_input: Value,
    #[serde(default)]
    cwd: Option<String>,
}

pub(crate) const GITHUB_MCP_TOOLS: &[&str] = &[
    "create_pull_request",
    "update_pull_request",
    "create_issue",
    "update_issue",
    "issue_write",
    "add_issue_comment",
    "add_comment_to_pending_review",
    "add_reply_to_pull_request_comment",
    "pull_request_review_write",
    "create_pull_request_review",
    "create_or_update_file",
    "push_files",
    "delete_file",
    "merge_pull_request",
    "enable_pull_request_auto_merge",
    "create_gist",
    "update_gist",
    "update_issue_title",
    "update_issue_body",
    "update_issue_comment",
    "set_issue_fields",
    "update_pull_request_title",
    "update_pull_request_body",
    "submit_pending_pull_request_review",
    "add_pull_request_review_comment",
    // T3 Code. Its merge tool has no field for text.
    "pull_request_create",
    "pull_request_update",
    "pull_request_respond",
    "pull_request_review",
    "comment_on_issue",
];

/// T3 Code names its server `t3-code`, and Claude Code adds more to that for a plugin. Only
/// `create_issue` has the same name on GitHub's own server.
fn is_t3_tool(server: &str, tool: &str) -> bool {
    match tool {
        "create_issue" => server.to_ascii_lowercase().contains("t3"),
        "pull_request_create"
        | "pull_request_update"
        | "pull_request_respond"
        | "pull_request_review"
        | "comment_on_issue" => true,
        _ => false,
    }
}

fn split_mcp_tool(tool_name: &str) -> Option<(&str, &str)> {
    let rest = tool_name.strip_prefix("mcp__")?;
    rest.rsplit_once("__")
        .filter(|(server, tool)| !server.is_empty() && GITHUB_MCP_TOOLS.contains(tool))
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
    let limit = MAX_STDIN.saturating_add(1);
    if io::stdin().take(limit).read_to_end(&mut raw).is_err() || raw.is_empty() {
        return;
    }
    if raw.len() as u64 > MAX_STDIN {
        if let Some(output) = oversized_stdin_fallback(&raw) {
            println!("{output}");
        }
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

fn oversized_stdin_fallback(raw: &[u8]) -> Option<String> {
    let prefix = &raw[..raw.len().min(64 * 1024)];
    let tool = extract_json_string_field(prefix, "tool_name")?;
    if split_mcp_tool(&tool).is_some() {
        return Some(notice_json(
            "LastLook did not check this GitHub MCP tool call because the hook input exceeded 16 MB.",
        ));
    }
    if matches!(tool.as_str(), "Bash" | "PowerShell")
        && let Ok(text) = std::str::from_utf8(prefix)
        && contains_gh_token(text)
    {
        return Some(notice_json(
            "LastLook did not check this gh command because the hook input exceeded 16 MB.",
        ));
    }
    None
}

fn extract_json_string_field(bytes: &[u8], key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let needle_bytes = needle.as_bytes();
    let mut i = 0;
    while i + needle_bytes.len() <= bytes.len() {
        if &bytes[i..i + needle_bytes.len()] == needle_bytes {
            let mut j = i + needle_bytes.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if bytes.get(j) != Some(&b':') {
                i += 1;
                continue;
            }
            j += 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if bytes.get(j) != Some(&b'"') {
                return None;
            }
            let start = j + 1;
            let mut end = start;
            while end < bytes.len() {
                match bytes[end] {
                    b'\\' => return None,
                    b'"' => {
                        return std::str::from_utf8(&bytes[start..end])
                            .ok()
                            .map(String::from);
                    }
                    _ => end += 1,
                }
            }
            return None;
        }
        i += 1;
    }
    None
}

fn panic_fallback(raw: &[u8]) -> Option<String> {
    let input: HookInput = serde_json::from_slice(raw).ok()?;
    if split_mcp_tool(&input.tool_name).is_some() {
        return Some(notice_json(
            "LastLook hit an internal error and did not check this GitHub MCP tool call.",
        ));
    }
    if !matches!(input.tool_name.as_str(), "Bash" | "PowerShell") {
        return None;
    }
    let command = input.tool_input.get("command").and_then(Value::as_str)?;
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
    let base_cwd = input
        .cwd
        .as_deref()
        .filter(|c| !c.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));

    if let Some((server, tool)) = split_mcp_tool(&input.tool_name) {
        if is_t3_tool(server, tool) {
            let target = extract_t3_target(tool, &input.tool_input, &base_cwd)?;
            return evaluate_targets(vec![target], "T3 Code tool call");
        }
        let target = extract_mcp_target(server, tool, &input.tool_input, &base_cwd)?;
        return evaluate_targets(vec![target], "GitHub MCP tool call");
    }

    let shell = match input.tool_name.as_str() {
        "Bash" => Shell::Bash,
        "PowerShell" => Shell::PowerShell,
        _ => return None,
    };
    let command = input.tool_input.get("command").and_then(Value::as_str)?;
    if command.trim().is_empty() {
        return None;
    }

    // Fast path: parse the command line before touching disk, Git or settings.
    let commands = shell::parse(shell, command);
    let targets = extract_gh_targets(shell, &commands, &base_cwd);
    if targets.is_empty() {
        return None;
    }

    evaluate_targets(targets, "gh command")
}

fn evaluate_targets(targets: Vec<GhTarget>, subject: &str) -> Option<String> {
    let personal = match config::personal() {
        Ok(personal) => personal,
        Err(_) => {
            return Some(notice_json(&format!(
                "LastLook did not check this {subject} because its settings file could not be read."
            )));
        }
    };
    let emails = Listed::new(&personal).ok();

    let mut blocking: Vec<Finding> = Vec::new();
    let mut warnings: Vec<Finding> = Vec::new();
    let mut unchecked: Vec<String> = Vec::new();
    let mut named: Option<scan::Named> = None;

    let mut batch = SecretBatch::default();
    for target in targets {
        unchecked.extend(target.unchecked);
        if target.texts.is_empty() && target.file_paths.is_empty() {
            continue;
        }
        if !target.file_paths.is_empty() {
            if named.is_none() {
                named = scan::Named::new(&personal).ok();
            }
            if let Some(named) = &mut named {
                let mut name_report = scan::Report::default();
                for path in &target.file_paths {
                    named.add("", path, path, &mut name_report);
                }
                for finding in name_report.findings {
                    if finding.blocks {
                        blocking.push(finding);
                    } else {
                        warnings.push(finding);
                    }
                }
            } else {
                unchecked.push("file names could not be checked".into());
            }
        }
        // Gists have no repository. Never borrow the checkout's exceptions.
        let (policy, top, project) = if target.is_gist {
            let project = config::Project::default();
            (scan::policy(&personal, &project, None), None, project)
        } else {
            target_policy(&personal, target.cwd.as_deref(), target.repo.as_deref())
        };
        batch.add(top, project, &target.texts);
        for text_item in target.texts {
            let scanned = if text_item.is_file {
                scan::file_text(&text_item.text, &personal)
            } else {
                scan::text(&text_item.text, &policy, &personal)
            };
            let Ok(mut report) = scanned else {
                unchecked.push(format!("{} could not be scanned", text_item.label));
                continue;
            };
            // Personal emails are checked here (matching file pushes) rather than in
            // `scan::text`, so `commit-msg` is never stricter than `pre-push`.
            if let Some(emails) = &emails {
                for (number, line) in (1..).zip(text_item.text.lines()) {
                    let found = if text_item.is_file {
                        emails
                            .find_in_line(text_item.file.as_deref().unwrap_or(""), line.as_bytes())
                    } else {
                        emails.find(line.as_bytes())
                    };
                    if found {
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

    let failure = batch
        .check(&mut blocking)
        .err()
        .map(|why| format!("Secrets were not checked ({why})."));
    if !blocking.is_empty() {
        blocking.sort_by_key(|f| f.kind != Kind::Secret);
        let mut reason = format_deny(subject, &blocking, &warnings);
        if let Some(message) = failure {
            reason.push('\n');
            reason.push_str(&message);
        }
        return Some(deny_json(&reason));
    }
    if !warnings.is_empty() || !unchecked.is_empty() || failure.is_some() {
        let mut message = format_notice(subject, &warnings, &unchecked);
        if let Some(reason) = failure {
            if !message.is_empty() {
                message.push(' ');
            }
            message.push_str(&reason);
        }
        return Some(notice_json(&message));
    }
    None
}

fn extract_mcp_target(
    server: &str,
    tool: &str,
    input: &Value,
    base_cwd: &Path,
) -> Option<GhTarget> {
    let map = input.as_object()?;
    let is_github_server =
        server.to_ascii_lowercase().contains("github") || server.eq_ignore_ascii_case("gh");
    let repo = if is_github_server {
        match (
            map.get("owner").and_then(Value::as_str),
            map.get("repo").and_then(Value::as_str),
        ) {
            (Some(owner), Some(repo)) if !owner.is_empty() && !repo.is_empty() => {
                Some(format!("{owner}/{repo}"))
            }
            _ => None,
        }
    } else {
        None
    };

    let mut target = GhTarget {
        is_gist: false,
        cwd: Some(clean_path(base_cwd)),
        repo,
        texts: Vec::new(),
        file_paths: Vec::new(),
        unchecked: Vec::new(),
    };

    match tool {
        "set_issue_fields" => {
            if let Some(fields) = map.get("fields").and_then(Value::as_array) {
                for (idx, field) in fields.iter().enumerate() {
                    let label = format!("fields[{}].text_value", idx + 1);
                    match field.get("text_value") {
                        Some(Value::String(text)) if !text.is_empty() => {
                            target.texts.push(TextItem::plain(label, text.clone()))
                        }
                        Some(Value::String(_) | Value::Null) | None => {}
                        _ => target.unchecked.push(format!("{label} was not text")),
                    }
                }
            } else {
                target
                    .unchecked
                    .push(format!("{tool} had no readable fields list"));
            }
        }
        "update_issue_title" | "update_pull_request_title" => {
            check_mcp_text_field(map, "title", Some("title"), tool, &mut target);
        }
        "create_gist" | "update_gist" | "create_or_update_file" => {
            let path_key = if tool == "create_or_update_file" {
                check_mcp_text_field(map, "message", Some("commit message"), tool, &mut target);
                "path"
            } else {
                target.is_gist = true;
                check_mcp_text_field(map, "description", None, tool, &mut target);
                "filename"
            };
            let file_path = check_mcp_file_path(map.get(path_key), path_key, &mut target);
            let label = file_path.as_deref().unwrap_or("content");
            match map.get("content") {
                Some(val) if !val.is_null() => check_mcp_file_content(
                    label,
                    file_path.as_deref(),
                    val,
                    None,
                    map.get("encoding"),
                    &mut target,
                ),
                _ => target
                    .unchecked
                    .push(format!("{tool} had no readable content")),
            }
        }
        "push_files" => {
            check_mcp_text_field(map, "message", Some("commit message"), tool, &mut target);
            match map.get("files").and_then(Value::as_array) {
                Some(files) => {
                    for (idx, item) in files.iter().enumerate() {
                        let num = idx + 1;
                        let Some(obj) = item.as_object() else {
                            target
                                .unchecked
                                .push(format!("files[{num}] was not an object"));
                            continue;
                        };
                        let path_field = format!("files[{num}].path");
                        let file_path =
                            check_mcp_file_path(obj.get("path"), &path_field, &mut target);
                        let label = file_path
                            .clone()
                            .unwrap_or_else(|| format!("files[{num}].content"));
                        match obj.get("content") {
                            Some(val) if !val.is_null() => check_mcp_file_content(
                                &label,
                                file_path.as_deref(),
                                val,
                                obj.get("encoding"),
                                map.get("encoding"),
                                &mut target,
                            ),
                            _ => target
                                .unchecked
                                .push(format!("{label} had no readable content")),
                        }
                    }
                }
                None => target
                    .unchecked
                    .push(format!("{tool} had no readable files list")),
            }
        }
        "delete_file" => {
            // Deleting a file does not introduce a new file name (matching git.rs),
            // so only the commit message is checked.
            check_mcp_text_field(map, "message", Some("commit message"), tool, &mut target);
        }
        "merge_pull_request" | "enable_pull_request_auto_merge" => {
            check_mcp_text_field(map, "commit_title", None, tool, &mut target);
            check_mcp_text_field(map, "commit_message", None, tool, &mut target);
        }
        _ => {
            let has_title = matches!(
                tool,
                "create_pull_request"
                    | "update_pull_request"
                    | "create_issue"
                    | "update_issue"
                    | "issue_write"
            );
            if has_title {
                check_mcp_text_field(map, "title", None, tool, &mut target);
            }

            let missing_body = matches!(
                tool,
                "add_issue_comment"
                    | "update_issue_comment"
                    | "update_issue_body"
                    | "update_pull_request_body"
                    | "add_pull_request_review_comment"
                    | "add_comment_to_pending_review"
                    | "add_reply_to_pull_request_comment"
            )
            .then_some("body text");
            check_mcp_text_field(map, "body", missing_body, tool, &mut target);

            if tool == "create_pull_request_review"
                && let Some(comments) = map.get("comments").and_then(Value::as_array)
            {
                for (idx, comment) in comments.iter().enumerate() {
                    if let Some(body) = comment.get("body").and_then(Value::as_str)
                        && !body.is_empty()
                    {
                        target.texts.push(TextItem::plain(
                            format!("comments[{}].body", idx + 1),
                            body.to_string(),
                        ));
                    }
                }
            }
        }
    }

    if target.texts.is_empty() && target.file_paths.is_empty() && target.unchecked.is_empty() {
        None
    } else {
        Some(target)
    }
}

/// Reads every field of a T3 Code tool that can publish text. A field it does not know gives a
/// notice, so that a newer T3 Code cannot publish something unseen.
fn extract_t3_target(tool: &str, input: &Value, base_cwd: &Path) -> Option<GhTarget> {
    let mut target = GhTarget {
        is_gist: false,
        cwd: Some(clean_path(base_cwd)),
        repo: None,
        texts: Vec::new(),
        file_paths: Vec::new(),
        unchecked: Vec::new(),
    };
    let Some(map) = input.as_object() else {
        target
            .unchecked
            .push(format!("{tool} had no readable fields"));
        return Some(target);
    };
    let text = |field: &str| map.get(field).and_then(Value::as_str);
    target.repo = match text("repository") {
        Some(repo) if !repo.is_empty() => Some(repo.to_string()),
        _ => text("url").and_then(github_repo_of),
    };

    let needs = |field: &str| match (tool, field) {
        ("pull_request_create" | "create_issue", "title") => Some("title"),
        ("pull_request_create" | "comment_on_issue", "body") => Some("body"),
        _ => None,
    };
    for field in ["title", "body", "head", "base"] {
        check_mcp_text_field(map, field, needs(field), tool, &mut target);
    }
    for (field, value) in map {
        match field.as_str() {
            "title" | "body" | "head" | "base" => {}
            "labels" | "addLabels" | "removeLabels" => {
                for (label, item) in t3_list(field, value, &mut target) {
                    match item.as_str() {
                        Some(text) => target.texts.push(TextItem::plain(label, text.into())),
                        None => target.unchecked.push(format!("{label} was not text")),
                    }
                }
            }
            "comments" => {
                for (label, item) in t3_list(field, value, &mut target) {
                    let Some(comment) = item.as_object() else {
                        target.unchecked.push(format!("{label} was not an object"));
                        continue;
                    };
                    for (key, value) in comment {
                        let label = format!("{label}.{key}");
                        match (key.as_str(), value) {
                            ("body", Value::String(text)) => {
                                target.texts.push(TextItem::plain(label, text.clone()));
                            }
                            ("body", _) => target.unchecked.push(format!("{label} was not text")),
                            ("path" | "line" | "startLine" | "side", _) => {}
                            _ => note_unknown_field(&label, value, &mut target),
                        }
                    }
                }
            }
            // These choose what to act on, or how.
            "repository" | "number" | "environmentId" | "requestReviewers" | "assignees"
            | "state" | "verdict" | "expectedHeadSha" | "reviewThreadId" | "url" | "key"
            | "projectId" | "audience" | "scope" => {}
            _ => note_unknown_field(field, value, &mut target),
        }
    }
    (!target.texts.is_empty() || !target.unchecked.is_empty()).then_some(target)
}

fn t3_list<'a>(field: &str, value: &'a Value, target: &mut GhTarget) -> Vec<(String, &'a Value)> {
    match value {
        Value::Array(items) => (1..)
            .zip(items)
            .map(|(number, item)| (format!("{field}[{number}]"), item))
            .collect(),
        Value::Null => vec![],
        _ => {
            target.unchecked.push(format!("{field} was not a list"));
            vec![]
        }
    }
}

/// A switch or a number cannot hold text. The name is only repeated when it is an ordinary name.
fn note_unknown_field(name: &str, value: &Value, target: &mut GhTarget) {
    if matches!(value, Value::Null | Value::Bool(_) | Value::Number(_)) {
        return;
    }
    let ordinary = name.len() <= 40
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'[' | b']' | b'.'));
    target.unchecked.push(if ordinary {
        format!("unknown field {name}")
    } else {
        "unknown field".into()
    });
}

/// `owner/repo` from the address of an issue on GitHub.
fn github_repo_of(url: &str) -> Option<String> {
    let mut parts = url.strip_prefix("https://github.com/")?.split('/');
    match (parts.next()?, parts.next()?) {
        (owner, repo) if !owner.is_empty() && !repo.is_empty() => Some(format!("{owner}/{repo}")),
        _ => None,
    }
}

fn check_mcp_text_field(
    map: &serde_json::Map<String, Value>,
    field: &str,
    required_label: Option<&str>,
    tool: &str,
    target: &mut GhTarget,
) {
    match map.get(field) {
        Some(val) => match val.as_str() {
            Some(s) if !s.is_empty() => {
                target
                    .texts
                    .push(TextItem::plain(field.to_string(), s.to_string()));
            }
            Some(_) => {}
            None if !val.is_null() => target.unchecked.push(format!("{field} was not text")),
            None => {}
        },
        None => {
            if let Some(what) = required_label {
                target
                    .unchecked
                    .push(format!("{tool} had no readable {what}"));
            }
        }
    }
}

fn check_mcp_file_path(val: Option<&Value>, label: &str, target: &mut GhTarget) -> Option<String> {
    let val = val?;
    match val.as_str() {
        Some(p) if !p.is_empty() => {
            let norm = p.replace('\\', "/");
            target.file_paths.push(norm.clone());
            Some(norm)
        }
        Some(_) => None,
        None if !val.is_null() => {
            target.unchecked.push(format!("{label} was not text"));
            None
        }
        None => None,
    }
}

fn check_mcp_file_content(
    label: &str,
    file_path: Option<&str>,
    val: &Value,
    item_encoding: Option<&Value>,
    top_encoding: Option<&Value>,
    target: &mut GhTarget,
) {
    if let Some(enc_val) = item_encoding.or(top_encoding)
        && !enc_val.is_null()
    {
        match enc_val.as_str() {
            Some(enc) => {
                let lower = enc.trim().to_ascii_lowercase();
                if !lower.is_empty()
                    && !matches!(
                        lower.as_str(),
                        "utf-8" | "utf8" | "text" | "plain" | "text/plain"
                    )
                {
                    let shown = sanitize_encoding_label(&lower);
                    target.unchecked.push(format!(
                        "{label} uses {shown} encoding, which LastLook did not decode"
                    ));
                    return;
                }
            }
            None => {
                target.unchecked.push(format!(
                    "{label} has a non-text encoding field, which LastLook did not check"
                ));
                return;
            }
        }
    }

    match val {
        Value::String(s) => {
            if s.len() as u64 > MAX_FILE {
                target
                    .unchecked
                    .push(format!("{label} is over 10 MB and was skipped"));
                return;
            }
            if s.is_empty() {
                return;
            }
            if s.contains('\0') {
                target.unchecked.push(format!(
                    "{label} contains null bytes (binary or UTF-16), which LastLook did not decode"
                ));
            } else if looks_encoded_base64(s) {
                target.unchecked.push(format!(
                    "{label} looks like base64-encoded data, which LastLook did not decode"
                ));
                return;
            } else if has_base64_data_url(s) {
                target.unchecked.push(format!(
                    "{label} contains base64-encoded data, which LastLook did not decode"
                ));
            }
            target.texts.push(TextItem {
                label: label.to_string(),
                text: s.clone(),
                file: file_path.map(str::to_string),
                is_file: true,
            });
        }
        Value::Null => {}
        _ => target.unchecked.push(format!("{label} was not text")),
    }
}

fn sanitize_encoding_label(enc: &str) -> &str {
    if enc.len() <= 24
        && enc
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'/'))
    {
        enc
    } else {
        "an unsupported"
    }
}

fn looks_encoded_base64(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 24 {
        return false;
    }
    let mut data_len = 0usize;
    let mut pad = 0usize;
    let mut seen_pad = false;
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_non_hex = false;
    let mut has_std_sep = false;
    let mut has_url_sep = false;
    for b in trimmed.bytes() {
        match b {
            b'\r' | b'\n' => {}
            b'=' => {
                seen_pad = true;
                pad += 1;
                if pad > 2 {
                    return false;
                }
            }
            b'A'..=b'Z' => {
                if seen_pad {
                    return false;
                }
                has_upper = true;
                if b > b'F' {
                    has_non_hex = true;
                }
                data_len += 1;
            }
            b'a'..=b'z' => {
                if seen_pad {
                    return false;
                }
                has_lower = true;
                if b > b'f' {
                    has_non_hex = true;
                }
                data_len += 1;
            }
            b'0'..=b'9' => {
                if seen_pad {
                    return false;
                }
                data_len += 1;
            }
            b'+' | b'/' => {
                if seen_pad {
                    return false;
                }
                has_non_hex = true;
                has_std_sep = true;
                data_len += 1;
            }
            b'-' | b'_' => {
                if seen_pad {
                    return false;
                }
                has_non_hex = true;
                has_url_sep = true;
                data_len += 1;
            }
            _ => return false,
        }
    }
    let total = data_len + pad;
    if total < 24 || !has_non_hex || (has_std_sep && has_url_sep) {
        return false;
    }
    if pad > 0 {
        return total.is_multiple_of(4) && (has_upper || has_lower);
    }
    total >= 64 && total.is_multiple_of(4) && has_upper && has_lower && !has_url_sep
}

fn has_base64_data_url(s: &str) -> bool {
    let bytes = s.as_bytes();
    let needle = b";base64,";
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if bytes[i] == b';' && bytes[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            let back = i.saturating_sub(64);
            let prefix = &bytes[back..i];
            if let Some(pos) = prefix
                .windows(5)
                .rposition(|w| w.eq_ignore_ascii_case(b"data:"))
                && !prefix[pos..].iter().any(|b| b.is_ascii_whitespace())
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn target_policy(
    personal: &config::Personal,
    cwd: Option<&Path>,
    repo_flag: Option<&str>,
) -> (scan::Policy, Option<PathBuf>, config::Project) {
    let local_repo = Repo::at(cwd.unwrap_or_else(|| Path::new(".")));
    let origin = local_repo.ask(&["remote", "get-url", "origin"]);
    let explicit = repo_flag.map(normalize_repo_url);
    // Never grant exceptions from a different checkout, even for a repo
    // whose name is a prefix of the local one.
    let local = explicit.as_ref().is_none_or(|url| {
        origin.as_ref().is_some_and(|o| {
            let canonical = |v: &str| {
                v.trim_end_matches('/')
                    .trim_end_matches(".git")
                    .trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .trim_start_matches("ssh://")
                    .trim_start_matches("git@")
                    .replace(':', "/")
                    .to_lowercase()
            };
            canonical(o) == canonical(url)
        })
    });
    let top = local.then(|| local_repo.top().ok()).flatten();
    let project = top
        .as_deref()
        .and_then(|p| config::project(p).ok())
        .unwrap_or_default();
    let policy = scan::policy(personal, &project, explicit.or(origin).as_deref());
    (policy, top, project)
}

#[derive(Default)]
struct SecretBatch {
    input: String,
    items: Vec<(u64, String, Option<String>)>,
    top: Option<PathBuf>,
    project: config::Project,
    lines: u64,
}

impl SecretBatch {
    fn add(&mut self, top: Option<PathBuf>, project: config::Project, texts: &[TextItem]) {
        let mut texts = texts
            .iter()
            .filter(|t| !t.text.trim().is_empty())
            .peekable();
        if texts.peek().is_none() {
            return;
        }
        if self.items.is_empty() {
            self.top = top;
            self.project = project;
        } else if self.top != top {
            // One shell call can publish to multiple repositories.
            self.top = None;
            self.project = config::Project::default();
        }
        for item in texts {
            self.items
                .push((self.lines + 1, item.label.clone(), item.file.clone()));
            self.input.push_str(&item.text);
            self.input.push_str("\n\n");
            self.lines += item.text.matches('\n').count() as u64 + 2;
        }
    }

    fn check(self, blocking: &mut Vec<Finding>) -> Result<(), String> {
        if self.items.is_empty() {
            return Ok(());
        }
        // Do not load the current directory's ignore rules for a foreign repo.
        let empty;
        let top = match self.top.as_deref() {
            Some(top) => top,
            None => {
                empty = tempfile::tempdir().map_err(|_| "no working directory for gitleaks")?;
                empty.path()
            }
        };
        let mut exceptions = None;
        let mut seen = std::collections::HashSet::new();
        for mut leak in secrets::stdin(top, self.input.as_bytes(), secrets::SHORT)? {
            let end = self
                .items
                .partition_point(|(start, _, _)| *start <= leak.start_line);
            let Some((start, label, file)) = self.items[..end].last() else {
                return Err("gitleaks gave an invalid line number".into());
            };
            leak.start_line -= start - 1;
            leak.file = file.clone().unwrap_or_default();
            if file.is_some()
                && exceptions
                    .get_or_insert_with(|| secrets::FileExceptions::load(top))
                    .allows(&leak)
            {
                continue;
            }
            let mut finding = scan::secret(leak);
            if file.is_none() {
                finding.place = format!("{label}{}", finding.place);
            }
            if !self.project.allow.iter().any(|a| a.id == finding.id)
                && seen.insert((end, finding.id.clone()))
            {
                if file.is_some() {
                    finding.place.push_str(&format!(", id {}", finding.id));
                }
                blocking.push(finding);
            }
        }
        Ok(())
    }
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

fn format_deny(subject: &str, blocking: &[Finding], warnings: &[Finding]) -> String {
    let mut lines = vec![format!(
        "LastLook blocked this {subject} before it could publish ({}):",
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
    lines.push(
        "If this should not be published, fix the text and try again. \
         If this looks like a false alarm, stop and ask the user: tell them what LastLook reported and where, \
         so they can review it and publish it themselves if it is fine. \
         Do not try to work around LastLook (do not encode, split, or disguise the text, \
         do not bypass this check, and do not add an exception yourself)."
            .into(),
    );
    lines.join("\n")
}

fn format_notice(subject: &str, warnings: &[Finding], unchecked: &[String]) -> String {
    let mut parts = Vec::new();
    if !warnings.is_empty() {
        parts.push(format!(
            "LastLook warning on {subject} (allowed through): {}.",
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
            "LastLook did not check all text in this {subject}: {}.",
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
        Kind::Secret => "take it out. If it was ever shared, also replace it where it was issued.",
        Kind::Path => "use an example name instead, such as C:\\Users\\you.",
        Kind::Email => "use an address you do not mind sharing, or you@example.com in an example.",
        _ => "remove this private detail before publishing.",
    }
}

// ---------------------------------------------------------------------------
// Path normalization & in-command written file tracking
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum WrittenFile {
    Known {
        text: String,
        dynamic: bool,
    },
    /// Copied/moved from a file that was not modified earlier in this command.
    /// Read lazily when `gh` actually uses the destination, so non-`gh` commands
    /// do no extra disk I/O and later edits to the source do not hide what was copied.
    FromDisk {
        path: PathBuf,
        display_source: String,
        display_target: String,
        via: String,
    },
    Unknown {
        reason: String,
    },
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
    /// Repository file path when checking file content, so email rules match `scan.rs`.
    file: Option<String>,
    /// True for file contents (even when `file` is missing), so AI credit is not flagged.
    is_file: bool,
}

impl TextItem {
    fn plain(label: String, text: String) -> Self {
        Self {
            label,
            text,
            file: None,
            is_file: false,
        }
    }
}

struct GhTarget {
    is_gist: bool,
    cwd: Option<PathBuf>,
    repo: Option<String>,
    texts: Vec<TextItem>,
    file_paths: Vec<String>,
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
    /// `release edit`
    Release,
    /// `release create/new/upload`, which also attach files
    ReleaseFiles,
    /// `gist create/new`
    GistCreate,
    /// `gist edit`
    GistEdit,
    /// `repo create/new/edit`
    RepoDesc,
    /// `label create/edit`
    Label { is_edit: bool },
    /// `project create/edit/item-create/item-edit`
    Project,
    /// `workflow run`
    WorkflowRun,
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
            GhAction::Release | GhAction::ReleaseFiles => &['d', 'p'],
            GhAction::GistCreate => &['p', 'w'],
            GhAction::GistEdit => &[],
            GhAction::RepoDesc => &['c'],
            GhAction::Label { is_edit: false } => &['f'],
            GhAction::Label { is_edit: true } => &[],
            GhAction::Project | GhAction::WorkflowRun => &[],
            GhAction::Api => &['i', 'S'],
        }
    }
}

struct WalkState {
    shell: Shell,
    cwd: Option<PathBuf>,
    written: HashMap<String, WrittenFile>,
    /// Static values assigned to shell variables earlier in this command (`None` = unknown).
    vars: HashMap<String, Option<String>>,
}

fn extract_gh_targets(shell: Shell, commands: &[Command], base_cwd: &Path) -> Vec<GhTarget> {
    let mut state = WalkState {
        shell,
        cwd: Some(clean_path(base_cwd)),
        written: HashMap::new(),
        vars: HashMap::new(),
    };
    let mut targets = Vec::new();
    walk_commands(commands, &mut state, &mut targets, 0);
    targets
}

fn var_key(shell: Shell, name: &str) -> String {
    if shell == Shell::PowerShell {
        name.to_ascii_lowercase()
    } else {
        name.to_string()
    }
}

fn record_var_assignment(cmd: &Command, state: &mut WalkState) -> bool {
    match state.shell {
        Shell::Bash => {
            let first = match cmd.words.first() {
                Some(w) => w,
                None => return false,
            };
            if first.is_dynamic() {
                return false;
            }
            if first.text == "unset" {
                for w in &cmd.words[1..] {
                    if !w.is_dynamic() && !w.text.starts_with('-') {
                        state.vars.remove(&var_key(state.shell, &w.text));
                    }
                }
                return true;
            }
            let (start, standalone_keyword) = if matches!(
                first.text.as_str(),
                "export" | "local" | "readonly" | "typeset" | "declare"
            ) {
                let mut i = 1;
                while i < cmd.words.len()
                    && !cmd.words[i].is_dynamic()
                    && cmd.words[i].text.starts_with('-')
                {
                    i += 1;
                }
                (i, true)
            } else {
                (0, false)
            };
            let words = &cmd.words[start..];
            if words.is_empty() {
                return standalone_keyword;
            }
            let all_assignments = words.iter().all(|w| {
                w.text.find('=').is_some_and(|eq| {
                    !w.is_dynamic_at_or_before(eq) && is_env_assignment(&w.text[..=eq])
                })
            });
            if !standalone_keyword && !all_assignments {
                return false;
            }
            for w in words {
                if let Some(eq) = w.text.find('=')
                    && !w.is_dynamic_at_or_before(eq)
                    && is_env_assignment(&w.text[..=eq])
                {
                    let name = &w.text[..eq];
                    let val = if w.is_dynamic() {
                        None
                    } else {
                        Some(w.text[eq + 1..].to_string())
                    };
                    state.vars.insert(var_key(state.shell, name), val);
                } else if standalone_keyword && !w.is_dynamic() {
                    // e.g. `export GH` without `=`: do not clear a known value.
                }
            }
            true
        }
        Shell::PowerShell => {
            if cmd.words.len() < 3 {
                return false;
            }
            let op = &cmd.words[1];
            if op.is_dynamic() || !matches!(op.text.as_str(), "=" | "+=") {
                return false;
            }
            let Some(name) = cmd.words[0].var_name.as_deref() else {
                return false;
            };
            let val = if op.text == "=" && cmd.words.len() == 3 && !cmd.words[2].is_dynamic() {
                Some(cmd.words[2].text.clone())
            } else {
                None
            };
            state.vars.insert(var_key(state.shell, name), val);
            // If the RHS itself runs a command (e.g. `$out = gh ...`), still let the walker inspect it.
            cmd.words.len() == 3 && !cmd.words[2].is_dynamic()
        }
    }
}

fn resolve_gh_var<'a>(state: &'a WalkState, word: &Word) -> Option<&'a str> {
    let name = word.var_name.as_deref()?;
    let val = state.vars.get(&var_key(state.shell, name))?.as_deref()?;
    is_gh_program(val).then_some(val)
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
        if record_var_assignment(cmd, state) {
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
        if let Some(target) = inspect_xargs_command(cmd, state) {
            targets.push(target);
            continue;
        }
        // Inspect shell wrappers like `bash -c 'gh ...'`, `pwsh -Command 'gh ...'`, `cmd /c ...`,
        // `Invoke-Expression '...'`, `eval 'gh ...'`. Also look inside `xargs ... bash -c 'gh ...'`.
        let wrapper_words = match parse_xargs(state.shell, &cmd.words) {
            Some(xargs) => &cmd.words[xargs.cmd_start..],
            None => &cmd.words,
        };
        if eval_depth < 4
            && let Some((inner_shell, script)) =
                extract_eval_script(state.shell, wrapper_words, cmd.stdin.as_ref())
        {
            match script {
                EvalScript::Static(code) => {
                    let sub_cmds = shell::parse(inner_shell, &code);
                    let prev_shell = state.shell;
                    state.shell = inner_shell;
                    walk_commands(&sub_cmds, state, targets, eval_depth + 1);
                    state.shell = prev_shell;
                }
                EvalScript::Words(words) => {
                    let mut sub_cmd = cmd.clone();
                    sub_cmd.words = words;
                    let prev_shell = state.shell;
                    state.shell = inner_shell;
                    walk_commands(&[sub_cmd], state, targets, eval_depth + 1);
                    state.shell = prev_shell;
                }
                EvalScript::Dynamic(raw) => {
                    if contains_gh_token(&raw) {
                        targets.push(GhTarget {
                            is_gist: false,
                            cwd: state.cwd.clone(),
                            repo: None,
                            texts: Vec::new(),
                            file_paths: Vec::new(),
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
    Words(Vec<Word>),
    Dynamic(String),
}

fn has_cmd_expansion(text: &str) -> bool {
    first_cmd_expansion(text).is_some()
}

fn first_cmd_expansion(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(end) = bytes[i + 1..].iter().position(|&b| b == b'%')
        {
            let inner = &bytes[i + 1..i + 1 + end];
            if !inner.is_empty()
                && (inner[0].is_ascii_alphabetic() || inner[0] == b'_')
                && inner
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Some(i);
            }
            i += end + 2;
            continue;
        }
        i += 1;
    }
    None
}

fn extract_eval_script(
    shell: Shell,
    words: &[Word],
    stdin: Option<&Input>,
) -> Option<(Shell, EvalScript)> {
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
    if base.eq_ignore_ascii_case("Invoke-Expression") || base.eq_ignore_ascii_case("iex") {
        let rest = &words[idx + 1..];
        let expr = if let Some(first) = rest.first() {
            if !first.is_dynamic() && first.text.eq_ignore_ascii_case("-Command") {
                rest.get(1)
            } else {
                Some(first)
            }
        } else {
            None
        };
        if let Some(code) = expr {
            return Some((
                Shell::PowerShell,
                if code.is_dynamic() {
                    EvalScript::Dynamic(code.text.clone())
                } else {
                    EvalScript::Static(code.text.clone())
                },
            ));
        }
        if let Some(Input::Text { text, dynamic, .. }) = stdin {
            return Some((
                Shell::PowerShell,
                if *dynamic {
                    EvalScript::Dynamic(text.clone())
                } else {
                    EvalScript::Static(text.clone())
                },
            ));
        }
        return None;
    }
    if base.eq_ignore_ascii_case("cmd") || base.eq_ignore_ascii_case("cmd.exe") {
        let mut i = idx + 1;
        while i < words.len() {
            let arg = &words[i];
            if arg.is_dynamic() {
                return None;
            }
            let flag = arg
                .text
                .strip_prefix("//")
                .or_else(|| arg.text.strip_prefix('/'))?;
            if flag.eq_ignore_ascii_case("c") || flag.eq_ignore_ascii_case("k") {
                let tail = &words[i + 1..];
                if tail.is_empty() {
                    return None;
                }
                if tail.len() == 1 {
                    let code = &tail[0];
                    // Use PowerShell parsing for Windows cmd strings so backslashes stay literal.
                    return Some((
                        Shell::PowerShell,
                        if code.is_dynamic() || has_cmd_expansion(&code.text) {
                            EvalScript::Dynamic(code.text.clone())
                        } else {
                            EvalScript::Static(code.text.clone())
                        },
                    ));
                }
                let mut inner_words = tail.to_vec();
                for word in &mut inner_words {
                    if let Some(at) = first_cmd_expansion(&word.text) {
                        word.mark_dynamic_at(at);
                    }
                }
                return Some((Shell::PowerShell, EvalScript::Words(inner_words)));
            }
            i += 1;
        }
        return None;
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
    if let Some(redir) = &cmd.stdout_redirect
        && !redir.dynamic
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

    // 2. Bash `tee [-a] file...` and file-replacing commands (`cp`, `mv`, `install`, `ln`, `sed -i`, ...)
    if state.shell == Shell::Bash {
        let base = prog.text.rsplit(['/', '\\']).next().unwrap_or(&prog.text);
        if base == "tee" {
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
        if matches!(base, "cp" | "mv" | "install" | "ln") {
            record_bash_file_transfer(state, base, rest);
            return;
        }
        if matches!(base, "sed" | "perl") {
            record_in_place_edit(state, base, rest);
            return;
        }
        if matches!(base, "dd" | "curl" | "wget" | "truncate") {
            record_bash_output_flag_write(state, base, rest);
            return;
        }
        if is_python_program(base) {
            record_python_write(state, base, rest);
            return;
        }
    }

    // 3. PowerShell `Set-Content` / `sc`, `Add-Content` / `ac`, `Out-File`, `Tee-Object`,
    //    `Copy-Item` / `cp` / `cpi`, `Move-Item` / `mv` / `mi`, `Rename-Item` / `ren` / `rni`,
    //    `New-Item` / `ni`, `Clear-Content` / `clc`, `curl`, `Invoke-WebRequest` / `iwr`, `python`
    if state.shell == Shell::PowerShell {
        let base = prog.text.rsplit(['/', '\\']).next().unwrap_or(&prog.text);
        let name = base
            .strip_suffix(".exe")
            .or_else(|| base.strip_suffix(".EXE"))
            .unwrap_or(base);
        if name.eq_ignore_ascii_case("curl") || name.eq_ignore_ascii_case("wget") {
            record_bash_output_flag_write(state, &name.to_ascii_lowercase(), rest);
            record_ps_outfile_write(state, name, rest);
            return;
        }
        if name.eq_ignore_ascii_case("Invoke-WebRequest")
            || name.eq_ignore_ascii_case("iwr")
            || name.eq_ignore_ascii_case("Invoke-RestMethod")
            || name.eq_ignore_ascii_case("irm")
        {
            record_ps_outfile_write(state, name, rest);
            return;
        }
        if is_python_program(base) {
            record_python_write(state, base, rest);
            return;
        }
        let name = prog.text.as_str();
        if name.eq_ignore_ascii_case("Copy-Item")
            || name.eq_ignore_ascii_case("cp")
            || name.eq_ignore_ascii_case("cpi")
            || name.eq_ignore_ascii_case("Move-Item")
            || name.eq_ignore_ascii_case("mv")
            || name.eq_ignore_ascii_case("mi")
        {
            let is_move = name.eq_ignore_ascii_case("Move-Item")
                || name.eq_ignore_ascii_case("mv")
                || name.eq_ignore_ascii_case("mi");
            record_ps_file_transfer(state, name, rest, is_move);
            return;
        }
        if name.eq_ignore_ascii_case("Rename-Item")
            || name.eq_ignore_ascii_case("ren")
            || name.eq_ignore_ascii_case("rni")
        {
            record_ps_rename(state, name, rest);
            return;
        }
        if name.eq_ignore_ascii_case("Clear-Content") || name.eq_ignore_ascii_case("clc") {
            record_ps_clear_content(state, rest);
            return;
        }
        if name.eq_ignore_ascii_case("New-Item") || name.eq_ignore_ascii_case("ni") {
            record_ps_new_item(state, rest);
            return;
        }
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

fn record_bash_file_transfer(state: &mut WalkState, prog: &str, args: &[Word]) {
    let mut target_dir: Option<Word> = None;
    let mut positionals: Vec<&Word> = Vec::new();
    let mut end_of_flags = false;
    let mut is_symlink = false;
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        if !end_of_flags
            && let Some(dir) = w.text.strip_prefix("--target-directory=")
            && !w.is_dynamic_at_or_before("--target-directory=".len() - 1)
        {
            target_dir = Some(Word {
                text: dir.to_string(),
                dynamic_from: w
                    .dynamic_from
                    .map(|at| at.saturating_sub("--target-directory=".len())),
                quoted: w.quoted,
                splits: w.splits,
                var_name: None,
            });
            i += 1;
            continue;
        }
        if !end_of_flags && !w.is_dynamic() {
            if w.text == "--" {
                end_of_flags = true;
                i += 1;
                continue;
            }
            if matches!(w.text.as_str(), "-t" | "--target-directory") {
                target_dir = args.get(i + 1).cloned();
                i += 2;
                continue;
            }
            if prog == "ln" && matches!(w.text.as_str(), "-s" | "--symbolic") {
                is_symlink = true;
                i += 1;
                continue;
            }
            if prog == "ln"
                && w.text.starts_with('-')
                && !w.text.starts_with("--")
                && w.text.contains('s')
            {
                is_symlink = true;
                i += 1;
                continue;
            }
            let takes_value = matches!(w.text.as_str(), "-S" | "--suffix")
                || (prog == "install"
                    && matches!(
                        w.text.as_str(),
                        "-o" | "--owner" | "-g" | "--group" | "-m" | "--mode"
                    ));
            if takes_value {
                i += 2;
                continue;
            }
            if w.text.starts_with('-') && w.text != "-" {
                i += 1;
                continue;
            }
        }
        positionals.push(w);
        i += 1;
    }

    if let Some(dir) = &target_dir {
        if !positionals.is_empty() {
            record_file_transfer(
                state,
                prog,
                &positionals,
                dir,
                true,
                prog == "mv",
                is_symlink,
            );
        }
        return;
    }
    if positionals.len() < 2 {
        return;
    }
    let (sources, dest) = positionals.split_at(positionals.len() - 1);
    record_file_transfer(
        state,
        prog,
        sources,
        dest[0],
        sources.len() > 1,
        prog == "mv",
        is_symlink,
    );
}

fn record_in_place_edit(state: &mut WalkState, prog: &str, args: &[Word]) {
    let mut in_place = false;
    let mut has_explicit_expr = false;
    let mut positionals: Vec<&Word> = Vec::new();
    let mut end_of_flags = false;
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        if !end_of_flags && !w.is_dynamic() {
            if w.text == "--" {
                end_of_flags = true;
                i += 1;
                continue;
            }
            if w.text == "-i"
                || w.text.starts_with("--in-place")
                || (w.text.starts_with("-i") && !w.text.starts_with("--"))
            {
                in_place = true;
                i += 1;
                continue;
            }
            if matches!(w.text.as_str(), "-e" | "-f" | "--expression" | "--file") {
                has_explicit_expr = true;
                i += 2;
                continue;
            }
            if w.text.starts_with('-') {
                i += 1;
                continue;
            }
        }
        positionals.push(w);
        i += 1;
    }
    if !in_place {
        return;
    }
    let files = if has_explicit_expr {
        positionals.as_slice()
    } else if positionals.len() >= 2 {
        &positionals[1..]
    } else {
        return;
    };
    for file in files {
        if !file.is_dynamic()
            && let Some(full) = resolve_path(state.shell, &file.text, state.cwd.as_deref())
        {
            state.written.insert(
                path_key(&full),
                WrittenFile::Unknown {
                    reason: format!(
                        "{} is modified in place earlier in this command by {prog}",
                        file.text
                    ),
                },
            );
        }
    }
}

fn record_bash_output_flag_write(state: &mut WalkState, prog: &str, args: &[Word]) {
    let mut targets: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        if prog == "dd" {
            if let Some(out) = w.text.strip_prefix("of=")
                && !w.is_dynamic_at_or_before(2)
                && !out.is_empty()
                && !w.is_dynamic()
            {
                targets.push(out);
            }
        } else if prog == "curl" {
            const CURL_BOOL_SHORTS: &[char] = &[
                's', 'S', 'L', 'f', 'i', 'I', 'v', 'k', '4', '6', 'g', 'N', 'q', 'O', 'G', 'J',
                'a', 'l', 'n', 'B', 'Z',
            ];
            if !w.is_dynamic() && w.text == "--" {
                break;
            }
            if let Some((_, Some(val))) =
                take_flag_value(args, &mut i, &["--output"], Some('o'), CURL_BOOL_SHORTS)
            {
                if !val.dynamic && !val.text.is_empty() {
                    targets.push(val.text);
                }
                continue;
            }
        } else if prog == "wget" {
            if !w.is_dynamic() && matches!(w.text.as_str(), "-O" | "--output-document") {
                if let Some(next) = args.get(i + 1)
                    && !next.is_dynamic()
                {
                    targets.push(&next.text);
                }
                i += 2;
                continue;
            }
            if let Some(out) = w.text.strip_prefix("--output-document=")
                && !w.is_dynamic()
                && !out.is_empty()
            {
                targets.push(out);
            }
        } else if prog == "truncate" {
            if !w.is_dynamic() && matches!(w.text.as_str(), "-s" | "--size" | "-r" | "--reference")
            {
                i += 2;
                continue;
            }
            if !w.is_dynamic() && !w.text.starts_with('-') {
                targets.push(&w.text);
            }
        }
        i += 1;
    }
    for raw in targets {
        if raw != "-"
            && let Some(full) = resolve_path(state.shell, raw, state.cwd.as_deref())
        {
            state.written.insert(
                path_key(&full),
                WrittenFile::Unknown {
                    reason: format!(
                        "{raw} is written earlier in this command by {prog}, which LastLook cannot read"
                    ),
                },
            );
        }
    }
}

fn is_python_program(base: &str) -> bool {
    let lower = base.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    if stem == "py" {
        return true;
    }
    stem.strip_prefix("python").is_some_and(|rest| {
        rest.is_empty() || rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    })
}

fn record_ps_outfile_write(state: &mut WalkState, prog: &str, args: &[Word]) {
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        if !w.is_dynamic() && w.text.eq_ignore_ascii_case("-OutFile") {
            if let Some(next) = args.get(i + 1)
                && !next.is_dynamic()
                && !next.text.is_empty()
                && let Some(full) = resolve_path(state.shell, &next.text, state.cwd.as_deref())
            {
                state.written.insert(
                    path_key(&full),
                    WrittenFile::Unknown {
                        reason: format!(
                            "{} is written earlier in this command by {prog}, which LastLook cannot read",
                            next.text
                        ),
                    },
                );
            }
            i += 2;
            continue;
        }
        i += 1;
    }
}

fn record_python_write(state: &mut WalkState, prog: &str, args: &[Word]) {
    use std::sync::OnceLock;
    static OPEN_RE: OnceLock<regex::Regex> = OnceLock::new();
    static PATH_WRITE_RE: OnceLock<regex::Regex> = OnceLock::new();

    let mut i = 0;
    let mut code = None;
    while i < args.len() {
        if !args[i].is_dynamic() && args[i].text == "-c" {
            code = args.get(i + 1).map(|w| w.text.as_str());
            break;
        }
        i += 1;
    }
    let Some(code) = code else {
        return;
    };
    let open_re = OPEN_RE.get_or_init(|| {
        regex::Regex::new(
            r#"open\(\s*(?:'([^'\r\n]+)'|"([^"\r\n]+)")\s*,\s*(?:mode\s*=\s*)?(?:'([^'\r\n]+)'|"([^"\r\n]+)")"#,
        )
        .expect("valid open regex")
    });
    let path_write_re = PATH_WRITE_RE.get_or_init(|| {
        regex::Regex::new(
            r#"Path\(\s*(?:'([^'\r\n]+)'|"([^"\r\n]+)")\s*\)\.(?:write_text|write_bytes)\s*\("#,
        )
        .expect("valid pathlib write regex")
    });

    let mut written = Vec::new();
    for cap in open_re.captures_iter(code) {
        let path = cap.get(1).or_else(|| cap.get(2)).map(|m| m.as_str());
        let mode = cap.get(3).or_else(|| cap.get(4)).map(|m| m.as_str());
        if let (Some(path), Some(mode)) = (path, mode)
            && mode.bytes().any(|b| matches!(b, b'w' | b'a' | b'x' | b'+'))
        {
            written.push(path);
        }
    }
    for cap in path_write_re.captures_iter(code) {
        if let Some(path) = cap.get(1).or_else(|| cap.get(2)).map(|m| m.as_str()) {
            written.push(path);
        }
    }
    for raw in written {
        if let Some(full) = resolve_path(state.shell, raw, state.cwd.as_deref()) {
            state.written.insert(
                path_key(&full),
                WrittenFile::Unknown {
                    reason: format!(
                        "{raw} is written earlier in this command by {prog}, which LastLook cannot read"
                    ),
                },
            );
        }
    }
}

fn record_ps_file_transfer(state: &mut WalkState, prog: &str, args: &[Word], is_move: bool) {
    let mut src: Option<&Word> = None;
    let mut dst: Option<&Word> = None;
    let mut positionals: Vec<&Word> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        if !w.is_dynamic() && w.text.starts_with('-') {
            if w.text.eq_ignore_ascii_case("-Path") || w.text.eq_ignore_ascii_case("-LiteralPath") {
                src = args.get(i + 1);
                i += 2;
                continue;
            }
            if w.text.eq_ignore_ascii_case("-Destination") {
                dst = args.get(i + 1);
                i += 2;
                continue;
            }
            if w.text.eq_ignore_ascii_case("-Filter")
                || w.text.eq_ignore_ascii_case("-Include")
                || w.text.eq_ignore_ascii_case("-Exclude")
                || w.text.eq_ignore_ascii_case("-Credential")
                || w.text.eq_ignore_ascii_case("-Scope")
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
    let mut pos = positionals.into_iter();
    let src_word = src.or_else(|| pos.next());
    let dst_word = dst.or_else(|| pos.next());
    if let (Some(s), Some(d)) = (src_word, dst_word) {
        record_file_transfer(state, prog, &[s], d, false, is_move, false);
    }
}

fn record_ps_rename(state: &mut WalkState, prog: &str, args: &[Word]) {
    let mut src: Option<&Word> = None;
    let mut new_name: Option<&Word> = None;
    let mut positionals: Vec<&Word> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        if !w.is_dynamic() && w.text.starts_with('-') {
            if w.text.eq_ignore_ascii_case("-Path") || w.text.eq_ignore_ascii_case("-LiteralPath") {
                src = args.get(i + 1);
                i += 2;
                continue;
            }
            if w.text.eq_ignore_ascii_case("-NewName") {
                new_name = args.get(i + 1);
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        positionals.push(w);
        i += 1;
    }
    let mut pos = positionals.into_iter();
    let Some(s) = src.or_else(|| pos.next()) else {
        return;
    };
    let Some(n) = new_name.or_else(|| pos.next()) else {
        return;
    };
    if s.is_dynamic() || n.is_dynamic() {
        return;
    }
    let Some(src_full) = resolve_path(state.shell, &s.text, state.cwd.as_deref()) else {
        return;
    };
    let dst_full = clean_path(&src_full.parent().unwrap_or(Path::new(".")).join(&n.text));
    let src_key = path_key(&src_full);
    let dst_key = path_key(&dst_full);
    let entry = match state.written.get(&src_key).cloned() {
        Some(WrittenFile::Unknown { .. }) => WrittenFile::Unknown {
            reason: format!(
                "{} was renamed earlier in this command by {prog} with content LastLook cannot read",
                n.text
            ),
        },
        Some(other) => other,
        None => WrittenFile::FromDisk {
            path: src_full.clone(),
            display_source: s.text.clone(),
            display_target: n.text.clone(),
            via: prog.to_string(),
        },
    };
    state.written.insert(dst_key.clone(), entry);
    if src_key != dst_key {
        state.written.insert(
            src_key,
            WrittenFile::Unknown {
                reason: format!("{} was renamed earlier in this command by {prog}", s.text),
            },
        );
    }
}

fn record_ps_clear_content(state: &mut WalkState, args: &[Word]) {
    let mut path_word: Option<&Word> = None;
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        if !w.is_dynamic() && w.text.starts_with('-') {
            if w.text.eq_ignore_ascii_case("-Path") || w.text.eq_ignore_ascii_case("-LiteralPath") {
                path_word = args.get(i + 1);
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if path_word.is_none() {
            path_word = Some(w);
        }
        i += 1;
    }
    if let Some(p) = path_word
        && !p.is_dynamic()
        && let Some(full) = resolve_path(state.shell, &p.text, state.cwd.as_deref())
    {
        state.written.insert(
            path_key(&full),
            WrittenFile::Known {
                text: String::new(),
                dynamic: false,
            },
        );
    }
}

fn record_ps_new_item(state: &mut WalkState, args: &[Word]) {
    let mut path_word: Option<&Word> = None;
    let mut value_word: Option<&Word> = None;
    let mut is_dir = false;
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        if !w.is_dynamic() && w.text.starts_with('-') {
            if w.text.eq_ignore_ascii_case("-Path") || w.text.eq_ignore_ascii_case("-Name") {
                path_word = args.get(i + 1);
                i += 2;
                continue;
            }
            if w.text.eq_ignore_ascii_case("-Value") {
                value_word = args.get(i + 1);
                i += 2;
                continue;
            }
            if w.text.eq_ignore_ascii_case("-ItemType") {
                if let Some(t) = args.get(i + 1)
                    && t.text.eq_ignore_ascii_case("Directory")
                {
                    is_dir = true;
                }
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if path_word.is_none() {
            path_word = Some(w);
        }
        i += 1;
    }
    if is_dir {
        return;
    }
    if let Some(p) = path_word
        && !p.is_dynamic()
        && let Some(full) = resolve_path(state.shell, &p.text, state.cwd.as_deref())
    {
        let content = value_word
            .map(|v| (v.text.clone(), v.is_dynamic()))
            .unwrap_or_else(|| (String::new(), false));
        store_written(
            &mut state.written,
            path_key(&full),
            &full,
            &p.text,
            false,
            Some(content),
        );
    }
}

fn record_file_transfer(
    state: &mut WalkState,
    prog: &str,
    sources: &[&Word],
    dest_word: &Word,
    force_dir: bool,
    is_move: bool,
    is_symlink: bool,
) {
    if dest_word.is_dynamic() {
        return;
    }
    let Some(dest_full) = resolve_path(state.shell, &dest_word.text, state.cwd.as_deref()) else {
        return;
    };
    let dest_is_dir = force_dir || dest_word.text.ends_with(['/', '\\']) || dest_full.is_dir();

    for src in sources {
        let is_glob = !src.quoted && src.text.contains(['*', '?', '[']);
        if src.is_dynamic() || is_glob {
            if !dest_is_dir {
                state.written.insert(
                    path_key(&dest_full),
                    WrittenFile::Unknown {
                        reason: format!(
                            "{} is replaced earlier in this command by {prog} with content LastLook cannot read",
                            dest_word.text
                        ),
                    },
                );
            }
            continue;
        }
        let src_name = Path::new(&src.text).file_name();
        let (target_full, display_target) = if dest_is_dir {
            let Some(name) = src_name else {
                continue;
            };
            let base = dest_word.text.trim_end_matches(['/', '\\']);
            (
                clean_path(&dest_full.join(name)),
                format!("{base}/{}", name.to_string_lossy()),
            )
        } else {
            (dest_full.clone(), dest_word.text.clone())
        };
        let src_base = if is_symlink {
            target_full.parent()
        } else {
            state.cwd.as_deref()
        };
        let Some(src_full) = resolve_path(state.shell, &src.text, src_base) else {
            state.written.insert(
                path_key(&target_full),
                WrittenFile::Unknown {
                    reason: format!(
                        "{display_target} is replaced earlier in this command by {prog} with content LastLook cannot read"
                    ),
                },
            );
            continue;
        };
        let src_key = path_key(&src_full);
        let target_key = path_key(&target_full);
        let entry = match state.written.get(&src_key).cloned() {
            Some(WrittenFile::Unknown { .. }) => WrittenFile::Unknown {
                reason: format!(
                    "{display_target} is replaced earlier in this command by {prog} with content LastLook cannot read"
                ),
            },
            Some(other) => other,
            None => WrittenFile::FromDisk {
                path: src_full.clone(),
                display_source: src.text.clone(),
                display_target,
                via: prog.to_string(),
            },
        };
        state.written.insert(target_key.clone(), entry);
        if is_move && src_key != target_key {
            state.written.insert(
                src_key,
                WrittenFile::Unknown {
                    reason: format!("{} was moved earlier in this command by {prog}", src.text),
                },
            );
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
                    Some(WrittenFile::FromDisk { path, .. }) => match read_disk_text(path) {
                        Ok(old) => text = format!("{old}\n{text}"),
                        Err(_) => dynamic = true,
                    },
                    Some(WrittenFile::Unknown { .. }) => {
                        dynamic = true;
                    }
                    None => {
                        if let Ok(old) = read_disk_text(full) {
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
/// Steps over `sudo`, `winpty` or `stdbuf` and its own options, to the command that it runs.
fn skip_wrapper(words: &[Word], at: usize) -> Option<usize> {
    let word = &words[at];
    if word.is_dynamic() {
        return None;
    }
    let base = word.text.rsplit(['/', '\\']).next()?.to_ascii_lowercase();
    // The options whose value can be the next word.
    let (shorts, longs): (&str, &[&str]) = match base.strip_suffix(".exe").unwrap_or(&base) {
        "sudo" => (
            "CDghpRrTtUu",
            &[
                "--chdir",
                "--chroot",
                "--close-from",
                "--command-timeout",
                "--group",
                "--host",
                "--other-user",
                "--prompt",
                "--role",
                "--type",
                "--user",
            ],
        ),
        "stdbuf" => ("ioe", &["--input", "--output", "--error"]),
        "winpty" => ("", &[]),
        _ => return None,
    };
    let mut i = at + 1;
    while let Some(option) = words.get(i) {
        let text = option.text.as_str();
        if option.is_dynamic_at_or_before(0) || !text.starts_with('-') {
            break;
        }
        i += 1;
        if text == "--" {
            break;
        }
        let takes_next = if text.starts_with("--") {
            longs.contains(&text)
        } else {
            // In `-nu root` the value follows. In `-uroot` it is already there.
            !option.is_dynamic()
                && text[1..].find(|c| shorts.contains(c)).map(|p| p + 2) == Some(text.len())
        };
        if takes_next {
            i += 1;
        }
    }
    Some(i)
}

fn skip_command_prefixes(shell: Shell, words: &[Word]) -> Option<usize> {
    let mut i = 0;
    while i < words.len() {
        let w = &words[i];
        if let Some(next) = skip_wrapper(words, i) {
            i = next;
            continue;
        }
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
                    "if" | "while"
                        | "until"
                        | "then"
                        | "do"
                        | "else"
                        | "elif"
                        | "!"
                        | "coproc"
                        | "nohup"
                        | "builtin"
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

struct XargsInfo<'a> {
    replace: Option<&'a str>,
    cmd_start: usize,
}

fn parse_xargs(shell: Shell, words: &[Word]) -> Option<XargsInfo<'_>> {
    let idx = skip_command_prefixes(shell, words)?;
    let w = words.get(idx)?;
    if w.is_dynamic() {
        return None;
    }
    let base = w.text.rsplit(['/', '\\']).next().unwrap_or(&w.text);
    if base != "xargs" && !base.eq_ignore_ascii_case("xargs.exe") {
        return None;
    }

    let mut i = idx + 1;
    let mut replace: Option<&str> = None;
    while i < words.len() {
        let arg = &words[i];
        if arg.is_dynamic() {
            return None;
        }
        let a = arg.text.as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if !a.starts_with('-') || a == "-" {
            break;
        }
        if a == "-I" {
            replace = words.get(i + 1).map(|w| w.text.as_str());
            i += 2;
            continue;
        }
        if let Some(rest) = a.strip_prefix("-I") {
            replace = Some(rest);
            i += 1;
            continue;
        }
        if a == "-i" || a == "--replace" {
            replace = Some("{}");
            i += 1;
            continue;
        }
        if let Some(rest) = a.strip_prefix("-i") {
            replace = Some(if rest.is_empty() { "{}" } else { rest });
            i += 1;
            continue;
        }
        if let Some(rest) = a.strip_prefix("--replace=") {
            replace = Some(if rest.is_empty() { "{}" } else { rest });
            i += 1;
            continue;
        }
        if matches!(
            a,
            "-a" | "--arg-file"
                | "-d"
                | "--delimiter"
                | "-E"
                | "-L"
                | "--max-lines"
                | "-n"
                | "--max-args"
                | "-P"
                | "--max-procs"
                | "-s"
                | "--max-chars"
                | "--process-slot-var"
        ) {
            i += 2;
            continue;
        }
        i += 1;
    }

    (i < words.len()).then_some(XargsInfo {
        replace,
        cmd_start: i,
    })
}

fn inspect_xargs_command(cmd: &Command, state: &WalkState) -> Option<GhTarget> {
    let xargs = parse_xargs(state.shell, &cmd.words)?;
    let mut effective_words = cmd.words[xargs.cmd_start..].to_vec();
    if let Some(repl) = xargs.replace.filter(|r| !r.is_empty()) {
        for w in &mut effective_words {
            if let Some(pos) = w.text.find(repl) {
                w.mark_dynamic_at(pos);
            }
        }
    }
    let gh_idx = find_gh_index(state, &effective_words)?;
    if effective_words[gh_idx + 1..]
        .iter()
        .any(|w| !w.is_dynamic() && matches!(w.text.as_str(), "--help" | "-h"))
    {
        return None;
    }

    let mut effective_cmd = cmd.clone();
    effective_cmd.words = effective_words;
    effective_cmd.stdin = None; // stdin feeds xargs arguments, not gh's own stdin.

    let inspected = inspect_gh_command(&effective_cmd, state);
    if xargs.replace.is_some() {
        return inspected;
    }

    let read_only = is_known_read_only_gh(&effective_cmd.words[gh_idx + 1..]);
    if read_only && inspected.is_none() {
        return None;
    }

    let note = "xargs passes arguments to gh from standard input, which LastLook does not evaluate"
        .to_string();
    match inspected {
        Some(mut target) => {
            target.unchecked.push(note);
            Some(target)
        }
        None => Some(GhTarget {
            is_gist: false,
            cwd: state.cwd.clone(),
            repo: None,
            texts: Vec::new(),
            file_paths: Vec::new(),
            unchecked: vec![note],
        }),
    }
}

fn is_known_read_only_gh(args: &[Word]) -> bool {
    let mut positional: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        if w.is_dynamic() {
            return false;
        }
        if matches!(w.text.as_str(), "-R" | "--repo") {
            i += 2;
            continue;
        }
        if w.text.starts_with('-') {
            i += 1;
            continue;
        }
        positional.push(&w.text);
        if positional.len() == 2 {
            break;
        }
        i += 1;
    }
    if positional.first() == Some(&"api") {
        let mut method: Option<&str> = None;
        let mut j = 0;
        while j < args.len() {
            let w = &args[j];
            if w.is_dynamic() {
                return false;
            }
            if matches!(w.text.as_str(), "-X" | "--method") {
                method = args.get(j + 1).map(|v| v.text.as_str());
                j += 2;
                continue;
            }
            if let Some(m) = w.text.strip_prefix("--method=") {
                method = Some(m);
            } else if let Some(m) = w.text.strip_prefix("-X") {
                method = Some(m);
            }
            j += 1;
        }
        return method
            .is_some_and(|m| m.eq_ignore_ascii_case("GET") || m.eq_ignore_ascii_case("HEAD"));
    }
    matches!(
        positional.as_slice(),
        [
            "auth" | "status" | "version" | "completion" | "config" | "help",
            ..,
        ] | ["pr", "list" | "view" | "status" | "checks" | "diff"]
            | ["issue", "list" | "view" | "status"]
            | ["release", "list" | "view"]
            | ["repo", "list" | "view"]
            | ["gist", "list" | "view"]
            | ["label", "list" | "view"]
            | ["project", "list" | "view" | "field-list" | "item-list"]
            | ["workflow", "list" | "view"]
    )
}

fn find_gh_index(state: &WalkState, words: &[Word]) -> Option<usize> {
    let idx = skip_command_prefixes(state.shell, words)?;
    let w = words.get(idx)?;
    if !w.is_dynamic() && is_gh_program(&w.text) {
        return Some(idx);
    }
    resolve_gh_var(state, w).map(|_| idx)
}

fn inspect_gh_command(cmd: &Command, state: &WalkState) -> Option<GhTarget> {
    let start = find_gh_index(state, &cmd.words)?;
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
        is_gist: false,
        cwd: state.cwd.clone(),
        repo: None,
        texts: Vec::new(),
        file_paths: Vec::new(),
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
            "gh subcommand uses a shell variable, splat or command substitution, which LastLook does not expand"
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
                "pr" | "issue" | "release" | "gist" | "repo" | "label" | "project" | "workflow"
            ) {
                target.unchecked.push(format!(
                    "gh {} subcommand uses a shell variable, splat or command substitution, which LastLook does not expand",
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
            ("release", "create" | "new" | "upload") => GhAction::ReleaseFiles,
            ("release", "edit") => GhAction::Release,
            ("gist", "create" | "new") => GhAction::GistCreate,
            ("gist", "edit") => GhAction::GistEdit,
            ("repo", "create" | "new" | "edit") => GhAction::RepoDesc,
            ("label", "create") => GhAction::Label { is_edit: false },
            ("label", "edit") => GhAction::Label { is_edit: true },
            ("project", "create" | "edit" | "item-create" | "item-edit") => GhAction::Project,
            ("workflow", "run") => GhAction::WorkflowRun,
            _ => return None,
        }
    };

    match action {
        GhAction::Api => {
            if !extract_api(&remaining, cmd.stdin.as_ref(), state, &mut target) {
                return None;
            }
        }
        GhAction::WorkflowRun => {
            if !extract_workflow_run(&remaining, cmd.stdin.as_ref(), state, &mut target) {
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
        | GhAction::ReleaseFiles
        | GhAction::RepoDesc
        | GhAction::Label { .. }
        | GhAction::Project => {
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
        target
            .texts
            .push(TextItem::plain(flag.to_string(), val.text.to_string()));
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
                target
                    .texts
                    .push(TextItem::plain((*label).to_string(), text));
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

fn read_disk_text(full: &Path) -> Result<String, &'static str> {
    let meta = fs::metadata(full).map_err(|_| "could not be read")?;
    if !meta.is_file() {
        return Err("is not a regular file");
    }
    if meta.len() > MAX_FILE {
        return Err("is over 10 MB and was skipped");
    }
    let bytes = fs::read(full).map_err(|_| "could not be read")?;
    scan::decode(&bytes).ok_or("is not plain text")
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
                    target
                        .texts
                        .push(TextItem::plain(raw_path.to_string(), text));
                }
                if *dynamic {
                    target.unchecked.push(format!(
                        "{raw_path} is written earlier in this command using shell expansion"
                    ));
                }
            }
            WrittenFile::FromDisk {
                path,
                display_source,
                display_target,
                via,
            } => match read_disk_text(path) {
                Ok(decoded) => {
                    let text = if json_mode {
                        extract_json_strings(&decoded).unwrap_or(decoded)
                    } else {
                        decoded
                    };
                    target
                        .texts
                        .push(TextItem::plain(raw_path.to_string(), text));
                }
                Err(why) => {
                    target.unchecked.push(format!(
                        "{display_target} was replaced earlier in this command by {via} from {display_source}, which {why}"
                    ));
                }
            },
            WrittenFile::Unknown { reason } => {
                target.unchecked.push(reason.clone());
            }
        }
        return;
    }

    let decoded = match read_disk_text(&full) {
        Ok(text) => text,
        Err(why) => {
            target.unchecked.push(format!("{flag} {raw_path} {why}"));
            return;
        }
    };
    let text = if json_mode {
        extract_json_strings(&decoded).unwrap_or(decoded)
    } else {
        decoded
    };
    target
        .texts
        .push(TextItem::plain(raw_path.to_string(), text));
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
    // The tag, then the files (or label name for `gh label`).
    let mut release: Vec<&Word> = Vec::new();
    let mut label_name_seen = false;
    let mut i = 0;
    while i < args.len() {
        if !args[i].is_dynamic() && args[i].text == "--" {
            release.extend(&args[i + 1..]);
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
                if skip_non_text_flag(
                    state.shell,
                    args,
                    &mut i,
                    bools,
                    &[
                        (&["--base"], Some('B')),
                        (&["--head"], Some('H')),
                        (&["--milestone"], Some('m')),
                        (
                            &["--assignee", "--add-assignee", "--remove-assignee"],
                            Some('a'),
                        ),
                        (&["--label", "--add-label", "--remove-label"], Some('l')),
                        (
                            &["--reviewer", "--add-reviewer", "--remove-reviewer"],
                            Some('r'),
                        ),
                        (
                            &["--project", "--add-project", "--remove-project"],
                            Some('p'),
                        ),
                    ],
                ) {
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
                if skip_non_text_flag(
                    state.shell,
                    args,
                    &mut i,
                    bools,
                    &[(&["--match-head-commit"], None)],
                ) {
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
                if skip_non_text_flag(
                    state.shell,
                    args,
                    &mut i,
                    bools,
                    &[(&["--reason"], Some('r'))],
                ) {
                    continue;
                }
            }
            GhAction::Release | GhAction::ReleaseFiles => {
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
                if skip_non_text_flag(
                    state.shell,
                    args,
                    &mut i,
                    bools,
                    &[(
                        &["--target", "--discussion-category", "--notes-start-tag"],
                        None,
                    )],
                ) {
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
                if skip_non_text_flag(
                    state.shell,
                    args,
                    &mut i,
                    bools,
                    &[(
                        &[
                            "--homepage",
                            "--license",
                            "--gitignore",
                            "--team",
                            "--source",
                            "--remote",
                            "--default-branch",
                        ],
                        None,
                    )],
                ) {
                    continue;
                }
            }
            GhAction::Label { is_edit } => {
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--description"], Some('d'), bools)
                {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if is_edit
                    && let Some((flag, val)) =
                        take_flag_value(args, &mut i, &["--name"], Some('n'), bools)
                {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if skip_non_text_flag(
                    state.shell,
                    args,
                    &mut i,
                    bools,
                    &[(&["--color"], Some('c'))],
                ) {
                    continue;
                }
            }
            GhAction::Project => {
                if let Some((flag, val)) = take_flag_value(
                    args,
                    &mut i,
                    &["--title", "--readme", "--body", "--text", "--value"],
                    None,
                    bools,
                ) {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if let Some((flag, val)) =
                    take_flag_value(args, &mut i, &["--description"], Some('d'), bools)
                {
                    push_inline_value(&flag, val, target);
                    continue;
                }
                if skip_non_text_flag(
                    state.shell,
                    args,
                    &mut i,
                    bools,
                    &[
                        (
                            &[
                                "--owner",
                                "--visibility",
                                "--field",
                                "--field-id",
                                "--id",
                                "--project-id",
                                "--single-select-option-id",
                                "--iteration-id",
                                "--date",
                                "--number",
                                "--url",
                                "--format",
                            ],
                            None,
                        ),
                        (&["--jq"], Some('q')),
                        (&["--template"], Some('t')),
                    ],
                ) {
                    continue;
                }
            }
            GhAction::GistCreate | GhAction::GistEdit | GhAction::WorkflowRun | GhAction::Api => {
                unreachable!()
            }
        }

        let is_option = !args[i].is_dynamic_at_or_before(0) && args[i].text.starts_with('-');
        if matches!(action, GhAction::Label { .. }) && !is_option && !label_name_seen {
            label_name_seen = true;
            push_inline_value(
                "label name",
                Some(FlagValue {
                    text: &args[i].text,
                    dynamic: args[i].is_dynamic(),
                }),
                target,
            );
            i += 1;
            continue;
        }
        if matches!(action, GhAction::ReleaseFiles) && !is_option {
            release.push(&args[i]);
            // The files are read below.
            if release.len() > 1 {
                i += 1;
                continue;
            }
        }
        if args[i].is_dynamic() && !args[i].stays_one_argument() {
            target.unchecked.push(
                "an argument uses a shell variable, splat or command substitution, which LastLook does not expand"
                    .into(),
            );
        }
        i += 1;
    }
    if matches!(action, GhAction::ReleaseFiles) {
        for file in release.into_iter().skip(1) {
            check_release_file(file, state, target);
        }
    }
}

/// Reads one `path` or `path#label` that `gh release` attaches. The label is shown on the page.
fn check_release_file(word: &Word, state: &WalkState, target: &mut GhTarget) {
    if word.is_dynamic() {
        target.unchecked.push(
            "a release file argument uses shell expansion, which LastLook does not evaluate".into(),
        );
        return;
    }
    let (path, label) = match word.text.split_once('#') {
        Some((path, label)) if !path.is_empty() => (path, label),
        _ => (word.text.as_str(), ""),
    };
    if !label.is_empty() {
        target
            .texts
            .push(TextItem::plain("release file label".into(), label.into()));
    }
    // gh also expands a quoted pattern itself.
    let is_there =
        || resolve_path(state.shell, path, state.cwd.as_deref()).is_some_and(|full| full.is_file());
    if path.contains(['*', '?', '[']) && !is_there() {
        target
            .unchecked
            .push(format!("release file pattern {path} was not expanded"));
        return;
    }
    if let Some(name) = path.rsplit(['/', '\\']).next() {
        target.file_paths.push(name.into());
    }
    let before = target.texts.len();
    read_and_push_file("release file", path, state, false, target);
    for text in &mut target.texts[before..] {
        text.is_file = true;
    }
}

/// Consumes a flag whose value cannot contain published prose (such as `--match-head-commit`).
/// PowerShell splatting (`@args`) is NOT skipped because a splat can expand into text flags.
fn skip_non_text_flag(
    shell: Shell,
    args: &[Word],
    idx: &mut usize,
    bools: &[char],
    flags: &[(&[&str], Option<char>)],
) -> bool {
    let saved = *idx;
    for &(long, short) in flags {
        if let Some((_, val)) = take_flag_value(args, idx, long, short, bools) {
            if let Some(v) = val
                && shell == Shell::PowerShell
                && v.dynamic
                && v.text.starts_with('@')
            {
                *idx = saved;
                return false;
            }
            return true;
        }
    }
    false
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
        if skip_non_text_flag(
            state.shell,
            args,
            &mut i,
            bools,
            &[(&["--filename", "--remove"], Some('f'))],
        ) {
            continue;
        }
        if args[i].is_dynamic() {
            target.unchecked.push(
                "an argument uses a shell variable, splat or command substitution, which LastLook does not expand"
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
    let mut method_is_dynamic = false;
    let mut has_input = false;
    let mut has_dynamic_arg = false;
    let mut has_dynamic_address = false;
    let mut fields: Vec<(String, bool, Option<FlagValue<'_>>)> = Vec::new();
    let mut input_files: Vec<(String, Option<FlagValue<'_>>)> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        if !args[i].is_dynamic() && args[i].text == "--" {
            break;
        }
        if let Some((_, val)) = take_flag_value(args, &mut i, &["--method"], Some('X'), bools) {
            if let Some(v) = val {
                method_is_dynamic = v.dynamic;
                method = (!v.dynamic).then(|| v.text.to_string());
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
        // These only choose how the request is made or how the answer is shown.
        let from = i;
        if skip_non_text_flag(
            state.shell,
            args,
            &mut i,
            bools,
            &[
                (&["--jq"], Some('q')),
                (&["--template"], Some('t')),
                (&["--header"], Some('H')),
                (&["--preview"], Some('p')),
                (&["--hostname", "--cache"], None),
            ],
        ) {
            has_dynamic_arg |= args[from..i].iter().any(|w| w.splits);
            continue;
        }
        if args[i].stays_one_argument() {
            has_dynamic_address = true;
        } else if args[i].is_dynamic() {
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
        // Without a body, an address can only carry text in a request that changes something.
        let changes = method_is_dynamic
            || method
                .as_deref()
                .is_some_and(|m| !m.eq_ignore_ascii_case("DELETE"));
        if (has_dynamic_arg || (has_dynamic_address && changes))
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

    push_key_value_fields(fields, stdin, state, target);

    true
}

fn push_key_value_fields(
    fields: Vec<(String, bool, Option<FlagValue<'_>>)>,
    stdin: Option<&Input>,
    state: &WalkState,
    target: &mut GhTarget,
) {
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
            target
                .texts
                .push(TextItem::plain(label.clone(), value_text.to_string()));
        }
        if val.dynamic {
            target.unchecked.push(format!(
                "{label} uses a shell variable or command substitution, which LastLook does not expand"
            ));
        }
    }
}

/// Returns true only when `gh workflow run` passes inputs (via `-f`, `-F`, `--json`, or dynamic args).
fn extract_workflow_run(
    args: &[Word],
    stdin: Option<&Input>,
    state: &WalkState,
    target: &mut GhTarget,
) -> bool {
    let bools = GhAction::WorkflowRun.bool_short_flags();
    let mut has_json = false;
    let mut has_dynamic_arg = false;
    let mut fields: Vec<(String, bool, Option<FlagValue<'_>>)> = Vec::new();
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
        if let Some((flag, val)) = take_flag_value(args, &mut i, &["--raw-field"], Some('f'), bools)
        {
            fields.push((flag, false, val));
            continue;
        }
        if let Some((flag, val)) = take_flag_value(args, &mut i, &["--field"], Some('F'), bools) {
            fields.push((flag, true, val));
            continue;
        }
        if !args[i].is_dynamic() && (args[i].text == "--json" || args[i].text == "--json=true") {
            has_json = true;
            i += 1;
            continue;
        }
        let from = i;
        if skip_non_text_flag(state.shell, args, &mut i, bools, &[(&["--ref"], Some('r'))]) {
            has_dynamic_arg |= args[from..i].iter().any(|w| w.splits);
            continue;
        }
        if args[i].is_dynamic() && !args[i].stays_one_argument() {
            has_dynamic_arg = true;
        }
        i += 1;
    }

    if !has_json && fields.is_empty() {
        if has_dynamic_arg {
            target.unchecked.push(
                "gh workflow run arguments use a shell variable or command substitution, which LastLook does not expand"
                    .into(),
            );
            return true;
        }
        return false;
    }
    if has_json {
        push_stdin("workflow inputs", stdin, state, true, target);
    }
    push_key_value_fields(fields, stdin, state, target);
    true
}

#[cfg(test)]
mod tests {
    use super::{oversized_stdin_fallback, panic_fallback};

    #[test]
    fn caught_panic_reports_not_checked_when_command_mentions_gh() {
        let with_gh = br#"{"tool_name":"Bash","tool_input":{"command":"gh pr create --body x"}}"#;
        let out = panic_fallback(with_gh).expect("should report not checked");
        assert!(out.contains("did not check"), "{out}");
        assert!(!out.contains("\"deny\""), "{out}");

        let without_gh = br#"{"tool_name":"Bash","tool_input":{"command":"cargo test"}}"#;
        assert!(panic_fallback(without_gh).is_none());
    }

    #[test]
    fn oversized_stdin_reports_not_checked_for_mcp_and_gh() {
        let mcp = br#"{"tool_name":"mcp__github__push_files","tool_input":{"files":[{"content":"x"#;
        let out = oversized_stdin_fallback(mcp).expect("should report not checked");
        assert!(out.contains("16 MB"), "{out}");
        assert!(!out.contains("\"deny\""), "{out}");

        let read_tool = br#"{"tool_name":"mcp__github__get_file_contents","tool_input":{}"#;
        assert!(oversized_stdin_fallback(read_tool).is_none());
    }
}
