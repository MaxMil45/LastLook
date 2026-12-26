//! Opt-in setup and removal for the Claude Code PreToolUse hook.
//!
//! Uses Claude Code's user-level settings file (`~/.claude/settings.json`, or
//! `$CLAUDE_CONFIG_DIR/settings.json`) and exec-form command hooks so Windows
//! runs `lastlook.exe` directly with or without Git Bash:
//! - https://code.claude.com/docs/en/hooks#hook-locations
//! - https://code.claude.com/docs/en/hooks#matcher-patterns
//! - https://code.claude.com/docs/en/hooks#exec-form-and-shell-form

use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    sync::LazyLock,
};

static MATCHER: LazyLock<String> = LazyLock::new(|| {
    format!(
        "^(Bash|PowerShell|mcp__.*__({}))$",
        crate::agent::GITHUB_MCP_TOOLS.join("|")
    )
});
const ARGS: &[&str] = &["hook", "agent"];

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    Active,
    Disabled(PathBuf),
    Unverified,
    Outdated { matcher: bool, args: bool },
    Broken,
    Off,
}

/// Location of the user's Claude Code settings file.
pub fn settings_path() -> Result<PathBuf> {
    if let Some(dir) = env::var_os("CLAUDE_CONFIG_DIR").filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(dir).join("settings.json"));
    }
    let home = if cfg!(windows) {
        env::var_os("USERPROFILE").or_else(|| env::var_os("HOME"))
    } else {
        env::var_os("HOME").or_else(|| env::var_os("USERPROFILE"))
    }
    .context("could not find your home folder")?;
    Ok(PathBuf::from(home).join(".claude").join("settings.json"))
}

// https://code.claude.com/docs/en/settings#settings-precedence
// Compare explicit booleans in increasing precedence. Missing keys inherit.
fn read_settings(path: &Path, disabled: &mut Option<PathBuf>) -> Result<Option<Value>> {
    let raw = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => anyhow::bail!("could not read {}", path.display()),
    };
    let value = serde_json::from_slice::<Value>(&raw)
        .ok()
        .filter(Value::is_object)
        .with_context(|| format!("invalid settings in {}", path.display()))?;
    match value.get("disableAllHooks") {
        Some(Value::Bool(true)) => *disabled = Some(path.to_owned()),
        Some(Value::Bool(false)) => *disabled = None,
        Some(_) => anyhow::bail!("invalid disableAllHooks in {}", path.display()),
        None => {}
    }
    Ok(Some(value))
}

// The shared file follows the session directory. Only the local file can
// follow the main checkout, and Claude still reads older local files first.
#[cfg(unix)]
fn main_local(cwd: &Path) -> Result<Option<PathBuf>> {
    use std::os::unix::fs::MetadataExt;
    let list = crate::git::Repo::at(cwd)
        .run(&["worktree", "list", "--porcelain", "-z"], "")
        .map_err(|_| anyhow::anyhow!("could not locate the main checkout"))?;
    let main = list
        .split('\0')
        .next()
        .and_then(|s| s.strip_prefix("worktree "))
        .context("could not locate the main checkout")?;
    let root = Path::new(main);
    if root == cwd || env::home_dir().as_deref() == Some(root) {
        return Ok(None);
    }
    for path in [root.to_owned(), root.join(".git"), root.join(".claude")] {
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.uid() != rustix::process::getuid().as_raw() => return Ok(None),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => anyhow::bail!("could not check ownership of {}", path.display()),
        }
    }
    Ok(Some(root.join(".claude/settings.local.json")))
}

pub fn status() -> Result<Status> {
    let mut disabled = None;
    let path = settings_path()?;
    let user = read_settings(&path, &mut disabled)?;
    let installed = user.as_ref().map(status_in).unwrap_or(Status::Off);
    let cwd = env::current_dir().context("could not locate the current folder")?;
    let mut project = false;
    for folder in cwd.ancestors() {
        if folder
            .join(".git")
            .try_exists()
            .context("could not locate the project")?
        {
            project = true;
            break;
        }
    }
    let files = [
        cwd.join(".claude/settings.json"),
        cwd.join(".claude/settings.local.json"),
    ];
    #[cfg(unix)]
    let extra = if project { main_local(&cwd)? } else { None };
    #[cfg(not(unix))]
    let extra = None;
    for file in files.into_iter().chain(extra) {
        if file != path && read_settings(&file, &mut disabled)?.is_some() {
            project = true;
        }
    }
    if let Some(file) = disabled {
        return Ok(Status::Disabled(file));
    }
    if project && installed == Status::Active {
        return Ok(Status::Unverified);
    }
    Ok(installed)
}

fn status_in(value: &Value) -> Status {
    let Some(groups) = value
        .get("hooks")
        .and_then(|h| h.get("PreToolUse"))
        .and_then(Value::as_array)
    else {
        return Status::Off;
    };
    let mut found = false;
    let mut outdated: Option<(bool, bool)> = None;
    for group in groups {
        let matcher_ok = group.get("matcher").and_then(Value::as_str) == Some(MATCHER.as_str());
        let Some(handlers) = group.get("hooks").and_then(Value::as_array) else {
            continue;
        };
        for handler in handlers {
            if is_our_handler(handler) {
                found = true;
                if handler_works(handler) {
                    let args_ok = handler_args_current(handler);
                    if matcher_ok && args_ok {
                        return Status::Active;
                    }
                    let state = (!matcher_ok, !args_ok);
                    // Prefer reporting the first working entry, unless a later one has fewer gaps.
                    outdated = Some(match outdated {
                        None => state,
                        Some((m, a))
                            if usize::from(state.0) + usize::from(state.1)
                                < usize::from(m) + usize::from(a) =>
                        {
                            state
                        }
                        Some(prev) => prev,
                    });
                }
            }
        }
    }
    if let Some((matcher, args)) = outdated {
        Status::Outdated { matcher, args }
    } else if found {
        Status::Broken
    } else {
        Status::Off
    }
}

/// Adds, refreshes or removes the Claude Code hook. Previews the change unless `yes` is true.
pub fn run(remove: bool, update: bool, yes: bool) -> Result<bool> {
    let path = settings_path()?;
    let exe = env::current_exe()?.to_string_lossy().into_owned();
    let entry = hook_group_json(&exe);

    if remove {
        return run_remove(&path, yes);
    }

    let existing = match fs::read_to_string(&path) {
        Ok(raw) => Some(raw),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("could not read {}", path.display())),
    };

    if update {
        return run_update(&path, existing.as_deref(), &exe, yes);
    }

    if let Some(raw) = &existing
        && let Ok(parsed) = serde_json::from_str::<Value>(raw)
        && has_our_hook(&parsed)
    {
        match status_in(&parsed) {
            Status::Outdated { matcher, args } => {
                println!(
                    "LastLook's Claude Code hook in {} has an older {}.",
                    path.display(),
                    describe_outdated(matcher, args)
                );
                println!("To update it, run: lastlook claude --update --yes");
            }
            Status::Broken => {
                println!(
                    "LastLook's Claude Code hook in {} points to LastLook where it no longer is.",
                    path.display()
                );
                println!("To fix it, run: lastlook claude --update --yes");
            }
            _ => {
                println!(
                    "LastLook is already set to check Claude Code's gh commands and GitHub MCP tools in {}.",
                    path.display()
                );
            }
        }
        return Ok(true);
    }

    let merged = match &existing {
        None => Some(new_settings_file(&entry)),
        Some(raw) => merge_add(raw, &entry),
    };

    let Some(updated) = merged else {
        println!(
            "LastLook left {} untouched because it uses formatting LastLook does not want to rewrite.",
            path.display()
        );
        println!("Add this entry under \"hooks\" -> \"PreToolUse\" yourself:\n");
        println!("{}", indent_block(&entry, 2));
        return Ok(false);
    };

    if !yes {
        println!(
            "LastLook would {} {} to check Claude Code's gh commands and GitHub MCP tools before they publish text:",
            if existing.is_some() {
                "update"
            } else {
                "create"
            },
            path.display()
        );
        println!("\nAdd under hooks.PreToolUse:\n{}", indent_block(&entry, 2));
        println!("\nEverything already in that file would be kept as it is.");
        println!("Nothing has changed. Run this again with --yes to go ahead.");
        return Ok(true);
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("could not create {}", parent.display()))?;
    }
    fs::write(&path, updated).with_context(|| format!("could not write {}", path.display()))?;
    println!(
        "LastLook now checks Claude Code's gh commands and GitHub MCP tools before they publish text (in {}).",
        path.display()
    );
    println!("To turn it off: lastlook claude --remove --yes");
    Ok(true)
}

fn run_update(path: &Path, raw: Option<&str>, exe: &str, yes: bool) -> Result<bool> {
    let parsed = raw
        .map(serde_json::from_str::<Value>)
        .transpose()
        .context("Could not parse Claude Code settings. Nothing has changed.")?;
    match parsed.as_ref().map(status_in).unwrap_or(Status::Off) {
        Status::Off => {
            anyhow::bail!("LastLook is not set up for Claude Code. Run: lastlook claude")
        }
        Status::Active => {
            println!("LastLook's Claude Code hook is already up to date.");
            return Ok(true);
        }
        _ => {}
    }
    let raw = raw.context("Missing Claude Code settings")?;
    let updated = merge_update(raw, exe)
        .context("Could not safely identify a single LastLook hook. Nothing has changed.")?;
    if !yes {
        println!(
            "LastLook would refresh its PreToolUse matcher and command in {}.",
            path.display()
        );
        println!("Nothing has changed. Run this again with --yes to go ahead.");
        return Ok(true);
    }

    // Stage alongside the destination so replacement is a single rename.
    let dest = path.canonicalize()?;
    let mut temp =
        tempfile::NamedTempFile::new_in(dest.parent().context("Missing settings folder")?)?;
    temp.write_all(updated.as_bytes())?;
    temp.as_file()
        .set_permissions(fs::metadata(&dest)?.permissions())?;
    temp.as_file().sync_all()?;
    anyhow::ensure!(
        fs::read_to_string(&dest)? == raw,
        "Settings changed during the update. Please retry."
    );
    temp.persist(&dest)
        .with_context(|| format!("Could not replace {}", path.display()))?;
    println!("Updated LastLook's Claude Code hook in {}.", path.display());
    Ok(true)
}

fn run_remove(path: &Path, yes: bool) -> Result<bool> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("LastLook is not set up for Claude Code.");
            return Ok(true);
        }
        Err(e) => return Err(e).with_context(|| format!("could not read {}", path.display())),
    };

    let Ok(parsed) = serde_json::from_str::<Value>(&raw) else {
        println!(
            "LastLook left {} untouched because it uses formatting LastLook does not want to rewrite.",
            path.display()
        );
        println!(
            "Remove the LastLook \"hook\" / \"agent\" entry from \"hooks\" -> \"PreToolUse\" yourself."
        );
        return Ok(false);
    };

    if !has_our_hook(&parsed) {
        println!("LastLook is not set up for Claude Code.");
        return Ok(true);
    }

    let Some(updated) = merge_remove(&raw) else {
        println!(
            "LastLook left {} untouched because its hooks section has an unexpected layout.",
            path.display()
        );
        println!(
            "Remove the LastLook \"hook\" / \"agent\" entry from \"hooks\" -> \"PreToolUse\" yourself."
        );
        return Ok(false);
    };

    if !yes {
        println!(
            "LastLook would remove its PreToolUse hook from {}.",
            path.display()
        );
        println!("Everything else in that file would be kept as it is.");
        println!("Nothing has changed. Run this again with --yes to go ahead.");
        return Ok(true);
    }

    fs::write(path, updated).with_context(|| format!("could not write {}", path.display()))?;
    println!(
        "Removed LastLook's Claude Code hook from {}.",
        path.display()
    );
    Ok(true)
}

pub fn describe_outdated(matcher: bool, args: bool) -> &'static str {
    match (matcher, args) {
        (true, true) => "matcher and arguments",
        (true, false) => "matcher",
        (false, true) => "arguments",
        (false, false) => "setup",
    }
}

fn hook_group_json(exe: &str) -> String {
    let group = json!({
        "matcher": MATCHER.as_str(),
        "hooks": [
            {
                "type": "command",
                "command": exe,
                "args": ARGS
            }
        ]
    });
    serde_json::to_string_pretty(&group).expect("valid hook JSON")
}

fn new_settings_file(group_json: &str) -> String {
    format!(
        "{{\n  \"hooks\": {{\n    \"PreToolUse\": [\n{}\n    ]\n  }}\n}}\n",
        indent_block(group_json, 6)
    )
}

fn indent_block(text: &str, spaces: usize) -> String {
    let pad = " ".repeat(spaces);
    text.lines()
        .map(|line| format!("{pad}{line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_our_handler(handler: &Value) -> bool {
    if handler.get("type").and_then(Value::as_str) != Some("command") {
        return false;
    }
    let Some(cmd) = handler.get("command").and_then(Value::as_str) else {
        return false;
    };
    if let Some(args) = handler.get("args").and_then(Value::as_array) {
        let is_hook_agent = args.len() >= 2
            && args[0].as_str() == Some("hook")
            && args[1].as_str() == Some("agent");
        return is_hook_agent && is_lastlook_exe(cmd);
    }
    // Also recognise a manually pasted shell-form command.
    let Some(program) = cmd.trim().strip_suffix(" hook agent") else {
        return false;
    };
    let program = program.trim_end();
    let executable = program
        .strip_prefix('"')
        .and_then(|p| p.strip_suffix('"'))
        .or_else(|| {
            program
                .strip_prefix('\'')
                .and_then(|p| p.strip_suffix('\''))
        })
        .or_else(|| (!program.contains(char::is_whitespace)).then_some(program));
    executable.is_some_and(is_lastlook_exe)
}

fn handler_args_current(handler: &Value) -> bool {
    handler
        .get("args")
        .and_then(Value::as_array)
        .is_some_and(|args| {
            args.len() == ARGS.len()
                && args
                    .iter()
                    .zip(ARGS)
                    .all(|(got, want)| got.as_str() == Some(*want))
        })
}

fn handler_works(handler: &Value) -> bool {
    let Some(cmd) = handler.get("command").and_then(Value::as_str) else {
        return false;
    };
    if handler.get("args").is_some() {
        if !cmd.contains(['/', '\\']) {
            return true;
        }
        return Path::new(cmd).is_file();
    }
    true
}

fn is_lastlook_exe(cmd: &str) -> bool {
    let base = cmd.rsplit(['/', '\\']).next().unwrap_or(cmd);
    base.eq_ignore_ascii_case("lastlook") || base.eq_ignore_ascii_case("lastlook.exe")
}

fn has_our_hook(root: &Value) -> bool {
    root.get("hooks")
        .and_then(|h| h.get("PreToolUse"))
        .and_then(Value::as_array)
        .is_some_and(|groups| {
            groups.iter().any(|g| {
                g.get("hooks")
                    .and_then(Value::as_array)
                    .is_some_and(|hs| hs.iter().any(is_our_handler))
            })
        })
}

// ---------------------------------------------------------------------------
// Surgical span-based JSON edits (preserves all untouched text verbatim)
// ---------------------------------------------------------------------------

struct ObjEntry {
    key: String,
    val_start: usize,
    val_end: usize,
}

fn merge_add(raw: &str, group_json: &str) -> Option<String> {
    let parsed: Value = serde_json::from_str(raw).ok()?;
    if !parsed.is_object() {
        return None;
    }
    let root_start = skip_ws(raw, 0);
    let (root_entries, root_close) = scan_object(raw, root_start)?;
    let hooks_matches: Vec<_> = root_entries.iter().filter(|e| e.key == "hooks").collect();
    if hooks_matches.len() > 1 {
        return None;
    }

    let updated = match hooks_matches.first() {
        None => {
            let block = format!(
                "\"hooks\": {{\n    \"PreToolUse\": [\n{}\n    ]\n  }}",
                indent_block(group_json, 6)
            );
            insert_object_member(raw, root_start, root_close, &root_entries, &block, 2)
        }
        Some(hooks_entry) => {
            if raw.as_bytes().get(hooks_entry.val_start) != Some(&b'{') {
                return None;
            }
            let (hooks_entries, hooks_close) = scan_object(raw, hooks_entry.val_start)?;
            let pre_matches: Vec<_> = hooks_entries
                .iter()
                .filter(|e| e.key == "PreToolUse")
                .collect();
            if pre_matches.len() > 1 {
                return None;
            }
            match pre_matches.first() {
                None => {
                    let block =
                        format!("\"PreToolUse\": [\n{}\n    ]", indent_block(group_json, 6));
                    insert_object_member(
                        raw,
                        hooks_entry.val_start,
                        hooks_close,
                        &hooks_entries,
                        &block,
                        4,
                    )
                }
                Some(pre_entry) => {
                    if raw.as_bytes().get(pre_entry.val_start) != Some(&b'[') {
                        return None;
                    }
                    let (items, arr_close) = scan_array(raw, pre_entry.val_start)?;
                    insert_array_item(
                        raw,
                        pre_entry.val_start,
                        arr_close,
                        &items,
                        &indent_block(group_json, 6),
                        4,
                    )
                }
            }
        }
    };

    // Verify the edited document is still valid JSON before writing anything.
    serde_json::from_str::<Value>(&updated).ok()?;
    Some(updated)
}

fn unique_member(raw: &str, start: usize, key: &str) -> Option<usize> {
    let (entries, _) = scan_object(raw, start)?;
    let mut matches = entries.iter().filter(|entry| entry.key == key);
    let first = matches.next()?;
    matches.next().is_none().then_some(first.val_start)
}

fn merge_update(raw: &str, exe: &str) -> Option<String> {
    let pre = find_pretooluse_array(raw)?;
    let (groups, _) = scan_array(raw, pre)?;
    let mut edit = None;
    for (start, end) in groups {
        let group: Value = serde_json::from_str(&raw[start..end]).ok()?;
        let Some(handlers) = group.get("hooks").and_then(Value::as_array) else {
            continue;
        };
        for (index, handler) in handlers
            .iter()
            .enumerate()
            .filter(|(_, h)| is_our_handler(h))
        {
            if edit.is_some() {
                return None;
            }
            let inner = unique_member(raw, start, "hooks")?;
            let (items, close) = scan_array(raw, inner)?;
            let (hs, _) = items[index];
            if scan_object(raw, hs)?.0.len() != handler.as_object()?.len()
                || scan_object(raw, start)?.0.len() != group.as_object()?.len()
            {
                return None;
            }
            let mut refreshed = handler.clone();
            refreshed["command"] = json!(exe);
            refreshed["args"] = json!(ARGS);
            let mut replacement = group.clone();
            replacement["matcher"] = json!(MATCHER.as_str());
            replacement["hooks"] = json!([refreshed]);
            let new_group = serde_json::to_string_pretty(&replacement).ok()?;
            // Leave shared handlers under their original matcher, verbatim.
            let text = if items.len() == 1 {
                format!("{}{}{}", &raw[..start], new_group, &raw[end..])
            } else {
                let mut text = remove_array_item(raw, inner, close, &items, index);
                text.insert_str(start, &format!("{new_group},\n      "));
                text
            };
            edit = Some(text);
        }
    }
    let updated = edit?;
    (status_in(&serde_json::from_str(&updated).ok()?) == Status::Active).then_some(updated)
}

fn merge_remove(raw: &str) -> Option<String> {
    let parsed: Value = serde_json::from_str(raw).ok()?;
    if !parsed.is_object() {
        return None;
    }
    let root_start = skip_ws(raw, 0);
    let (root_entries, _) = scan_object(raw, root_start)?;
    let hooks_entry = root_entries.iter().find(|e| e.key == "hooks")?;
    if raw.as_bytes().get(hooks_entry.val_start) != Some(&b'{') {
        return None;
    }
    let (hooks_entries, _) = scan_object(raw, hooks_entry.val_start)?;
    let pre_entry = hooks_entries.iter().find(|e| e.key == "PreToolUse")?;
    if raw.as_bytes().get(pre_entry.val_start) != Some(&b'[') {
        return None;
    }

    let mut text = raw.to_string();
    loop {
        let pre_start = find_pretooluse_array(&text)?;
        let (items, arr_close) = scan_array(&text, pre_start)?;
        let mut changed = false;

        for (idx, &(start, end)) in items.iter().enumerate() {
            let group_val: Value = serde_json::from_str(&text[start..end]).ok()?;
            let Some(handlers) = group_val.get("hooks").and_then(Value::as_array) else {
                continue;
            };
            if !handlers.iter().any(is_our_handler) {
                continue;
            }
            if handlers.iter().all(is_our_handler) {
                text = remove_array_item(&text, pre_start, arr_close, &items, idx);
                changed = true;
                break;
            }
            // Shared matcher group: remove only our handler from its inner `hooks` array.
            let (group_entries, _) = scan_object(&text, start)?;
            let inner = group_entries.iter().find(|e| e.key == "hooks")?;
            let (inner_items, inner_close) = scan_array(&text, inner.val_start)?;
            if let Some(h_idx) = inner_items.iter().position(|&(hs, he)| {
                serde_json::from_str::<Value>(&text[hs..he]).is_ok_and(|v| is_our_handler(&v))
            }) {
                text = remove_array_item(&text, inner.val_start, inner_close, &inner_items, h_idx);
                changed = true;
                break;
            }
        }
        if !changed {
            break;
        }
    }

    serde_json::from_str::<Value>(&text).ok()?;
    Some(text)
}

fn find_pretooluse_array(raw: &str) -> Option<usize> {
    let hooks = unique_member(raw, skip_ws(raw, 0), "hooks")?;
    let pre = unique_member(raw, hooks, "PreToolUse")?;
    (raw.as_bytes().get(pre) == Some(&b'[')).then_some(pre)
}

fn insert_object_member(
    raw: &str,
    open_brace: usize,
    close_brace: usize,
    entries: &[ObjEntry],
    member_text: &str,
    indent: usize,
) -> String {
    let pad = " ".repeat(indent);
    let close_pad = " ".repeat(indent.saturating_sub(2));
    if let Some(last) = entries.last() {
        format!(
            "{},\n{pad}{member_text}{}",
            &raw[..last.val_end],
            &raw[last.val_end..]
        )
    } else {
        format!(
            "{}\n{pad}{member_text}\n{close_pad}{}",
            &raw[..open_brace + 1],
            &raw[close_brace..]
        )
    }
}

fn insert_array_item(
    raw: &str,
    open_bracket: usize,
    close_bracket: usize,
    items: &[(usize, usize)],
    indented_item: &str,
    close_indent: usize,
) -> String {
    let close_pad = " ".repeat(close_indent);
    if let Some(&(_, last_end)) = items.last() {
        format!("{},\n{indented_item}{}", &raw[..last_end], &raw[last_end..])
    } else {
        format!(
            "{}\n{indented_item}\n{close_pad}{}",
            &raw[..open_bracket + 1],
            &raw[close_bracket..]
        )
    }
}

fn remove_array_item(
    raw: &str,
    open_bracket: usize,
    close_bracket: usize,
    items: &[(usize, usize)],
    idx: usize,
) -> String {
    if items.len() == 1 {
        format!("{}{}", &raw[..open_bracket + 1], &raw[close_bracket..])
    } else if idx > 0 {
        let prev_end = items[idx - 1].1;
        let this_end = items[idx].1;
        format!("{}{}", &raw[..prev_end], &raw[this_end..])
    } else {
        let this_start = items[0].0;
        let next_start = items[1].0;
        format!("{}{}", &raw[..this_start], &raw[next_start..])
    }
}

fn skip_ws(raw: &str, mut i: usize) -> usize {
    let bytes = raw.as_bytes();
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn scan_string(raw: &str, start: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

fn scan_value(raw: &str, start: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    let b = *bytes.get(start)?;
    match b {
        b'"' => scan_string(raw, start),
        b'{' | b'[' => {
            let mut i = start;
            let mut depth = 0usize;
            while i < bytes.len() {
                match bytes[i] {
                    b'"' => i = scan_string(raw, i)?,
                    b'{' | b'[' => {
                        depth += 1;
                        i += 1;
                    }
                    b'}' | b']' => {
                        depth = depth.checked_sub(1)?;
                        i += 1;
                        if depth == 0 {
                            return Some(i);
                        }
                    }
                    _ => i += 1,
                }
            }
            None
        }
        _ => {
            let mut i = start;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b',' | b'}' | b']')
            {
                i += 1;
            }
            (i > start).then_some(i)
        }
    }
}

fn scan_object(raw: &str, open_brace: usize) -> Option<(Vec<ObjEntry>, usize)> {
    let bytes = raw.as_bytes();
    if bytes.get(open_brace) != Some(&b'{') {
        return None;
    }
    let mut entries = Vec::new();
    let mut i = skip_ws(raw, open_brace + 1);
    if bytes.get(i) == Some(&b'}') {
        return Some((entries, i));
    }
    loop {
        let key_end = scan_string(raw, i)?;
        let key: String = serde_json::from_str(&raw[i..key_end]).ok()?;
        i = skip_ws(raw, key_end);
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        let val_start = skip_ws(raw, i + 1);
        let val_end = scan_value(raw, val_start)?;
        entries.push(ObjEntry {
            key,
            val_start,
            val_end,
        });
        i = skip_ws(raw, val_end);
        match bytes.get(i)? {
            b',' => i = skip_ws(raw, i + 1),
            b'}' => return Some((entries, i)),
            _ => return None,
        }
    }
}

fn scan_array(raw: &str, open_bracket: usize) -> Option<(Vec<(usize, usize)>, usize)> {
    let bytes = raw.as_bytes();
    if bytes.get(open_bracket) != Some(&b'[') {
        return None;
    }
    let mut items = Vec::new();
    let mut i = skip_ws(raw, open_bracket + 1);
    if bytes.get(i) == Some(&b']') {
        return Some((items, i));
    }
    loop {
        let item_start = i;
        let item_end = scan_value(raw, item_start)?;
        items.push((item_start, item_end));
        i = skip_ws(raw, item_end);
        match bytes.get(i)? {
            b',' => i = skip_ws(raw, i + 1),
            b']' => return Some((items, i)),
            _ => return None,
        }
    }
}
