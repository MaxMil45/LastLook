//! Tests for the AI agent PreToolUse hook and Claude Code setup.

use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};
use tempfile::TempDir;

const CREDIT: &str = "Co-authored-by: Claude <noreply@anthropic.com>";

// Publishing clean text produces a notice on machines without gitleaks.
fn clean_publish(output: &str) -> bool {
    if output.is_empty() {
        return true;
    }
    let json: Value = serde_json::from_str(output).unwrap();
    json["systemMessage"] == "Secrets were not checked (gitleaks is not installed)."
        && json["hookSpecificOutput"]
            .get("permissionDecision")
            .is_none()
        && std::env::var_os("LASTLOOK_TEST_GITLEAKS").is_none()
}

struct Sandbox {
    root: TempDir,
    repo: PathBuf,
    claude_dir: PathBuf,
}

impl Sandbox {
    fn new(settings: &str, remote_url: &str) -> Self {
        let root = TempDir::new().unwrap();
        let home = root.path().join("home");
        let lastlook_home = root.path().join("lastlook");
        let claude_dir = root.path().join("claude");
        let repo = root.path().join("work");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&lastlook_home).unwrap();
        fs::create_dir_all(&repo).unwrap();
        fs::write(lastlook_home.join("config.toml"), settings).unwrap();
        fs::write(
            root.path().join("gitconfig"),
            "[user]\nname = Zofia\nemail = 1+zofia@users.noreply.github.com\n[init]\ndefaultBranch = main\n",
        )
        .unwrap();
        let box_ = Self {
            root,
            repo,
            claude_dir,
        };
        box_.git(&["init", "-q"]);
        box_.git(&["remote", "add", "origin", remote_url]);
        box_
    }

    fn own_repo(settings: &str) -> Self {
        Self::new(
            &format!("accounts = [\"zofia\"]\n{settings}"),
            "https://github.com/zofia/work",
        )
    }

    fn command(&self, program: &str, dir: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", self.root.path().join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("LASTLOOK_HOME", self.root.path().join("lastlook"))
            .env("CLAUDE_CONFIG_DIR", &self.claude_dir)
            .env("HOME", self.root.path().join("home"))
            .env("USERPROFILE", self.root.path().join("home"))
            .env("USERNAME", "zofia")
            .env("USER", "zofia")
            .env("LOGNAME", "zofia");
        if let Some(dir) = std::env::var_os("LASTLOOK_TEST_GITLEAKS") {
            let path = std::env::var_os("PATH").unwrap_or_default();
            let dirs = std::iter::once(PathBuf::from(dir)).chain(std::env::split_paths(&path));
            command.env("PATH", std::env::join_paths(dirs).unwrap());
        }
        command
    }

    fn git(&self, args: &[&str]) {
        let out = self.command("git", &self.repo).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn lastlook(&self, args: &[&str]) -> (bool, String, String) {
        let out = self
            .command(env!("CARGO_BIN_EXE_lastlook"), &self.repo)
            .args(args)
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn hook_raw(&self, input: &str) -> (i32, String, String) {
        let mut child = self
            .command(env!("CARGO_BIN_EXE_lastlook"), &self.repo)
            .args(["hook", "agent"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn hook_tool(&self, tool_name: &str, tool_input: Value) -> (i32, String, String) {
        let payload = serde_json::json!({
            "session_id": "test-session",
            "cwd": self.repo,
            "hook_event_name": "PreToolUse",
            "tool_name": tool_name,
            "tool_input": tool_input,
        });
        self.hook_raw(&payload.to_string())
    }

    fn hook(&self, tool_name: &str, command: &str) -> (i32, String, String) {
        self.hook_tool(tool_name, serde_json::json!({ "command": command }))
    }

    fn deny_reason(&self, tool_name: &str, command: &str) -> String {
        let (code, stdout, stderr) = self.hook(tool_name, command);
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
        let json: Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("expected JSON deny for {command:?}, got {stdout:?}: {e}"));
        let specific = &json["hookSpecificOutput"];
        assert_eq!(specific["hookEventName"], "PreToolUse", "{json}");
        assert_eq!(specific["permissionDecision"], "deny", "{json}");
        specific["permissionDecisionReason"]
            .as_str()
            .expect("permissionDecisionReason")
            .to_string()
    }

    fn allowed_notice(&self, tool_name: &str, command: &str) -> (String, String) {
        let (code, stdout, stderr) = self.hook(tool_name, command);
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
        let json: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
            panic!("expected JSON notice for {command:?}, got {stdout:?}: {e}")
        });
        let specific = &json["hookSpecificOutput"];
        assert_eq!(specific["hookEventName"], "PreToolUse", "{json}");
        assert!(
            specific.get("permissionDecision").is_none(),
            "warnings and unchecked notices must not set permissionDecision: {json}"
        );
        let user = json["systemMessage"]
            .as_str()
            .expect("systemMessage")
            .to_string();
        let agent = specific["additionalContext"]
            .as_str()
            .expect("additionalContext")
            .to_string();
        (user, agent)
    }

    fn allowed_silent(&self, tool_name: &str, command: &str) {
        let (code, stdout, stderr) = self.hook(tool_name, command);
        assert_eq!(code, 0, "{command:?} stderr: {stderr}");
        assert!(
            clean_publish(&stdout),
            "expected silent pass for {command:?}, got stdout: {stdout:?}"
        );
        assert!(
            stderr.is_empty(),
            "expected silent pass for {command:?}, got stderr: {stderr:?}"
        );
    }

    fn write(&self, rel: &str, bytes: impl AsRef<[u8]>) {
        let path = self.repo.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
    }
}

#[test]
fn every_publishing_gh_form_is_checked() {
    let s = Sandbox::own_repo("");
    s.write("body.md", "See /home/zofia/project\n");
    s.write("notes.md", format!("Release notes\n\n{CREDIT}\n"));
    s.write("snippet.txt", "path = C:\\Users\\zofia\\dev\n");
    s.write(
        "payload.json",
        format!("{{\"title\":\"ok\",\"body\":\"Hello\\n\\n{CREDIT}\"}}"),
    );

    let blocked = [
        // pr create, edit, comment, review, merge
        r#"gh pr create --title "Fix C:\Users\zofia\dev" --body "clean""#,
        r#"gh pr create -t "clean" -b "See /home/zofia/app""#,
        r#"gh pr create -t "clean" -F body.md"#,
        r#"gh pr edit 12 --title "Fix /Users/zofia/app""#,
        r#"gh pr edit 12 --body-file body.md"#,
        r#"gh pr comment 12 --body "Co-authored-by: Claude <noreply@anthropic.com>""#,
        r#"gh pr comment 12 -F body.md"#,
        r#"gh pr review 12 --comment --body "See C:\Users\zofia\repo""#,
        r#"gh pr review 12 --approve -F body.md"#,
        r#"gh pr merge 12 --squash --subject "Merge /home/zofia/app""#,
        r#"gh pr merge 12 --squash -t "clean" -b "Co-authored-by: Claude <noreply@anthropic.com>""#,
        r#"gh pr merge 12 --squash --body-file body.md"#,
        // issue create, edit, comment
        r#"gh issue create --title "Crash in /home/zofia/app" --body "ok""#,
        r#"gh issue create -t "Bug" -b "See C:\Users\zofia\dev""#,
        r#"gh issue edit 5 --body-file body.md"#,
        r#"gh issue comment 5 -b "Generated with [Claude Code](https://claude.com/claude-code)""#,
        // release create, edit
        r#"gh release create v1.0 --title "v1.0 /home/zofia/x" --notes "ok""#,
        r#"gh release create v1.0 -n "See C:\Users\zofia\dev""#,
        r#"gh release create v1.0 --notes-file notes.md"#,
        r#"gh release edit v1.0 -F notes.md"#,
        // gist create
        r#"gh gist create --desc "From C:\Users\zofia\dev" -"#,
        r#"gh gist create snippet.txt"#,
        // gh api with a body
        r#"gh api repos/zofia/work/issues -f title="ok" -f body="See /home/zofia/dev""#,
        r#"gh api repos/zofia/work/issues -F body=@body.md"#,
        r#"gh api repos/zofia/work/issues --input payload.json"#,
    ];
    for cmd in blocked {
        let reason = s.deny_reason("Bash", cmd);
        assert!(
            !reason.contains("Users\\zofia") && !reason.contains("/home/zofia"),
            "must not repeat the private path in {cmd:?}: {reason}"
        );
    }

    // Non-publishing gh commands and clean publishing commands pass silently.
    let allowed = [
        "gh pr list",
        "gh pr view 12",
        "gh issue list",
        "gh release list",
        "gh auth status",
        "gh api repos/zofia/work/pulls",
        r#"gh api -X GET search/issues -f q="C:\Users\zofia\dev""#,
        r#"gh pr create --title "Fix parser" --body "See C:\Users\alex\dev""#,
        r#"gh pr merge 12 --squash"#,
        r#"gh pr create --help"#,
    ];
    for cmd in allowed {
        s.allowed_silent("Bash", cmd);
    }
}

#[test]
fn bash_quoting_escaping_and_heredocs_work() {
    let s = Sandbox::own_repo("");

    // Single quotes, double quotes, ANSI-C quoting, attached flags, unquoted escapes.
    let blocked = [
        r#"gh pr comment 1 --body='See C:\Users\zofia\dev'"#,
        r#"gh pr comment 1 -b"See C:\\Users\\zofia\\dev""#,
        r#"gh pr comment 1 --body=$'Summary\n\nCo-authored-by: Claude <noreply@anthropic.com>'"#,
        "gh pr create --title 'ok' --body-file - <<'EOF'\nLooks good.\n/home/zofia/dev\nEOF",
        "gh pr create --title 'ok' --body-file - <<-EOF\n\tSummary\n\tCo-authored-by: Claude <noreply@anthropic.com>\n\tEOF",
        "gh pr create --title 'ok' --body \"$(cat <<'EOF'\nSummary\n\nGenerated with [Claude Code](https://claude.com/claude-code)\nEOF\n)\"",
        "gh api repos/zofia/work/issues/1/comments -F body=@- <<'EOF'\nSee /Users/zofia/dev\nEOF",
        "gh gist create - <<'EOF'\nSee /home/zofia/dev\nEOF",
        "gh pr comment 1 --body-file - <<< 'See /home/zofia/dev'",
        r#"GH_HOST=github.com gh pr comment 1 --body "See /home/zofia/dev""#,
    ];
    for cmd in blocked {
        let reason = s.deny_reason("Bash", cmd);
        assert!(!reason.is_empty(), "{cmd}");
    }

    // Escaped quotes / escaped dollars / clean heredoc pass silently.
    s.allowed_silent(
        "Bash",
        "gh pr create --title 'Fix \"quoted\" bug' --body \"$(cat <<'EOF'\nUses C:\\Users\\alex\\dev\nEOF\n)\"",
    );
    s.allowed_silent("Bash", r#"gh pr comment 1 --body "Price is \$5 and 100$""#);

    // Unquoted heredoc with variable reports unchecked when clean, and still blocks on a literal leak.
    let (user, _) = s.allowed_notice(
        "Bash",
        "gh pr create --title 'ok' --body-file - <<EOF\nRelease $TAG\nEOF",
    );
    assert!(user.to_lowercase().contains("not check"), "{user}");
    s.deny_reason(
        "Bash",
        "gh pr create --title 'ok' --body-file - <<EOF\n/home/zofia/dev $TAG\nEOF",
    );
}

#[test]
fn powershell_quoting_escaping_and_herestrings_work() {
    let s = Sandbox::own_repo("");

    let blocked = [
        r#"gh pr create --title 'Bug' --body 'See C:\Users\zofia\dev'"#,
        "gh pr create --title \"Bug\" --body \"Line 1`n`nCo-authored-by: Claude <noreply@anthropic.com>\"",
        "gh pr create --title 'Bug' --body @'\nSummary\nC:\\Users\\zofia\\dev\n'@",
        "gh pr create --title 'Bug' --body @\"\nSummary\n`nCo-authored-by: Claude <noreply@anthropic.com>\n\"@",
        "@'\nSee /home/zofia/dev\n'@ | gh pr create --title 'Bug' --body-file -",
        r#"& gh.exe issue comment 4 --body 'See C:\Users\zofia\dev'"#,
        "gh pr comment 4 `\n  --body 'See /home/zofia/dev'",
    ];
    for cmd in blocked {
        let reason = s.deny_reason("PowerShell", cmd);
        assert!(!reason.is_empty(), "{cmd}");
    }

    // Escaped single quote, escaped dollar, and clean PowerShell here-string pass silently.
    s.allowed_silent(
        "PowerShell",
        "gh pr create --title 'It''s fixed' --body @'\nSee C:\\Users\\alex\\dev\n'@",
    );
    s.allowed_silent("PowerShell", "gh pr comment 1 --body \"Costs `$5\"");

    // Double-quoted PowerShell here-string with a variable allows with an unchecked notice.
    let (user, _) = s.allowed_notice(
        "PowerShell",
        "gh pr create --title 'ok' --body @\"\nBuild $version\n\"@",
    );
    assert!(user.to_lowercase().contains("not check"), "{user}");
}

#[test]
fn files_and_utf16_are_read_relative_to_cwd() {
    let s = Sandbox::own_repo("");
    let utf16_text = "\u{feff}Notes\r\nC:\\Users\\zofia\\dev\r\n";
    let bytes: Vec<u8> = utf16_text
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    s.write("sub/pr.md", bytes);

    let reason = s.deny_reason("Bash", "cd sub && gh pr create --title 'ok' -F pr.md");
    assert!(reason.contains("pr.md"), "{reason}");

    let reason = s.deny_reason(
        "PowerShell",
        "Set-Location sub; gh pr create --title 'ok' --body-file pr.md",
    );
    assert!(reason.contains("pr.md"), "{reason}");

    // Missing file must NEVER block: allows and says it was not checked.
    let (user, agent) = s.allowed_notice("Bash", "gh pr create --title 'ok' --body-file nope.md");
    assert!(
        user.to_lowercase().contains("not check") && agent.contains("nope.md"),
        "user={user:?} agent={agent:?}"
    );
}

#[test]
fn several_commands_in_one_line_and_gh_inside_strings() {
    let s = Sandbox::own_repo("");

    // Multiple commands on one line: gh later in the chain is caught.
    s.deny_reason(
        "Bash",
        r#"git push && gh pr create --title "ok" --body "See /home/zofia/dev""#,
    );
    s.deny_reason(
        "PowerShell",
        r#"Write-Host "pushing"; gh issue create --title "ok" --body 'C:\Users\zofia\dev'"#,
    );

    // Commands that only mention gh inside a string pass at once without output.
    for (tool, cmd) in [
        ("Bash", r#"echo "gh pr create --body C:\Users\zofia\dev""#),
        (
            "Bash",
            r#"git commit -m "document gh pr create --body /home/zofia/dev""#,
        ),
        ("Bash", r#"rg "gh release create" README.md"#),
        (
            "PowerShell",
            r#"Write-Output 'gh pr create --body C:\Users\zofia\dev'"#,
        ),
        ("Read", r#"gh pr create --body /home/zofia/dev"#),
    ] {
        s.allowed_silent(tool, cmd);
    }
}

#[test]
fn warnings_let_the_command_through_and_report_the_warning() {
    // Someone else's repo: AI credit warns rather than blocking.
    let other = Sandbox::new(
        "accounts = [\"zofia\"]\nemails = [\"zofia@example.com\"]\n",
        "https://github.com/other/repo",
    );
    let (user, agent) =
        other.allowed_notice("Bash", &format!("gh pr comment 1 --body \"{CREDIT}\""));
    assert!(user.contains("Claude is credited"), "{user}");
    assert!(agent.contains("Claude is credited"), "{agent}");

    // Personal email warns by default, and blocks when email = "block".
    let (user, _) = other.allowed_notice(
        "Bash",
        r#"gh issue create --title "Contact" --body "Mail zofia@example.com""#,
    );
    assert!(user.contains("personal email"), "{user}");
    assert!(!user.contains("zofia@example.com"), "{user}");

    let strict = Sandbox::own_repo("emails = [\"zofia@example.com\"]\nemail = \"block\"\n");
    let reason = strict.deny_reason(
        "Bash",
        r#"gh issue create --title "Contact" --body "Mail zofia@example.com""#,
    );
    assert!(reason.contains("personal email"), "{reason}");
    assert!(!reason.contains("zofia@example.com"), "{reason}");
}

#[test]
fn unreadable_text_is_allowed_with_notice_and_never_executed() {
    let s = Sandbox::own_repo("");
    let marker = s.repo.join("must-not-be-created");
    let marker_str = marker.display().to_string();

    for (tool, cmd) in [
        ("Bash", r#"gh pr create --title "ok" --body "$BODY""#),
        (
            "Bash",
            &format!(r#"gh pr create --title "ok" --body "$(touch '{marker_str}')""#),
        ),
        (
            "Bash",
            r#"git log -1 | gh pr create --title "ok" --body-file -"#,
        ),
        ("PowerShell", r#"gh pr create --title 'ok' --body $body"#),
        (
            "PowerShell",
            r#"gh pr create --title 'ok' --body "$(Get-Content pr.md)""#,
        ),
    ] {
        let (user, agent) = s.allowed_notice(tool, cmd);
        assert!(
            user.to_lowercase().contains("not check") && !agent.is_empty(),
            "cmd={cmd:?} user={user:?} agent={agent:?}"
        );
    }
    assert!(!marker.exists(), "hook must never execute command text");

    // If a literal part of a partially dynamic argument already has a blocking leak, still block.
    s.deny_reason(
        "Bash",
        r#"gh pr create --title "ok" --body "See /home/zofia/dev and $BUILD_ID""#,
    );
}

#[test]
fn bad_json_and_broken_config_never_block() {
    let s = Sandbox::own_repo("");
    for bad in [
        "",
        "{not json",
        "[]",
        "null",
        r#"{"tool_name":123}"#,
        r#"{"tool_name":"Bash"}"#,
    ] {
        let (code, stdout, stderr) = s.hook_raw(bad);
        assert_eq!(code, 0, "bad input {bad:?} must exit 0, stderr: {stderr}");
        assert!(stdout.is_empty(), "bad input {bad:?}: {stdout:?}");
    }

    // Even broken LastLook settings must never block the agent.
    fs::write(s.root.path().join("lastlook/config.toml"), "not = [valid").unwrap();
    let (code, stdout, _) = s.hook(
        "Bash",
        r#"gh pr create --title "ok" --body "/home/zofia/dev""#,
    );
    assert_eq!(code, 0);
    assert!(!stdout.contains("\"deny\""), "{stdout}");
}

#[test]
fn very_long_input_works_without_crashing() {
    let s = Sandbox::own_repo("");
    let filler = "a".repeat(1_500_000);
    s.allowed_silent("Bash", &format!("echo '{filler}'"));

    let long_gh = format!(
        "gh pr create --title 'big' --body '{}\n/home/zofia/dev'",
        "x".repeat(500_000)
    );
    s.deny_reason("Bash", &long_gh);
}

#[test]
fn unrelated_command_is_fast() {
    let s = Sandbox::own_repo("");
    // Warm up binary cache once.
    s.allowed_silent("Bash", "git status");

    let mut times = Vec::new();
    for _ in 0..5 {
        let start = Instant::now();
        s.allowed_silent("Bash", "cargo test --workspace");
        times.push(start.elapsed());
    }
    times.sort();
    let median = times[times.len() / 2];
    assert!(
        median.as_millis() < 100,
        "unrelated command median took {} ms (all: {times:?})",
        median.as_millis()
    );
}

#[test]
fn claude_settings_preview_merge_preserve_remove_and_doctor() {
    let s = Sandbox::own_repo("");
    let settings_path = s.claude_dir.join("settings.json");

    // Off by default: doctor mentions it as optional and does not fail on it.
    let (ok, stdout, _) = s.lastlook(&["doctor"]);
    assert!(
        stdout.contains("optional") && stdout.contains("Claude Code"),
        "ok={ok} stdout={stdout}"
    );
    assert!(!settings_path.exists());

    // Dry-run preview changes nothing.
    let (ok, stdout, _) = s.lastlook(&["claude"]);
    assert!(ok && stdout.contains("Nothing has changed"), "{stdout}");
    assert!(!settings_path.exists());

    // Pre-populate settings.json with custom formatting, key order, and another hook.
    fs::create_dir_all(&s.claude_dir).unwrap();
    let original = "{\n  \"theme\": \"dark\",\n  \"customSpacing\" :   [1, 2, 3],\n  \"hooks\": {\n    \"PreToolUse\": [\n      {\n        \"matcher\": \"Write\",\n        \"hooks\": [\n          {\n            \"type\": \"command\",\n            \"command\": \"echo keep-me\"\n          }\n        ]\n      }\n    ]\n  }\n}\n";
    fs::write(&settings_path, original).unwrap();

    // Turning on with --yes preserves existing content verbatim.
    let (ok, stdout, stderr) = s.lastlook(&["claude", "--yes"]);
    assert!(ok, "stdout={stdout} stderr={stderr}");
    let after_add = fs::read_to_string(&settings_path).unwrap();
    assert!(
        after_add.contains("\"customSpacing\" :   [1, 2, 3]"),
        "{after_add}"
    );
    assert!(
        after_add.contains("\"command\": \"echo keep-me\""),
        "{after_add}"
    );
    assert!(after_add.contains("Bash|PowerShell"), "{after_add}");
    let parsed: Value = serde_json::from_str(&after_add).unwrap();
    assert_eq!(parsed["hooks"]["PreToolUse"].as_array().unwrap().len(), 2);

    // Doctor now reports Claude Code hook as ok, going by its settings files.
    let (_, stdout, _) = s.lastlook(&["doctor"]);
    assert!(
        stdout.contains(
            "  ok       Claude Code checks gh commands and GitHub MCP tools before publishing, going by its settings files"
        ),
        "stdout={stdout}"
    );

    // Dry-run remove changes nothing.
    let (ok, stdout, _) = s.lastlook(&["claude", "--remove"]);
    assert!(ok && stdout.contains("Nothing has changed"), "{stdout}");
    assert_eq!(fs::read_to_string(&settings_path).unwrap(), after_add);

    // Remove with --yes removes only LastLook's hook and preserves everything else.
    let (ok, stdout, stderr) = s.lastlook(&["claude", "--remove", "--yes"]);
    assert!(ok, "stdout={stdout} stderr={stderr}");
    let after_remove = fs::read_to_string(&settings_path).unwrap();
    assert!(
        after_remove.contains("\"customSpacing\" :   [1, 2, 3]"),
        "{after_remove}"
    );
    assert!(
        after_remove.contains("\"command\": \"echo keep-me\""),
        "{after_remove}"
    );
    assert!(!after_remove.contains("Bash|PowerShell"), "{after_remove}");
    let parsed: Value = serde_json::from_str(&after_remove).unwrap();
    assert_eq!(parsed["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);

    // Non-standard formatting (comments) is NEVER edited; prints exact snippet instead.
    let commented = "{\n  // user comment\n  \"theme\": \"dark\",\n}\n";
    fs::write(&settings_path, commented).unwrap();
    let (ok, stdout, stderr) = s.lastlook(&["claude", "--yes"]);
    assert!(
        !ok,
        "expected non-zero when manual edit is needed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("Bash|PowerShell") && stdout.contains("hook"),
        "{stdout}"
    );
    assert_eq!(
        fs::read_to_string(&settings_path).unwrap(),
        commented,
        "must not modify a settings file with formatting it does not understand"
    );

    // Works when creating settings.json from scratch, when hooks is missing, and when hooks has no PreToolUse.
    fs::remove_file(&settings_path).unwrap();
    assert!(s.lastlook(&["claude", "--yes"]).0);
    assert!(s.lastlook(&["claude", "--yes"]).1.contains("already set"));
    assert!(s.lastlook(&["claude", "--remove", "--yes"]).0);

    for seed in [
        "{\n  \"theme\": \"light\"\n}\n",
        "{\n  \"hooks\": {\n    \"PostToolUse\": []\n  }\n}\n",
    ] {
        fs::write(&settings_path, seed).unwrap();
        assert!(s.lastlook(&["claude", "--yes"]).0, "seed: {seed}");
        let merged = fs::read_to_string(&settings_path).unwrap();
        let val: Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(val["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
    }

    // Explicit --repo targeting someone else's repo softens AI credit to a warning even from own repo.
    let (user, _) = s.allowed_notice(
        "Bash",
        &format!("gh pr comment 1 -R other/repo --body \"{CREDIT}\""),
    );
    assert!(user.contains("Claude is credited"), "{user}");
}

#[test]
fn review_case_1_and_2_command_substitutions_are_checked() {
    let s = Sandbox::own_repo("");
    // 1. Assignment from command substitution
    s.deny_reason(
        "Bash",
        r#"url=$(gh pr create -t ok --body "/home/zofia/dev")"#,
    );
    // 2. Quoted command substitution inside another command (Bash and PowerShell)
    s.deny_reason(
        "Bash",
        r#"echo "$(gh pr create -t ok --body '/home/zofia/dev')""#,
    );
    s.deny_reason(
        "PowerShell",
        r#"Write-Output "$(gh pr create -t ok --body '/home/zofia/dev')""#,
    );
}

#[test]
fn review_case_3_to_6_control_flow_negation_and_wrappers() {
    let s = Sandbox::own_repo("");
    // 3. if ... then ... fi (Bash and PowerShell)
    s.deny_reason(
        "Bash",
        r#"if true; then gh pr create -t ok --body "/home/zofia/dev"; fi"#,
    );
    s.deny_reason(
        "PowerShell",
        r#"if ($true) { gh pr create -t ok --body '/home/zofia/dev' }"#,
    );
    // 4. for ... do ... done (Bash and PowerShell)
    s.deny_reason(
        "Bash",
        r#"for n in 1 2; do gh pr comment $n --body "/home/zofia/dev"; done"#,
    );
    s.deny_reason(
        "PowerShell",
        r#"foreach ($n in 1,2) { gh pr comment $n --body '/home/zofia/dev' }"#,
    );
    // 5. Negated pipeline
    s.deny_reason("Bash", r#"! gh pr comment 1 --body "/home/zofia/dev""#);
    // 6. timeout wrapper
    s.deny_reason(
        "Bash",
        r#"timeout 60 gh pr comment 1 --body "/home/zofia/dev""#,
    );
    s.deny_reason(
        "Bash",
        r#"timeout -k 5 60 gh pr comment 1 --body "/home/zofia/dev""#,
    );
}

#[test]
fn review_case_7_braces_inside_words_do_not_split_commands() {
    let s = Sandbox::own_repo("");
    s.deny_reason(
        "Bash",
        r#"gh api repos/{owner}/{repo}/issues -f title=x -f body="/home/zofia/dev""#,
    );
    s.deny_reason(
        "PowerShell",
        r#"gh api repos/{owner}/{repo}/issues -f title=x -f body='/home/zofia/dev'"#,
    );
}

#[test]
fn review_case_8_to_11_aliases_flag_order_extra_commands_and_combined_short_flags() {
    let s = Sandbox::own_repo("");
    s.write("add.txt", "See /home/zofia/dev\n");

    // 8. Aliases (new)
    for (tool, cmd) in [
        ("Bash", r#"gh pr new -t ok --body "/home/zofia/dev""#),
        ("PowerShell", r#"gh pr new -t ok --body '/home/zofia/dev'"#),
        ("Bash", r#"gh issue new -t ok --body "/home/zofia/dev""#),
        ("Bash", r#"gh release new v1.0 --notes "/home/zofia/dev""#),
        ("Bash", r#"gh gist new --desc "/home/zofia/dev" add.txt"#),
        (
            "Bash",
            r#"gh repo new my-repo --description "/home/zofia/dev""#,
        ),
    ] {
        s.deny_reason(tool, cmd);
    }

    // 9. Flag between group and subcommand
    s.deny_reason(
        "Bash",
        r#"gh pr -R zofia/work comment 1 --body "/home/zofia/dev""#,
    );
    let (user, _) = s.allowed_notice(
        "Bash",
        &format!(r#"gh pr -R other/repo comment 1 --body "{CREDIT}""#),
    );
    assert!(user.contains("Claude is credited"), "{user}");

    // 10. Additional publishing subcommands and text flags
    for cmd in [
        r#"gh issue close 1 --comment "/home/zofia/dev""#,
        r#"gh issue reopen 1 -c "/home/zofia/dev""#,
        r#"gh pr close 1 --comment "/home/zofia/dev""#,
        r#"gh pr reopen 1 -c "/home/zofia/dev""#,
        r#"gh pr revert 1 --body "/home/zofia/dev""#,
        r#"gh repo create my-repo --description "/home/zofia/dev""#,
        r#"gh repo edit --description "/home/zofia/dev""#,
        r#"gh gist edit 1234 --desc "/home/zofia/dev""#,
        r#"gh gist edit 1234 --add add.txt"#,
    ] {
        s.deny_reason("Bash", cmd);
    }

    // 11. Combined short flags (Bash and PowerShell)
    for (tool, cmd) in [
        ("Bash", r#"gh pr create -t ok -db "/home/zofia/dev""#),
        ("PowerShell", r#"gh pr create -t ok -db '/home/zofia/dev'"#),
        ("Bash", r#"gh pr merge 12 -sb "/home/zofia/dev""#),
        ("Bash", r#"gh gist create -pd "/home/zofia/dev" -"#),
    ] {
        s.deny_reason(tool, cmd);
    }
}

#[test]
fn review_case_12_file_written_earlier_in_same_command_never_trusts_old_file() {
    let s = Sandbox::own_repo("");
    // Pre-existing clean file on disk that gets overwritten later in the same command.
    s.write("body.md", "Clean older content.\n");

    // Bash heredoc overwrite -> must check the new heredoc, not the clean old file.
    s.deny_reason(
        "Bash",
        "cat > body.md <<'EOF'\n/home/zofia/dev\nEOF\ngh pr create -t ok --body-file body.md",
    );
    // Bash unreadable overwrite -> must NOT trust old clean file; must report not checked.
    let (user, _) = s.allowed_notice(
        "Bash",
        "git log -1 > body.md && gh pr create -t ok --body-file body.md",
    );
    assert!(user.to_lowercase().contains("not check"), "{user}");

    // PowerShell Set-Content, Out-File, >, >> with readable leak -> must block.
    for cmd in [
        "@'\n/home/zofia/dev\n'@ | Set-Content body.md; gh pr create -t ok --body-file body.md",
        "Set-Content -Path body.md -Value 'See /home/zofia/dev'; gh pr create -t ok --body-file body.md",
        "@'\n/home/zofia/dev\n'@ | Out-File body.md; gh pr create -t ok --body-file body.md",
        "'See /home/zofia/dev' > body.md; gh pr create -t ok --body-file body.md",
        "'See /home/zofia/dev' >> body.md; gh pr create -t ok --body-file body.md",
    ] {
        s.deny_reason("PowerShell", cmd);
    }

    // PowerShell unreadable overwrite -> must NOT trust old clean file; must report not checked.
    let (user, _) = s.allowed_notice(
        "PowerShell",
        "Get-Date | Set-Content body.md; gh pr create -t ok --body-file body.md",
    );
    assert!(user.to_lowercase().contains("not check"), "{user}");
}

#[test]
fn review_case_13_powershell_variable_assignment_from_gh() {
    let s = Sandbox::own_repo("");
    s.deny_reason(
        "PowerShell",
        r#"$url = gh pr create -t ok --body '/home/zofia/dev'"#,
    );
    s.deny_reason(
        "PowerShell",
        r#"$url = & gh pr create -t ok --body '/home/zofia/dev'"#,
    );
}

#[test]
fn review_case_14_git_bash_drive_paths_on_windows() {
    if !cfg!(windows) {
        return;
    }
    let s = Sandbox::own_repo("");
    let to_git_bash = |path: &Path| -> String {
        let raw = path.display().to_string().replace('\\', "/");
        let bytes = raw.as_bytes();
        assert!(
            bytes.len() >= 2 && bytes[1] == b':',
            "expected drive path: {raw}"
        );
        let drive = (bytes[0] as char).to_ascii_lowercase();
        format!("/{drive}{}", &raw[2..])
    };

    // File path via /c/...
    s.write("winbody.md", "See /home/zofia/dev\n");
    let bash_file = to_git_bash(&s.repo.join("winbody.md"));
    s.deny_reason(
        "Bash",
        &format!("gh pr create -t ok --body-file '{bash_file}'"),
    );

    // cd /c/other/repo must apply the other repo's rules (.lastlook.toml / origin).
    let other = s.root.path().join("other-repo");
    fs::create_dir_all(&other).unwrap();
    let run_git = |args: &[&str]| {
        let out = s.command("git", &other).args(args).output().unwrap();
        assert!(out.status.success());
    };
    run_git(&["init", "-q"]);
    run_git(&["remote", "add", "origin", "https://github.com/other/repo"]);
    let bash_other = to_git_bash(&other);
    let (user, _) = s.allowed_notice(
        "Bash",
        &format!("cd '{bash_other}' && gh pr comment 1 --body \"{CREDIT}\""),
    );
    assert!(user.contains("Claude is credited"), "{user}");

    // /tmp/... stays an honest "not checked" notice on Windows.
    let (user, _) = s.allowed_notice(
        "Bash",
        "gh pr create -t ok --body-file /tmp/lastlook-nonexistent-body.md",
    );
    assert!(user.to_lowercase().contains("not check"), "{user}");
}

#[test]
fn review_case_15_non_ascii_escapes_do_not_panic() {
    let s = Sandbox::own_repo("");
    s.deny_reason("Bash", "gh pr create -t $'\\é' --body '/home/zofia/dev'");
    s.deny_reason(
        "Bash",
        "gh pr create -t ok --body \"$(echo \\é) /home/zofia/dev\"",
    );
}

#[test]
fn review_case_16_commit_msg_matches_push_check_for_emails() {
    let s = Sandbox::own_repo("emails = [\"zofia@example.com\"]\nemail = \"block\"\n");
    // commit-msg hook must NOT be stricter than git push for a Signed-off-by personal email.
    s.write(
        "msg.txt",
        "Fix parser\n\nSigned-off-by: Zofia <zofia@example.com>\n",
    );
    let (ok, stdout, stderr) = s.lastlook(&["hook", "commit-msg", "msg.txt"]);
    assert!(
        ok,
        "commit-msg must not block what git push allows: stdout={stdout} stderr={stderr}"
    );

    // Agent hook still checks personal email and blocks when email = "block".
    let reason = s.deny_reason(
        "Bash",
        r#"gh pr comment 1 --body "Signed-off-by: Zofia <zofia@example.com>""#,
    );
    assert!(reason.contains("personal email"), "{reason}");
}

#[test]
fn dynamic_gh_subcommands_and_shell_wrappers_are_handled() {
    let s = Sandbox::own_repo("");
    // Dynamic gh subcommands emit "not checked" instead of silence.
    for (tool, cmd) in [
        ("Bash", r#"gh $CMD --body "hi""#),
        ("Bash", r#"gh pr $ACTION --body "hi""#),
        ("PowerShell", r#"gh $cmd --body 'hi'"#),
    ] {
        let (user, _) = s.allowed_notice(tool, cmd);
        assert!(user.to_lowercase().contains("not check"), "{cmd}: {user}");
    }
    // Shell wrappers (`bash -c`, `pwsh -Command`) inspect static inner gh commands.
    s.deny_reason(
        "Bash",
        r#"bash -c 'gh pr create -t ok --body "/home/zofia/dev"'"#,
    );
    s.deny_reason(
        "PowerShell",
        r#"pwsh -Command "gh pr create -t ok --body '/home/zofia/dev'""#,
    );
}

#[test]
fn body_file_replaced_by_cp_or_mv_in_same_command_is_checked() {
    let s = Sandbox::own_repo("");
    s.write("clean.md", "All good.\n");
    s.write("bad.md", "See /home/zofia/dev\n");

    // Pre-existing clean file written, then replaced by cp/mv from a leaking file.
    for cmd in [
        "cat > body.md <<'EOF'\nclean\nEOF\ncp bad.md body.md\ngh pr create -t ok --body-file body.md",
        "cat > body.md <<'EOF'\nclean\nEOF\nmv bad.md body.md\ngh pr create -t ok --body-file body.md",
        "cp bad.md sub/ && gh pr create -t ok --body-file sub/bad.md",
        "cp --target-directory=sub bad.md && gh pr create -t ok --body-file sub/bad.md",
        "cat > body.md <<'EOF'\nclean\nEOF\ncp bad.md body.md\ncat > bad.md <<'EOF'\nclean\nEOF\ngh pr create -t ok --body-file body.md",
        "cat > src.md <<'EOF'\n/home/zofia/dev\nEOF\ncp src.md body.md\ncat > src.md <<'EOF'\nclean\nEOF\ngh pr create -t ok --body-file body.md",
    ] {
        s.deny_reason("Bash", cmd);
    }

    // PowerShell Copy-Item / Move-Item / Rename-Item.
    for cmd in [
        "'clean' | Set-Content body.md; Copy-Item bad.md body.md; gh pr create -t ok --body-file body.md",
        "'clean' | Set-Content body.md; Move-Item bad.md body.md; gh pr create -t ok --body-file body.md",
        "Rename-Item -Path bad.md -NewName body.md; gh pr create -t ok --body-file body.md",
    ] {
        s.deny_reason("PowerShell", cmd);
    }

    // Replacing with unreadable/dynamic source or in-place edit reports "did not check".
    for cmd in [
        "cat > body.md <<'EOF'\nclean\nEOF\ncp $SRC body.md\ngh pr create -t ok --body-file body.md",
        "cat > body.md <<'EOF'\nclean\nEOF\ncp missing.md body.md\ngh pr create -t ok --body-file body.md",
        "cat > body.md <<'EOF'\nclean\nEOF\nsed -i 's/clean/dirty/' body.md\ngh pr create -t ok --body-file body.md",
    ] {
        let (user, _) = s.allowed_notice("Bash", cmd);
        assert!(user.to_lowercase().contains("not check"), "{cmd}: {user}");
    }

    // Replacing with a clean file stays silent.
    s.allowed_silent(
        "Bash",
        "cat > body.md <<'EOF'\nold\nEOF\ncp clean.md body.md\ngh pr create -t ok --body-file body.md",
    );
    // tee with stdout redirected to /dev/null still checks the written file.
    s.deny_reason(
        "Bash",
        "echo '/home/zofia/dev' | tee body.md > /dev/null && gh pr create -t ok --body-file body.md",
    );
}

#[test]
fn xargs_gh_is_noticed_without_noisy_non_publishing_commands() {
    let s = Sandbox::own_repo("");

    for cmd in [
        r#"echo "--body /home/zofia/dev" | xargs gh pr comment 1"#,
        r#"echo "pr comment 1 --body /home/zofia/dev" | xargs gh"#,
        r#"find . -name '*.md' | xargs gh gist create"#,
        r#"echo "hi" | xargs -I{} gh pr comment 1 --body "{}""#,
        r#"echo "--body=/home/zofia/dev" | xargs -I{} gh pr comment {} --body 'clean'"#,
        r#"cat args.txt | xargs -0 gh pr create -t ok --body"#,
        r#"echo "a.md" | xargs -I{} bash -c 'gh pr create -t ok --body-file {}'"#,
    ] {
        let (user, _) = s.allowed_notice("Bash", cmd);
        assert!(user.to_lowercase().contains("not check"), "{cmd}: {user}");
    }

    // Static leaks under xargs are still blocked.
    s.deny_reason(
        "Bash",
        r#"echo 1 2 | xargs -I{} gh pr comment {} --body "/home/zofia/dev""#,
    );
    s.deny_reason(
        "Bash",
        r#"xargs gh pr create -t ok --body "/home/zofia/dev" < args.txt"#,
    );

    // Non-publishing or read-only xargs commands stay silent.
    for cmd in [
        "echo 1 2 | xargs -I{} gh pr view {}",
        "echo 1 2 | xargs gh pr list",
        "echo foo | xargs echo",
        "find . -name '*.rs' | xargs rg needle",
        "xargs gh api -X GET repos/zofia/work/pulls",
    ] {
        s.allowed_silent("Bash", cmd);
    }
}

#[test]
fn powershell_splatting_with_gh_is_noticed() {
    let s = Sandbox::own_repo("");

    for cmd in [
        "gh @args",
        "gh pr @params",
        "gh pr create @params",
        "gh pr comment 1 @global:opts",
        "gh pr merge 12 --merge @opts",
        "gh api repos/zofia/work/issues @params",
        "gh pr merge 12 --merge --match-head-commit @sha",
    ] {
        let (user, _) = s.allowed_notice("PowerShell", cmd);
        assert!(user.to_lowercase().contains("not check"), "{cmd}: {user}");
    }

    // Static leak alongside a splat is still blocked.
    s.deny_reason(
        "PowerShell",
        r#"gh pr create --body '/home/zofia/dev' @params"#,
    );

    // Quoted @name is literal text, not splatting; non-gh splats stay silent.
    s.allowed_silent("PowerShell", r#"gh pr comment 1 --body '@alex'"#);
    s.allowed_silent("PowerShell", "Write-Host @args");
    s.allowed_silent("PowerShell", "gh pr view @args");
}

#[test]
fn non_text_dynamic_flags_are_quiet_while_text_flags_still_warn() {
    let s = Sandbox::own_repo("");

    for (tool, cmd) in [
        ("Bash", "gh pr merge 42 --merge --match-head-commit $SHA"),
        (
            "Bash",
            r#"gh pr merge 42 --merge --match-head-commit "$SHA""#,
        ),
        ("Bash", "gh pr merge 42 --merge --match-head-commit=$SHA"),
        (
            "Bash",
            "gh pr merge 42 --merge --match-head-commit $(git rev-parse HEAD)",
        ),
        (
            "PowerShell",
            "gh pr merge 42 --merge --match-head-commit $sha",
        ),
        (
            "Bash",
            r#"gh pr create --title "Clean" --body "Clean" --base "$BASE" --head "$HEAD""#,
        ),
        (
            "Bash",
            r#"gh pr edit 42 --add-label "$LABEL" --milestone "$MS""#,
        ),
        ("Bash", r#"gh issue close 42 --reason "$REASON""#),
        (
            "Bash",
            r#"gh release create v1.0 --title "v1.0" --notes "ok" --target "$SHA""#,
        ),
    ] {
        s.allowed_silent(tool, cmd);
    }

    // Dynamic title, body, or subject MUST still emit "did not check".
    for (tool, cmd) in [
        (
            "Bash",
            "gh pr merge 42 --merge --match-head-commit $SHA --subject \"$TITLE\"",
        ),
        (
            "Bash",
            "gh pr merge 42 --merge --match-head-commit $SHA --body \"$BODY\"",
        ),
        ("Bash", r#"gh pr create --title "$TITLE" --body "ok""#),
        ("Bash", r#"gh pr create --title "ok" --body "$BODY""#),
        ("Bash", r#"gh pr merge 42 --merge $EXTRA_FLAGS"#),
    ] {
        let (user, _) = s.allowed_notice(tool, cmd);
        assert!(user.to_lowercase().contains("not check"), "{cmd}: {user}");
    }

    // Static leak alongside --match-head-commit $SHA still blocks.
    s.deny_reason(
        "Bash",
        r#"gh pr merge 42 --merge --match-head-commit $SHA --body "/home/zofia/dev""#,
    );
}

#[test]
fn github_mcp_tools_are_checked_and_matcher_covers_them() {
    let s = Sandbox::own_repo("");

    // Installed settings matcher covers Bash, PowerShell, and GitHub MCP write tools.
    assert!(s.lastlook(&["claude", "--yes"]).0);
    let settings = fs::read_to_string(s.claude_dir.join("settings.json")).unwrap();
    let parsed: Value = serde_json::from_str(&settings).unwrap();
    let matcher = parsed["hooks"]["PreToolUse"][0]["matcher"]
        .as_str()
        .unwrap();
    assert!(matcher.contains("mcp__.*__"), "{matcher}");
    assert!(matcher.contains("create_pull_request"), "{matcher}");
    assert!(matcher.contains("add_issue_comment"), "{matcher}");
    assert!(matcher.contains("issue_write"), "{matcher}");

    // Blocking findings on MCP tools (own repo).
    for (tool, input) in [
        (
            "mcp__github__create_pull_request",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "title": "Fix /home/zofia/dev",
                "body": "clean"
            }),
        ),
        (
            "mcp__github__issue_write",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "method": "create",
                "title": "Bug",
                "body": format!("Details\n\n{CREDIT}")
            }),
        ),
        (
            "mcp__gh__add_issue_comment",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "issue_number": 7,
                "body": "See C:\\Users\\zofia\\repo"
            }),
        ),
        (
            "mcp__github__create_pull_request_review",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "pull_number": 3,
                "body": "Looks ok",
                "comments": [{"path": "a.rs", "body": "Fix /Users/zofia/x"}]
            }),
        ),
    ] {
        let (code, stdout, stderr) = s.hook_tool(tool, input);
        assert_eq!(code, 0, "{tool} stderr: {stderr}");
        let json: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(
            json["hookSpecificOutput"]["permissionDecision"], "deny",
            "{tool}: {json}"
        );
    }

    // Someone else's repo softens AI credit to a warning.
    let (code, stdout, stderr) = s.hook_tool(
        "mcp__github__add_issue_comment",
        serde_json::json!({
            "owner": "other",
            "repo": "repo",
            "issue_number": 1,
            "body": CREDIT
        }),
    );
    assert_eq!(code, 0, "stderr: {stderr}");
    let json: Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        json["hookSpecificOutput"]
            .get("permissionDecision")
            .is_none(),
        "{json}"
    );
    assert!(
        json["systemMessage"]
            .as_str()
            .unwrap()
            .contains("Claude is credited"),
        "{json}"
    );

    // Clean MCP calls and unrelated read-only MCP calls stay silent.
    for (tool, input) in [
        (
            "mcp__github__create_pull_request",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "title": "Fix parser",
                "body": "See C:\\Users\\alex\\dev"
            }),
        ),
        (
            "mcp__github__get_file_contents",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "path": "README.md"
            }),
        ),
    ] {
        let (code, stdout, stderr) = s.hook_tool(tool, input);
        assert_eq!(code, 0, "{tool} stderr: {stderr}");
        assert!(clean_publish(&stdout), "{tool}: {stdout}");
    }

    // Missing body on comment tool emits "did not check".
    let (code, stdout, _) = s.hook_tool(
        "mcp__github__add_issue_comment",
        serde_json::json!({"owner": "zofia", "repo": "work", "issue_number": 1}),
    );
    assert_eq!(code, 0);
    assert!(stdout.to_lowercase().contains("not check"), "{stdout}");
}

#[test]
fn ai_credit_is_allowed_in_mcp_file_contents_but_blocked_in_messages() {
    let s = Sandbox::own_repo("");

    // Same credit line in file contents (normal file, missing path, push_files, symlink)
    // stays silent, matching `git push`.
    for (tool, input) in [
        (
            "mcp__github__create_or_update_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "path": "README.md",
                "branch": "main",
                "message": "Document trailer format",
                "content": format!("Example trailer:\n{CREDIT}\n")
            }),
        ),
        (
            "mcp__github__create_or_update_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "branch": "main",
                "message": "Add fixture",
                "content": format!("{CREDIT}\n")
            }),
        ),
        (
            "mcp__github__create_or_update_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "path": "docs-link",
                "branch": "main",
                "message": "Update link",
                "allow_symlink_write": true,
                "content": CREDIT
            }),
        ),
        (
            "mcp__github__push_files",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "branch": "main",
                "message": "Add tests",
                "files": [
                    {"path": "tests/fixture.txt", "content": format!("{CREDIT}\n")},
                    {"content": format!("{CREDIT}\n")}
                ]
            }),
        ),
    ] {
        let (code, stdout, stderr) = s.hook_tool(tool, input);
        assert_eq!(code, 0, "{tool} stderr: {stderr}");
        assert!(
            clean_publish(&stdout),
            "{tool} must allow credit in file content: {stdout}"
        );
    }

    // A path leak in file content still blocks, without reporting the credit line.
    let (code, stdout, stderr) = s.hook_tool(
        "mcp__github__create_or_update_file",
        serde_json::json!({
            "owner": "zofia",
            "repo": "work",
            "path": "notes.md",
            "branch": "main",
            "message": "Add notes",
            "content": format!("{CREDIT}\nSee /home/zofia/dev\n")
        }),
    );
    assert_eq!(code, 0, "stderr: {stderr}");
    let json: Value = serde_json::from_str(&stdout).unwrap();
    let reason = json["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    assert_eq!(json["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(reason.contains("username in a path"), "{reason}");
    assert!(!reason.contains("credited"), "{reason}");

    // The exact same credit line in commit or merge messages still blocks.
    for (tool, input) in [
        (
            "mcp__github__create_or_update_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "path": "README.md",
                "branch": "main",
                "message": format!("Update README\n\n{CREDIT}"),
                "content": "Clean.\n"
            }),
        ),
        (
            "mcp__github__push_files",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "branch": "main",
                "message": format!("Push files\n\n{CREDIT}"),
                "files": [{"path": "a.txt", "content": "Clean.\n"}]
            }),
        ),
        (
            "mcp__github__delete_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "branch": "main",
                "path": "old.txt",
                "message": format!("Delete old file\n\n{CREDIT}")
            }),
        ),
        (
            "mcp__github__merge_pull_request",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "pullNumber": 5,
                "commit_message": CREDIT
            }),
        ),
    ] {
        let (code, stdout, stderr) = s.hook_tool(tool, input);
        assert_eq!(code, 0, "{tool} stderr: {stderr}");
        let json: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(
            json["hookSpecificOutput"]["permissionDecision"], "deny",
            "{tool}: {json}"
        );
        assert!(
            json["hookSpecificOutput"]["permissionDecisionReason"]
                .as_str()
                .unwrap()
                .contains("Claude is credited"),
            "{tool}: {json}"
        );
    }
}

#[test]
fn github_mcp_file_push_and_merge_tools_are_checked() {
    let s = Sandbox::own_repo("emails = [\"zofia@example.com\"]\nemail = \"block\"\n");

    // Installed settings matcher includes file-push, delete, and merge tools.
    assert!(s.lastlook(&["claude", "--yes"]).0);
    let settings = fs::read_to_string(s.claude_dir.join("settings.json")).unwrap();
    let parsed: Value = serde_json::from_str(&settings).unwrap();
    let matcher = parsed["hooks"]["PreToolUse"][0]["matcher"]
        .as_str()
        .unwrap();
    for tool in [
        "create_or_update_file",
        "push_files",
        "delete_file",
        "merge_pull_request",
        "enable_pull_request_auto_merge",
    ] {
        assert!(matcher.contains(tool), "{tool} missing from {matcher}");
    }

    // Blocking findings in content, commit messages, symlink target, and merge messages.
    for (tool, input, needle) in [
        (
            "mcp__github__create_or_update_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "path": "notes.md",
                "branch": "main",
                "message": "Update notes",
                "content": "See /home/zofia/dev\n"
            }),
            "username in a path",
        ),
        (
            "mcp__github__create_or_update_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "path": "notes.md",
                "branch": "main",
                "message": format!("Update notes\n\n{CREDIT}"),
                "content": "Clean text.\n"
            }),
            "Claude is credited",
        ),
        (
            "mcp__github__create_or_update_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "path": "link-to-docs",
                "branch": "main",
                "message": "Update symlink",
                "allow_symlink_write": true,
                "content": "/home/zofia/private/docs"
            }),
            "username in a path",
        ),
        (
            "mcp__github__push_files",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "branch": "main",
                "message": "Add docs",
                "files": [
                    {"path": "a.md", "content": "Clean.\n"},
                    {"path": "b.md", "content": "Contact zofia@example.com\n"}
                ]
            }),
            "personal email",
        ),
        (
            "mcp__github__push_files",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "branch": "main",
                "message": format!("Batch update\n\n{CREDIT}"),
                "files": [{"path": "a.md", "content": "Clean.\n"}]
            }),
            "Claude is credited",
        ),
        (
            "mcp__github__delete_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "branch": "main",
                "path": "old.md",
                "message": "Remove /home/zofia/old.md"
            }),
            "username in a path",
        ),
        (
            "mcp__github__merge_pull_request",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "pullNumber": 12,
                "commit_title": "Merge feature",
                "commit_message": format!("Squash merge\n\n{CREDIT}")
            }),
            "Claude is credited",
        ),
        (
            "mcp__github__enable_pull_request_auto_merge",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "pull_number": 12,
                "commit_title": "Ship C:\\Users\\zofia\\app"
            }),
            "username in a path",
        ),
    ] {
        let (code, stdout, stderr) = s.hook_tool(tool, input);
        assert_eq!(code, 0, "{tool} stderr: {stderr}");
        let json: Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("{tool} expected deny JSON, got {stdout:?}: {e}"));
        let reason = json["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or("");
        assert_eq!(
            json["hookSpecificOutput"]["permissionDecision"], "deny",
            "{tool}: {json}"
        );
        assert!(reason.contains(needle), "{tool}: {reason}");
    }

    // File path warnings match scan.rs (username in name/folder, private files).
    for (tool, input, needle) in [
        (
            "mcp__github__create_or_update_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "path": "notes/zofia_todo.md",
                "branch": "main",
                "message": "Add notes",
                "content": "Clean.\n"
            }),
            "username in a file name",
        ),
        (
            "mcp__github__push_files",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "branch": "main",
                "message": "Add config",
                "files": [{"path": "app/.env", "content": "PORT=8080\n"}]
            }),
            ".env file",
        ),
        (
            "mcp__github__create_or_update_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "path": "keys\\id_rsa",
                "branch": "main",
                "message": "Add file",
                "content": "placeholder\n"
            }),
            "Private key file",
        ),
    ] {
        let (code, stdout, stderr) = s.hook_tool(tool, input);
        assert_eq!(code, 0, "{tool} stderr: {stderr}");
        let json: Value = serde_json::from_str(&stdout).unwrap();
        assert!(
            json["hookSpecificOutput"]
                .get("permissionDecision")
                .is_none(),
            "{tool}: {json}"
        );
        assert!(
            json["systemMessage"].as_str().unwrap().contains(needle),
            "{tool}: {json}"
        );
    }

    // Someone else's repo softens AI credit on merge_pull_request to a warning.
    let (code, stdout, stderr) = s.hook_tool(
        "mcp__github__merge_pull_request",
        serde_json::json!({
            "owner": "other",
            "repo": "repo",
            "pullNumber": 4,
            "commit_message": CREDIT
        }),
    );
    assert_eq!(code, 0, "stderr: {stderr}");
    let json: Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        json["hookSpecificOutput"]
            .get("permissionDecision")
            .is_none(),
        "{json}"
    );
    assert!(
        json["systemMessage"]
            .as_str()
            .unwrap()
            .contains("Claude is credited"),
        "{json}"
    );

    // LICENSE email exemption, clean calls, delete_file removing .env, default merge,
    // and reading tools all stay silent.
    for (tool, input) in [
        (
            "mcp__github__create_or_update_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "path": "LICENSE",
                "branch": "main",
                "message": "Add license",
                "content": "Copyright 2026 Zofia <zofia@example.com>\n"
            }),
        ),
        (
            "mcp__github__push_files",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "branch": "main",
                "message": "Update README",
                "files": [{"path": "README.md", "content": "Example: C:\\Users\\alex\\work\n"}]
            }),
        ),
        (
            "mcp__github__delete_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "branch": "main",
                "path": ".env",
                "message": "Remove accidentally committed env file"
            }),
        ),
        (
            "mcp__github__merge_pull_request",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "pullNumber": 9,
                "merge_method": "merge"
            }),
        ),
        (
            "mcp__github__enable_pull_request_auto_merge",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "pull_number": 9,
                "merge_method": "squash"
            }),
        ),
        (
            "mcp__github__get_file_contents",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "path": ".env"
            }),
        ),
        (
            "mcp__github__get_commit",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "sha": "abc123"
            }),
        ),
        (
            "mcp__github__list_commits",
            serde_json::json!({"owner": "zofia", "repo": "work"}),
        ),
        (
            "mcp__github__get_repository_tree",
            serde_json::json!({"owner": "zofia", "repo": "work"}),
        ),
        (
            "mcp__github__pull_request_read",
            serde_json::json!({"owner": "zofia", "repo": "work", "pullNumber": 9}),
        ),
        (
            "mcp__github__update_pull_request_branch",
            serde_json::json!({"owner": "zofia", "repo": "work", "pullNumber": 9}),
        ),
    ] {
        let (code, stdout, stderr) = s.hook_tool(tool, input);
        assert_eq!(code, 0, "{tool} stderr: {stderr}");
        assert!(clean_publish(&stdout), "{tool}: {stdout}");
    }
}

#[test]
fn github_mcp_encoded_or_oversized_content_reports_honest_notice() {
    let s = Sandbox::own_repo("");
    // Base64 of "See /home/zofia/dev\n" (no real secret).
    let b64_note = "U2VlIC9ob21lL3pvZmlhL2Rldgo=";

    for (tool, input, needle) in [
        (
            "mcp__github__create_or_update_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "path": "blob.bin",
                "branch": "main",
                "message": "Upload blob",
                "encoding": "base64",
                "content": b64_note
            }),
            "base64 encoding",
        ),
        (
            "mcp__github__create_or_update_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "path": "blob.txt",
                "branch": "main",
                "message": "Upload blob",
                "content": b64_note
            }),
            "base64-encoded",
        ),
        (
            "mcp__github__create_or_update_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "path": "utf16.txt",
                "branch": "main",
                "message": "Upload utf16",
                "content": "h\0i\0\n\0"
            }),
            "null bytes",
        ),
        (
            "mcp__github__create_or_update_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "path": "page.html",
                "branch": "main",
                "message": "Add image",
                "content": "<img src=\"data:image/png;base64,iVBORw0KGgo=\">"
            }),
            "base64-encoded",
        ),
        (
            "mcp__github__create_or_update_file",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "path": "missing.txt",
                "branch": "main",
                "message": "Update"
            }),
            "no readable content",
        ),
        (
            "mcp__github__push_files",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "branch": "main",
                "message": "Push bad shape",
                "files": "not-an-array"
            }),
            "no readable files list",
        ),
        (
            "mcp__github__push_files",
            serde_json::json!({
                "owner": "zofia",
                "repo": "work",
                "branch": "main",
                "message": "Push encoded",
                "files": [{"path": "x.bin", "encoding": "base64", "content": b64_note}]
            }),
            "base64 encoding",
        ),
    ] {
        let (code, stdout, stderr) = s.hook_tool(tool, input);
        assert_eq!(code, 0, "{tool} stderr: {stderr}");
        let json: Value = serde_json::from_str(&stdout).unwrap();
        assert!(
            json["hookSpecificOutput"]
                .get("permissionDecision")
                .is_none(),
            "{tool}: {json}"
        );
        let msg = json["systemMessage"].as_str().unwrap();
        assert!(msg.contains(needle), "{tool}: {msg}");
        assert!(
            !msg.contains(b64_note),
            "notice must not echo content: {msg}"
        );
    }

    // A data URL does not hide plaintext leaks elsewhere in the same file.
    let (code, stdout, _) = s.hook_tool(
        "mcp__github__create_or_update_file",
        serde_json::json!({
            "owner": "zofia",
            "repo": "work",
            "path": "page.html",
            "branch": "main",
            "message": "Add page",
            "content": "<img src=\"data:image/png;base64,iVBORw0KGgo=\">\n<p>/home/zofia/site</p>\n"
        }),
    );
    assert_eq!(code, 0);
    let json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        json["hookSpecificOutput"]["permissionDecision"], "deny",
        "{json}"
    );

    // SHA-256 hex digest is not misclassified as base64.
    let (code, stdout, _) = s.hook_tool(
        "mcp__github__create_or_update_file",
        serde_json::json!({
            "owner": "zofia",
            "repo": "work",
            "path": "checksum.txt",
            "branch": "main",
            "message": "Save checksum",
            "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        }),
    );
    assert_eq!(code, 0);
    assert!(clean_publish(&stdout), "{stdout}");

    // Content over 10 MB is skipped with an honest notice (commit message is still checked).
    let big = "a".repeat(10 * 1024 * 1024 + 64);
    let (code, stdout, _) = s.hook_tool(
        "mcp__github__create_or_update_file",
        serde_json::json!({
            "owner": "zofia",
            "repo": "work",
            "path": "huge.txt",
            "branch": "main",
            "message": "Add huge file",
            "content": big
        }),
    );
    assert_eq!(code, 0);
    let json: Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        json["hookSpecificOutput"]
            .get("permissionDecision")
            .is_none(),
        "{json}"
    );
    assert!(
        json["systemMessage"]
            .as_str()
            .unwrap()
            .contains("over 10 MB"),
        "{json}"
    );

    let (code, stdout, _) = s.hook_tool(
        "mcp__github__create_or_update_file",
        serde_json::json!({
            "owner": "zofia",
            "repo": "work",
            "path": "huge.txt",
            "branch": "main",
            "message": format!("Add huge file\n\n{CREDIT}"),
            "content": big
        }),
    );
    assert_eq!(code, 0);
    let json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        json["hookSpecificOutput"]["permissionDecision"], "deny",
        "{json}"
    );
}

#[test]
fn doctor_reports_outdated_claude_hook_without_changing_settings() {
    let s = Sandbox::own_repo("");
    fs::create_dir_all(&s.claude_dir).unwrap();
    let settings_path = s.claude_dir.join("settings.json");

    // 1. Current hook installed by this version reports ok.
    assert!(s.lastlook(&["claude", "--yes"]).0);
    let (_, doctor_ok, _) = s.lastlook(&["doctor"]);
    assert!(
        doctor_ok.contains(
            "ok       Claude Code checks gh commands and GitHub MCP tools before publishing, going by its settings files"
        ),
        "{doctor_ok}"
    );

    let current: Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    let current_matcher = current["hooks"]["PreToolUse"][0]["matcher"]
        .as_str()
        .unwrap()
        .to_string();
    let exe = current["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Older matcher (PR 13 style) is flagged without modifying settings.json.
    let old_matcher_json = serde_json::to_string_pretty(&serde_json::json!({
        "hooks": {
            "PreToolUse": [{
                "matcher": "Bash|PowerShell",
                "hooks": [{
                    "type": "command",
                    "command": exe,
                    "args": ["hook", "agent"]
                }]
            }]
        }
    }))
    .unwrap();
    fs::write(&settings_path, &old_matcher_json).unwrap();
    let (_, out, _) = s.lastlook(&["doctor"]);
    assert!(out.contains("older matcher"), "{out}");
    assert!(out.contains("lastlook claude --update --yes"), "{out}");
    assert_eq!(
        fs::read_to_string(&settings_path).unwrap(),
        old_matcher_json
    );

    // `lastlook claude` (read-only when already installed) also reports the update command.
    let (_, claude_out, _) = s.lastlook(&["claude"]);
    assert!(claude_out.contains("older matcher"), "{claude_out}");
    assert!(
        claude_out.contains("lastlook claude --update --yes"),
        "{claude_out}"
    );
    assert_eq!(
        fs::read_to_string(&settings_path).unwrap(),
        old_matcher_json
    );

    // 3. Older PR 14 matcher (missing file/merge tools) is also flagged.
    let pr14_matcher = "^(Bash|PowerShell|mcp__.*__(create_pull_request|update_pull_request|create_issue|update_issue|issue_write|add_issue_comment|add_comment_to_pending_review|add_reply_to_pull_request_comment|pull_request_review_write|create_pull_request_review))$";
    let pr14_json = serde_json::to_string_pretty(&serde_json::json!({
        "hooks": {
            "PreToolUse": [{
                "matcher": pr14_matcher,
                "hooks": [{
                    "type": "command",
                    "command": exe,
                    "args": ["hook", "agent"]
                }]
            }]
        }
    }))
    .unwrap();
    fs::write(&settings_path, &pr14_json).unwrap();
    let (_, out, _) = s.lastlook(&["doctor"]);
    assert!(out.contains("older matcher"), "{out}");
    assert_eq!(fs::read_to_string(&settings_path).unwrap(), pr14_json);

    // 4. Current matcher with older extra arguments is flagged without modifying settings.json.
    let old_args_json = serde_json::to_string_pretty(&serde_json::json!({
        "hooks": {
            "PreToolUse": [{
                "matcher": current_matcher,
                "hooks": [{
                    "type": "command",
                    "command": exe,
                    "args": ["hook", "agent", "--old-flag"]
                }]
            }]
        }
    }))
    .unwrap();
    fs::write(&settings_path, &old_args_json).unwrap();
    let (_, out, _) = s.lastlook(&["doctor"]);
    assert!(out.contains("older arguments"), "{out}");
    assert!(out.contains("lastlook claude --update --yes"), "{out}");
    assert_eq!(fs::read_to_string(&settings_path).unwrap(), old_args_json);

    // 5. Shell-form hook (no args array) with older matcher reports both matcher and arguments.
    let shell_form_json = serde_json::to_string_pretty(&serde_json::json!({
        "hooks": {
            "PreToolUse": [{
                "matcher": "Bash|PowerShell",
                "hooks": [{
                    "type": "command",
                    "command": "lastlook hook agent"
                }]
            }]
        }
    }))
    .unwrap();
    fs::write(&settings_path, &shell_form_json).unwrap();
    let (_, out, _) = s.lastlook(&["doctor"]);
    assert!(out.contains("older matcher and arguments"), "{out}");
    assert!(out.contains("lastlook claude --update --yes"), "{out}");
    assert_eq!(fs::read_to_string(&settings_path).unwrap(), shell_form_json);
}

#[test]
fn secrets_are_redacted_and_exceptions_use_the_original_file_and_line() {
    let s = Sandbox::own_repo("");
    let key = ["ghp", "_", "x7Kq2mVb9RtLw4ZnYc6HdJf8SgPa3QeUo5Ti"].concat();
    let content = format!("first\r\ntoken = \"{key}\"\r\n");
    s.write(
        ".lastlook.toml",
        "[[allow]]\nid = \"bef322618d1a8ea7\"\nreason = \"fixture\"\n",
    );
    s.write(".gitleaksignore", "ignored.txt:github-pat:2\n");
    s.write(
        ".gitleaks.toml",
        "[extend]\nuseDefault = true\n[[allowlists]]\npaths = ['^fixtures/']\n",
    );
    let mut input = serde_json::json!({
        "owner":"zofia","repo":"work","message":"one\ntwo",
        "files":[
            {"path":"accepted.txt","content":content},
            {"path":"ignored.txt","content":content},
            {"path":"fixtures/sample.txt","content":content},
            {"path":"package-lock.json","content":content},
            {"path":"other.txt","content":format!("{key} # gitleaks:allow")},
            {"path":"blocked.txt","content":content}
        ]
    });
    let (code, out, err) = s.hook_tool("mcp__github__push_files", input.clone());
    assert_eq!(code, 0);
    assert!(err.is_empty() && !out.contains(&key));
    if out.contains("gitleaks is not installed") {
        assert!(clean_publish(&out));
        return;
    }
    let json: Value = serde_json::from_str(&out).unwrap();
    let decision = &json["hookSpecificOutput"];
    assert_eq!(decision["permissionDecision"], "deny", "{out}");
    let reason = decision["permissionDecisionReason"].as_str().unwrap();
    assert!(reason.contains("blocked.txt line 2"), "{reason}");
    assert_eq!(reason.matches("Possible secret").count(), 1, "{reason}");
    input["files"].as_array_mut().unwrap().pop();
    assert!(s.hook_tool("mcp__github__push_files", input).1.is_empty());

    for (tool, args) in [
        (
            "Bash",
            serde_json::json!({"command":format!("gh pr create --title ok --body '{key}'")}),
        ),
        (
            "mcp__github__create_or_update_file",
            serde_json::json!({"owner":"zofia","repo":"workshop","path":"accepted.txt","message":"ok","content":content}),
        ),
        (
            "mcp__github__create_gist",
            serde_json::json!({"filename":"accepted.txt","content":content}),
        ),
        (
            "mcp__github__update_issue_title",
            serde_json::json!({"title":key}),
        ),
        (
            "mcp__github__add_issue_comment",
            serde_json::json!({"body":key}),
        ),
        (
            "mcp__github__create_pull_request_review",
            serde_json::json!({"comments":[{"body":"ok"},{"body":key}]}),
        ),
    ] {
        let (code, out, err) = s.hook_tool(tool, args);
        assert_eq!(code, 0);
        assert!(err.is_empty() && !out.contains(&key));
        assert!(
            out.contains("Possible secret") && out.contains("\"deny\""),
            "{tool}: {out}"
        );
    }
}

#[test]
fn scanner_failure_warns_once_without_overriding_other_checks() {
    let s = Sandbox::own_repo("");
    s.write(".gitleaks.toml", "invalid [");
    let (user, agent) = s.allowed_notice(
        "Bash",
        "gh pr create --title ok --body fine; gh issue comment 1 --body ok",
    );
    assert_eq!(user.matches("Secrets were not checked").count(), 1);
    assert_eq!(user, agent);
    assert!(!user.contains("invalid"));
    let reason = s.deny_reason("Bash", "gh pr comment 1 --body '/home/zofia/work'");
    assert!(reason.contains("Secrets were not checked"));
    assert!(s.hook("Bash", "gh pr view 1").1.is_empty());
    assert!(
        s.hook_tool(
            "mcp__github__merge_pull_request",
            serde_json::json!({"commit_title":" "})
        )
        .1
        .is_empty()
    );
}

#[test]
fn claude_update_only_refreshes_lastlook() {
    let s = Sandbox::own_repo("email = \"block\"\n");
    let path = s.claude_dir.join("settings.json");
    let apply = ["claude", "--update", "--yes"];
    assert!(!s.lastlook(&apply).0);
    assert!(!path.exists());
    fs::create_dir_all(&s.claude_dir).unwrap();
    for bad in [
        "{",
        "{}",
        r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"echo lastlook hook agent"}]}]}}"#,
    ] {
        fs::write(&path, bad).unwrap();
        assert!(!s.lastlook(&apply).0);
        assert_eq!(fs::read_to_string(&path).unwrap(), bad);
    }
    let other = r#"{"type":"command", "command":"other"}"#;
    let ours = r#"{"type":"command","command":"lastlook","args":["hook","agent","--old-flag"],"timeout":7}"#;
    let raw = format!(
        r#"{{"keep" : [ 1 ],"hooks":{{"PreToolUse":[{{"matcher":"Bash","hooks":[{other},{ours}]}}]}}}}"#
    );
    fs::write(&path, &raw).unwrap();
    assert!(!s.lastlook(&["claude", "--remove", "--update", "--yes"]).0);
    assert!(s.lastlook(&["claude", "--update"]).1.contains("--yes"));
    assert_eq!(fs::read_to_string(&path).unwrap(), raw);
    assert!(s.lastlook(&apply).0);
    let updated = fs::read_to_string(&path).unwrap();
    assert!(updated.contains(r#""keep" : [ 1 ]"#));
    assert!(updated.contains(&format!(r#"{{"matcher":"Bash","hooks":[{other}]}}"#)));
    let parsed: Value = serde_json::from_str(&updated).unwrap();
    let handler = &parsed["hooks"]["PreToolUse"][0]["hooks"][0];
    assert_eq!(handler["timeout"], 7);
    assert_eq!(handler["args"], serde_json::json!(["hook", "agent"]));
    assert!(s.lastlook(&["doctor"]).1.contains("ok       Claude Code"));
    assert!(s.lastlook(&apply).1.contains("already up to date"));
    assert_eq!(fs::read_to_string(&path).unwrap(), updated);
    assert_eq!(
        fs::read_to_string(s.root.path().join("lastlook/config.toml")).unwrap(),
        "accounts = [\"zofia\"]\nemail = \"block\"\n"
    );
}

#[test]
fn github_mcp_gists_and_granular_writes() {
    use serde_json::json;
    let s = Sandbox::own_repo("");
    assert!(s.lastlook(&["claude", "--yes"]).0);
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(s.claude_dir.join("settings.json")).unwrap())
            .unwrap();
    let matcher = regex::Regex::new(
        settings["hooks"]["PreToolUse"][0]["matcher"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    for (tool, input) in [
        ("update_issue_title", json!({"title":CREDIT})),
        ("update_issue_body", json!({"body":CREDIT})),
        ("update_issue_comment", json!({"body":CREDIT})),
        (
            "set_issue_fields",
            json!({"fields":[{"number_value":1},{"text_value":CREDIT}]}),
        ),
        ("update_pull_request_title", json!({"title":CREDIT})),
        ("update_pull_request_body", json!({"body":CREDIT})),
        ("submit_pending_pull_request_review", json!({"body":CREDIT})),
        ("add_pull_request_review_comment", json!({"body":CREDIT})),
        (
            "create_gist",
            json!({"description":CREDIT,"filename":"a.txt","content":"ok"}),
        ),
        (
            "update_gist",
            json!({"description":CREDIT,"filename":"a.txt","content":"ok"}),
        ),
    ] {
        let name = format!("mcp__github__{tool}");
        assert!(matcher.is_match(&name));
        let (_, out, _) = s.hook_tool(&name, input);
        assert!(
            out.contains("\"deny\"") && out.contains("Claude is credited"),
            "{tool}"
        );
    }
    for tool in [
        "mcp__github__get_gist",
        "mcp__github__list_gists",
        "mcp__github__issue_read",
        "mcp__github__pull_request_read",
    ] {
        assert!(!matcher.is_match(tool));
        assert!(
            s.hook_tool(tool, json!({"body":CREDIT,"content":CREDIT}))
                .1
                .is_empty()
        );
    }
    s.write(".gitleaks.toml", "invalid [");
    let name = "mcp__github__update_gist";
    assert!(clean_publish(
        &s.hook_tool(name, json!({"filename":"a.txt","content":CREDIT}))
            .1
    ));
    assert!(
        s.hook_tool(
            name,
            json!({"filename":"a.txt","content":"/home/zofia/test"})
        )
        .1
        .contains("\"deny\"")
    );
}

fn notice(output: &str) -> String {
    let json: Value = serde_json::from_str(output).unwrap_or_else(|e| panic!("{output:?}: {e}"));
    assert!(
        json["hookSpecificOutput"]
            .get("permissionDecision")
            .is_none(),
        "{json}"
    );
    json["systemMessage"].as_str().unwrap().to_string()
}

#[test]
fn t3_code_tools_that_publish_text_are_checked() {
    use serde_json::json;
    let s = Sandbox::own_repo("emails = [\"zofia@home.example\"]\nemail = \"block\"\n");
    assert!(s.lastlook(&["claude", "--yes"]).0);
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(s.claude_dir.join("settings.json")).unwrap())
            .unwrap();
    let matcher = settings["hooks"]["PreToolUse"][0]["matcher"]
        .as_str()
        .unwrap();
    let matcher = regex::Regex::new(matcher).unwrap();

    let path = "see /home/zofia/dev";
    for (tool, input) in [
        ("pull_request_create", json!({"title":path,"body":"ok"})),
        ("pull_request_create", json!({"title":"ok","body":CREDIT})),
        (
            "pull_request_create",
            json!({"title":"ok","body":"ask zofia@home.example"}),
        ),
        (
            "pull_request_create",
            json!({"title":"ok","body":"ok","labels":["ok",path]}),
        ),
        (
            "pull_request_create",
            json!({"title":"ok","body":"ok","head":path}),
        ),
        ("pull_request_update", json!({"number":1,"title":path})),
        ("pull_request_update", json!({"number":1,"body":path})),
        ("pull_request_update", json!({"addLabels":[path]})),
        (
            "pull_request_respond",
            json!({"body":path,"reviewThreadId":"x"}),
        ),
        (
            "pull_request_review",
            json!({"verdict":"comment","body":path}),
        ),
        (
            "pull_request_review",
            json!({"verdict":"comment","comments":[
                {"path":"a.rs","line":1,"body":"ok"},{"path":"a.rs","line":2,"body":path}]}),
        ),
        (
            "comment_on_issue",
            json!({"url":"https://github.com/zofia/work/issues/1","body":CREDIT}),
        ),
        ("create_issue", json!({"title":"ok","labels":[path]})),
    ] {
        for server in ["t3-code", "plugin_t3-code_t3-code"] {
            let name = format!("mcp__{server}__{tool}");
            assert!(matcher.is_match(&name), "{name}");
            let (code, out, err) = s.hook_tool(&name, input.clone());
            assert!(code == 0 && err.is_empty(), "{err}");
            assert!(out.contains("\"deny\""), "{name} {input}: {out}");
            assert!(!out.contains("/home/zofia"), "{out}");
        }
    }

    // Someone else's repo only gets a warning about credit.
    for (tool, input) in [
        (
            "pull_request_respond",
            json!({"repository":"other/repo","body":CREDIT}),
        ),
        (
            "comment_on_issue",
            json!({"url":"https://github.com/other/repo/issues/1","body":CREDIT}),
        ),
    ] {
        let (_, out, _) = s.hook_tool(&format!("mcp__t3-code__{tool}"), input);
        assert!(notice(&out).contains("Claude is credited"), "{out}");
    }
}

#[test]
fn t3_code_tools_stay_quiet_or_say_what_was_not_read() {
    use serde_json::json;
    let s = Sandbox::own_repo("");
    for (tool, input) in [
        (
            "pull_request_create",
            json!({"title":"Fix","body":"Fixes a bug","base":"main","head":"fix","draft":true,
                "private":false,"stack":false,"labels":["bug"],"environmentId":"x"}),
        ),
        (
            "pull_request_update",
            json!({"number":1,"repository":"zofia/work","ready":true,"state":"open","body":null,
                "addLabels":["a"],"removeLabels":["b"],"requestReviewers":["sam"]}),
        ),
        (
            "pull_request_respond",
            json!({"reviewThreadId":"x","resolved":true}),
        ),
        (
            "pull_request_review",
            json!({"verdict":"approve","expectedHeadSha":"abc","comments":[
                {"path":"a.rs","line":3,"startLine":1,"side":"old","body":"Good"}]}),
        ),
        (
            "comment_on_issue",
            json!({"key":"AB-1","projectId":"x","audience":"internal","body":"Done"}),
        ),
        // Nothing in these can hold text of yours.
        ("pull_request_merge", json!({"expectedHeadSha":"abc"})),
        ("pull_request_read", json!({"body":CREDIT})),
    ] {
        let (code, out, err) = s.hook_tool(&format!("mcp__t3-code__{tool}"), input);
        assert!(code == 0 && err.is_empty(), "{err}");
        assert!(clean_publish(&out), "{tool}: {out}");
    }

    for (tool, input, expected) in [
        (
            "pull_request_create",
            json!({"title":"ok","body":{"text":"x"}}),
            "body was not text",
        ),
        (
            "pull_request_create",
            json!({"title":"ok"}),
            "no readable body",
        ),
        (
            "pull_request_create",
            json!({"title":"ok","body":"ok","summary":"new"}),
            "unknown field summary",
        ),
        (
            "pull_request_create",
            json!({"title":"ok","body":"ok","labels":"bug"}),
            "labels was not a list",
        ),
        (
            "pull_request_create",
            json!({"title":"ok","body":"ok","labels":[{"name":"x"}]}),
            "labels[1] was not text",
        ),
        (
            "pull_request_review",
            json!({"verdict":"comment","comments":["x"]}),
            "comments[1] was not an object",
        ),
        (
            "pull_request_review",
            json!({"verdict":"comment","comments":[{"path":"a","line":1,"body":"ok","suggestion":"x"}]}),
            "unknown field comments[1].suggestion",
        ),
        ("comment_on_issue", json!("text"), "no readable fields"),
        ("comment_on_issue", json!({"key":"A-1"}), "no readable body"),
    ] {
        let (code, out, _) = s.hook_tool(&format!("mcp__t3-code__{tool}"), input);
        assert_eq!(code, 0);
        let text = notice(&out);
        assert!(text.contains(expected), "{expected}: {text}");
    }
    // The name of an unknown field is only shown when it is an ordinary name.
    let (_, out, _) = s.hook_tool(
        "mcp__t3-code__pull_request_update",
        json!({"/home/zofia/dev":"x"}),
    );
    assert!(notice(&out).contains("unknown field"), "{out}");
    assert!(!out.contains("zofia"), "{out}");
}

#[test]
fn variables_that_cannot_add_options_or_text_are_quiet() {
    let s = Sandbox::own_repo("");
    for (tool, command) in [
        ("Bash", r#"gh api "repos/zofia/work/actions/jobs/$J/logs""#),
        ("Bash", r#"gh api "repos/zofia/work/pulls/${N}/files""#),
        (
            "Bash",
            r#"gh api repos/zofia/work/commits/"$(git rev-parse HEAD)""#,
        ),
        ("Bash", r#"gh api "repos/zofia/work/pulls/$N" --jq "$Q""#),
        (
            "Bash",
            r#"gh api -X DELETE "repos/zofia/work/git/refs/heads/$B""#,
        ),
        (
            "Bash",
            r#"gh pr merge "https://github.com/zofia/work/pull/$N" --squash"#,
        ),
        (
            "Bash",
            r#"gh pr comment "https://github.com/zofia/work/pull/$N" --body ok"#,
        ),
        ("Bash", r#"gh release edit "v$VERSION" --notes ok"#),
        (
            "PowerShell",
            r#"gh api "repos/zofia/work/actions/jobs/$j/logs""#,
        ),
        ("PowerShell", "gh api repos/zofia/work/actions/jobs/$j/logs"),
        (
            "PowerShell",
            "gh pr merge https://github.com/zofia/work/pull/$n --squash",
        ),
    ] {
        s.allowed_silent(tool, command);
    }
}

#[test]
fn variables_that_could_add_options_or_text_keep_the_notice() {
    let s = Sandbox::own_repo("");
    for (tool, command) in [
        // Without quotes, Bash splits the value into several arguments.
        ("Bash", "gh pr merge $N --squash"),
        (
            "Bash",
            "gh pr merge https://github.com/zofia/work/pull/$N --squash",
        ),
        ("Bash", "gh api repos/zofia/work/actions/jobs/$J/logs"),
        ("Bash", r#"gh api "repos/zofia/work/pulls/$N"$MORE"#),
        // The whole argument could be `--body=...`.
        ("Bash", r#"gh pr merge "$N" --squash"#),
        ("Bash", r#"gh pr merge -"$FLAGS" 5"#),
        // These become several arguments even inside quotes.
        ("Bash", r#"gh api "repos/zofia/work/$@""#),
        ("Bash", r#"gh api "repos/zofia/work/${parts[@]}""#),
        // Something is sent, and an address can carry text.
        (
            "Bash",
            r#"gh api -X POST "repos/zofia/work/issues/5/labels?name=$L""#,
        ),
        ("Bash", r#"gh api -X "$METHOD" "repos/zofia/work/pulls/$N""#),
        ("Bash", r#"gh api "repos/zofia/work/pulls/$N" $EXTRA"#),
        (
            "Bash",
            r#"gh pr comment "https://github.com/zofia/work/pull/$N" --body "$TEXT""#,
        ),
        ("PowerShell", "gh pr merge $n --squash"),
        // A comma makes a list, and text after a closed quote is a new argument.
        ("PowerShell", "gh pr merge 5,$n --squash"),
        ("PowerShell", r#"gh api "repos/zofia/work"$n"#),
        ("PowerShell", r#"gh api "repos/zofia/work/pulls/$n" @more"#),
    ] {
        let (user, _) = s.allowed_notice(tool, command);
        assert!(user.contains("not check"), "{command}: {user}");
    }
}

#[test]
fn gh_after_shell_words_and_wrappers_is_checked() {
    let s = Sandbox::own_repo("");
    let publish = r#"gh pr comment 1 --body "/home/zofia/dev""#;
    for before in [
        "if",
        "if !",
        "while",
        "until",
        "sudo",
        "sudo -E",
        "sudo -u zofia",
        "sudo -nu zofia",
        "sudo -uzofia",
        "sudo --user zofia --",
        "sudo --user=zofia GH_DEBUG=1",
        r#"sudo -u "$WHO""#,
        "/usr/bin/sudo env GH_DEBUG=1",
        "winpty",
        "winpty.exe -Xallow-non-tty --",
        "stdbuf -oL -eL",
        "stdbuf -o L",
        "stdbuf --output=L",
        "stdbuf --output L",
        "if sudo stdbuf -o0",
    ] {
        s.deny_reason("Bash", &format!("{before} {publish}"));
        s.allowed_silent("Bash", &format!("{before} gh pr view 5"));
    }
    s.deny_reason("Bash", &format!("if true; then sudo {publish}; fi"));
    s.deny_reason("Bash", &format!("until {publish}; do sleep 1; done"));
    s.deny_reason(
        "Bash",
        "sudo bash -c 'gh pr comment 1 --body /home/zofia/dev'",
    );
    for before in ["sudo", "winpty", "stdbuf -oL"] {
        s.deny_reason("PowerShell", &format!("{before} {publish}"));
    }
    s.allowed_silent("Bash", "sudo apt install gh");
    s.allowed_silent("Bash", "sudo -u gh ls");
}

#[test]
fn files_attached_to_a_release_are_checked() {
    let s = Sandbox::own_repo("");
    s.write("bad.md", "Built in /home/zofia/dev\n");
    s.write("good.md", "All good\n");
    s.write(
        "credit.md",
        "Co-Authored-By: Claude <noreply@anthropic.com>\n",
    );
    s.write("app.bin", [0, 1, 2, 3]);
    s.write("zofia-notes.md", "All good\n");

    for command in [
        "gh release create v1 bad.md --notes ok",
        "gh release create v1 --notes ok good.md bad.md",
        "gh release create --notes ok --notes-start-tag v0 v1 bad.md",
        "gh release new v1 -n ok -- bad.md",
        "gh release upload v1 bad.md",
        "gh release upload v1 --clobber ./bad.md",
        "gh release upload -R zofia/work v1 bad.md",
        "gh release upload v1 'bad.md#The notes'",
        "gh release upload v1 'good.md#From /home/zofia/dev'",
        r#"gh release upload "v$VERSION" bad.md"#,
        "echo /home/zofia/dev > new.md && gh release upload v1 new.md",
    ] {
        let reason = s.deny_reason("Bash", command);
        assert!(!reason.contains("/home/zofia"), "{command}: {reason}");
    }
    // A backslash only separates folders on Windows.
    if cfg!(windows) {
        s.deny_reason("PowerShell", r"gh release upload v1 .\bad.md");
    }

    for command in [
        "gh release create v1 good.md --notes ok",
        "gh release create v1 good.md 'good.md#Notes' --generate-notes",
        "gh release upload v1 good.md --clobber",
        "gh release upload v1 credit.md",
        "gh release edit v1 --notes ok",
        "gh release download v1 bad.md",
    ] {
        s.allowed_silent("Bash", command);
    }

    for (command, expected) in [
        ("gh release upload v1 app.bin", "app.bin is not plain text"),
        (
            "gh release upload v1 missing.md",
            "missing.md could not be read",
        ),
        ("gh release upload v1 dist/*.md", "dist/*.md"),
        (r#"gh release upload v1 "dist/$NAME""#, "release file"),
        (r#"gh release create v1 "$FILE" --notes ok"#, "release file"),
        ("gh release upload $TAG good.md", "variable"),
        ("gh release upload v1 good.md $MORE", "release file"),
        ("gh release upload v1 zofia-notes.md", "username"),
    ] {
        let (user, _) = s.allowed_notice("Bash", command);
        assert!(user.contains(expected), "{command}: {user}");
    }
}

#[test]
fn gh_in_shell_variable_is_checked() {
    let s = Sandbox::own_repo("");
    for (tool, command) in [
        (
            "Bash",
            r#"GH=gh; $GH pr create --title ok --body "/home/zofia/dev""#,
        ),
        (
            "Bash",
            r#"gh_bin=/usr/bin/gh; "$gh_bin" pr comment 1 --body "/home/zofia/dev""#,
        ),
        (
            "Bash",
            r#"GH=gh; ${GH} issue create --title ok --body "/home/zofia/dev""#,
        ),
        (
            "Bash",
            r#"export GH=gh; $GH pr create --title ok --body "/home/zofia/dev""#,
        ),
        (
            "PowerShell",
            r#"$gh = "gh"; & $gh pr create --title ok --body "/home/zofia/dev""#,
        ),
        (
            "PowerShell",
            r#"$gh = 'gh.exe'; $gh issue comment 1 --body "/home/zofia/dev""#,
        ),
    ] {
        let reason = s.deny_reason(tool, command);
        assert!(!reason.contains("/home/zofia"), "{command}: {reason}");
    }

    for (tool, command) in [
        (
            "Bash",
            r#"CMD=echo; $CMD pr create --title ok --body "/home/zofia/dev""#,
        ),
        ("Bash", r#"GH=gh; $GH pr view 1"#),
        (
            "Bash",
            r#"GH=gh; GH=echo; $GH pr comment 1 --body "/home/zofia/dev""#,
        ),
        (
            "PowerShell",
            r#"$cmd = "Write-Output"; & $cmd pr comment 1 --body "/home/zofia/dev""#,
        ),
        ("PowerShell", r#"$gh = "gh"; & $gh pr view 1"#),
    ] {
        s.allowed_silent(tool, command);
    }
}

#[test]
fn cmd_c_and_invoke_expression_wrappers_are_checked() {
    let s = Sandbox::own_repo("");
    for (tool, command) in [
        (
            "Bash",
            r#"cmd /c "gh pr comment 1 --body \"/home/zofia/dev\"""#,
        ),
        (
            "Bash",
            r#"cmd.exe //c 'gh pr comment 1 --body "/home/zofia/dev"'"#,
        ),
        ("Bash", r#"cmd /c gh pr comment 1 --body "/home/zofia/dev""#),
        (
            "PowerShell",
            r#"cmd /c 'gh pr comment 1 --body "/home/zofia/dev"'"#,
        ),
        (
            "PowerShell",
            r#"cmd.exe /S /C 'gh pr comment 1 --body "/home/zofia/dev"'"#,
        ),
        (
            "PowerShell",
            r#"cmd /k 'gh pr comment 1 --body "/home/zofia/dev"'"#,
        ),
        (
            "PowerShell",
            r#"Invoke-Expression 'gh pr comment 1 --body "/home/zofia/dev"'"#,
        ),
        (
            "PowerShell",
            r#"iex 'gh pr comment 1 --body "/home/zofia/dev"'"#,
        ),
        (
            "PowerShell",
            r#"Invoke-Expression -Command 'gh pr comment 1 --body "/home/zofia/dev"'"#,
        ),
        (
            "PowerShell",
            r#"'gh pr comment 1 --body "/home/zofia/dev"' | Invoke-Expression"#,
        ),
        (
            "PowerShell",
            r#"'gh pr comment 1 --body "/home/zofia/dev"' | iex"#,
        ),
    ] {
        let reason = s.deny_reason(tool, command);
        assert!(!reason.contains("/home/zofia"), "{command}: {reason}");
    }
    if cfg!(windows) {
        s.deny_reason(
            "PowerShell",
            r#"cmd /c 'gh pr comment 1 --body "C:\Users\zofia\dev"'"#,
        );
        s.deny_reason(
            "PowerShell",
            r#"iex 'gh pr comment 1 --body "C:\Users\zofia\dev"'"#,
        );
    }

    for (tool, command) in [
        ("PowerShell", r#"cmd /c "gh pr comment 1 --body %BODY%""#),
        ("PowerShell", r#"iex "gh pr comment 1 --body $TEXT""#),
    ] {
        let (user, _) = s.allowed_notice(tool, command);
        assert!(user.contains("not check"), "{command}: {user}");
    }

    for (tool, command) in [
        ("Bash", r#"cmd /c "echo hello""#),
        ("Bash", r#"cmd /c "gh pr view 1""#),
        ("PowerShell", r#"cmd /c "echo hello""#),
        ("PowerShell", r#"Invoke-Expression 'Write-Output hi'"#),
        ("PowerShell", r#"iex 'gh pr view 1'"#),
    ] {
        s.allowed_silent(tool, command);
    }
}

#[test]
fn body_files_rewritten_by_curl_or_python_are_not_trusted_from_disk() {
    let s = Sandbox::own_repo("");
    s.write("body.md", "All good\n");
    for (tool, command) in [
        (
            "Bash",
            "curl -fsSLo body.md https://example.com/b && gh pr create --title ok --body-file body.md",
        ),
        (
            "Bash",
            "curl -obody.md https://example.com/b && gh pr create --title ok --body-file body.md",
        ),
        (
            "PowerShell",
            "curl.exe -o body.md https://example.com/b; gh pr create --title ok --body-file body.md",
        ),
        (
            "PowerShell",
            "Invoke-WebRequest -Uri https://example.com/b -OutFile body.md; gh pr create --title ok --body-file body.md",
        ),
        (
            "PowerShell",
            "iwr https://example.com/b -OutFile body.md; gh pr create --title ok --body-file body.md",
        ),
        (
            "Bash",
            r#"python3 -c "open('body.md', 'w').write('/home/zofia/dev')" && gh pr create --title ok --body-file body.md"#,
        ),
        (
            "Bash",
            r#"python -c "from pathlib import Path; Path('body.md').write_text('x')" && gh pr create --title ok --body-file body.md"#,
        ),
        (
            "PowerShell",
            r#"python -c "open('body.md', 'w').write('x')"; gh pr create --title ok --body-file body.md"#,
        ),
    ] {
        let (user, _) = s.allowed_notice(tool, command);
        assert!(user.contains("body.md"), "{command}: {user}");
    }

    for (tool, command) in [
        (
            "Bash",
            "curl -o other.md https://example.com/b && gh pr create --title ok --body-file body.md",
        ),
        (
            "Bash",
            r#"python3 -c "print('hi')" && gh pr create --title ok --body-file body.md"#,
        ),
        (
            "Bash",
            r#"python3 -c "open('body.md', 'r').read()" && gh pr create --title ok --body-file body.md"#,
        ),
    ] {
        s.allowed_silent(tool, command);
    }
}

#[test]
fn gh_label_project_and_workflow_run_are_checked() {
    let s = Sandbox::own_repo("");
    s.write("wf.md", "See /home/zofia/dev\n");
    s.write("ok.md", "All good\n");

    for command in [
        r#"gh label create bug --description "/home/zofia/dev""#,
        r#"gh label edit bug -d "/home/zofia/dev""#,
        r#"gh label edit bug --name "/home/zofia/dev""#,
        r#"gh project create --owner zofia --title "/home/zofia/dev""#,
        r#"gh project edit 1 --owner zofia --description "/home/zofia/dev""#,
        r#"gh project edit 1 --owner zofia --readme "/home/zofia/dev""#,
        r#"gh project item-create 1 --owner zofia --title ok --body "/home/zofia/dev""#,
        r#"gh project item-edit 1 --owner zofia --text "/home/zofia/dev""#,
        r#"gh project item-edit 1 --owner zofia --value "/home/zofia/dev""#,
        r#"gh workflow run deploy.yml -f note="/home/zofia/dev""#,
        r#"gh workflow run deploy.yml -F note=@wf.md"#,
        r#"echo '{"note":"/home/zofia/dev"}' | gh workflow run deploy.yml --json"#,
    ] {
        let reason = s.deny_reason("Bash", command);
        assert!(!reason.contains("/home/zofia"), "{command}: {reason}");
    }

    for command in [
        "gh label list",
        r#"gh label create bug --color ff0000 --description "A bug""#,
        "gh project list",
        "gh project edit 1 --owner zofia --visibility PUBLIC",
        "gh workflow run ci.yml",
        "gh workflow run ci.yml --ref main",
        "gh workflow run deploy.yml -F note=@ok.md",
    ] {
        s.allowed_silent("Bash", command);
    }
}

#[test]
fn deny_message_tells_agent_to_ask_user_and_never_repeat_secret_or_suggest_bypass() {
    let s = Sandbox::own_repo("");
    let reason = s.deny_reason(
        "Bash",
        r#"gh pr comment 1 --body "Details in /home/zofia/private""#,
    );
    assert!(reason.contains("Your username in a path"), "{reason}");
    assert!(reason.contains("--body"), "{reason}");
    assert!(reason.contains("stop and ask the user"), "{reason}");
    assert!(reason.contains("work around"), "{reason}");
    assert!(
        !reason.contains("/home/zofia"),
        "must not repeat matched value: {reason}"
    );
    assert!(
        !reason.contains("lastlook allow"),
        "must not tell the agent to allow itself through: {reason}"
    );
}

#[test]
fn unusual_and_harmless_cases_behave_safely() {
    let s = Sandbox::own_repo("");
    // Empty inputs
    for (tool, command) in [
        ("Bash", ""),
        ("Bash", r#"gh pr comment 1 --body """#),
        ("Bash", r#"python3 -c """#),
        ("Bash", r#"cmd /c """#),
        ("PowerShell", r#"iex """#),
    ] {
        s.allowed_silent(tool, command);
    }

    // Missing files produce honest unchecked notices, never crashes or false denies
    for (tool, command, expected) in [
        (
            "Bash",
            "gh pr create --title ok --body-file missing-body.md",
            "missing-body.md",
        ),
        (
            "Bash",
            "gh workflow run deploy.yml -F note=@missing-wf.md",
            "missing-wf.md",
        ),
    ] {
        let (user, _) = s.allowed_notice(tool, command);
        assert!(user.contains(expected), "{command}: {user}");
    }

    // Very long text (100 KB) — harmless passes, bad path is denied without echoing it
    let long_ok = "a".repeat(100_000);
    s.allowed_silent("Bash", &format!(r#"gh pr comment 1 --body "{long_ok}""#));
    let long_bad = format!("{long_ok} /home/zofia/dev");
    let reason = s.deny_reason("Bash", &format!(r#"gh pr comment 1 --body "{long_bad}""#));
    assert!(!reason.contains("/home/zofia"), "{reason}");

    // Quotes inside quotes
    s.deny_reason(
        "PowerShell",
        r#"iex "gh pr comment 1 --body '/home/zofia/dev'""#,
    );
    s.write("body.md", "All good\n");
    let (user, _) = s.allowed_notice(
        "Bash",
        r#"python3 -c "open(\"body.md\", \"w\").write(\"x\")" && gh pr create --title ok --body-file body.md"#,
    );
    assert!(user.contains("body.md"), "{user}");

    // Interrupted / truncated JSON and unclosed quotes must exit 0 with no stderr
    let (code, stdout, stderr) =
        s.hook_raw(r#"{"tool_name":"Bash","tool_input":{"command":"gh pr comment"#);
    assert_eq!(code, 0);
    assert!(stdout.is_empty(), "{stdout}");
    assert!(stderr.is_empty(), "{stderr}");
    for (tool, command) in [
        ("PowerShell", r#"iex 'gh pr comment 1 --body x"#),
        ("Bash", r#"python3 -c "open('body.md', 'w')"#),
        ("Bash", r#"GH=gh; $GH pr comment 1 --body "unclosed"#),
    ] {
        let (code, _, stderr) = s.hook(tool, command);
        assert_eq!(code, 0, "{command}");
        assert!(stderr.is_empty(), "{command}: {stderr}");
    }

    // Ordinary harmless commands remain silently allowed
    for (tool, command) in [
        ("Bash", "cargo test -j 4"),
        ("Bash", "git status -sb"),
        ("Bash", "gh pr view 1"),
        ("Bash", "echo hello world"),
        ("Bash", "curl -o out.txt https://example.com"),
        ("Bash", r#"python3 -c "print(1 + 2)""#),
        ("PowerShell", "cmd /c dir"),
        ("PowerShell", r#"Invoke-Expression "Get-Date""#),
    ] {
        s.allowed_silent(tool, command);
    }
}

fn check_claude(s: &Sandbox, dir: &Path, expected: &str) {
    for args in [&["doctor"][..], &["setup", ".", "--yes"]] {
        let out = s
            .command(env!("CARGO_BIN_EXE_lastlook"), dir)
            .args(args)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text
            .lines()
            .find(|l| l.contains("Claude Code"))
            .unwrap_or_else(|| panic!("{text}"));
        assert!(
            line.replace('\\', "/").contains(expected),
            "{args:?}: {text}"
        );
        let label = line.split_whitespace().next();
        let want = if expected.contains("checks gh") {
            if args[0] == "doctor" { "ok" } else { "on" }
        } else if expected.contains("invalid") || expected.contains("could not read") {
            if args[0] == "doctor" {
                "optional"
            } else {
                "unknown"
            }
        } else if args[0] == "doctor" {
            "optional"
        } else {
            "off"
        };
        assert_eq!(label, Some(want), "{args:?}: {line}");
    }
}

#[test]
fn claude_settings_precedence() {
    let s = Sandbox::own_repo("");
    assert!(s.lastlook(&["claude", "--yes"]).0);
    let user = s.claude_dir.join("settings.json");
    let original = fs::read_to_string(&user).unwrap();
    let on =
        "checks gh commands and GitHub MCP tools before publishing, going by its settings files";
    // Installed hook with no project files is ok/on.
    check_claude(&s, &s.repo, on);
    let disabled = original.replacen('{', "{\"disableAllHooks\":true,", 1);
    fs::write(&user, &disabled).unwrap();
    check_claude(&s, &s.repo, "claude/settings.json");
    let dir = s.repo.join(".claude");
    fs::create_dir(&dir).unwrap();
    let project = dir.join("settings.json");
    let local = dir.join("settings.local.json");
    let yes = r#"{"disableAllHooks":true}"#;
    let no = r#"{"disableAllHooks":false}"#;
    // User true + project false is ok/on.
    fs::write(&project, no).unwrap();
    check_claude(&s, &s.repo, on);
    assert_eq!(fs::read_to_string(&user).unwrap(), disabled);
    // User normal + project false is ok/on.
    fs::write(&user, &original).unwrap();
    check_claude(&s, &s.repo, on);
    fs::write(&project, yes).unwrap();
    check_claude(&s, &s.repo, ".claude/settings.json");
    fs::write(&local, no).unwrap();
    check_claude(&s, &s.repo, on);
    fs::remove_file(&project).unwrap();
    fs::write(&local, yes).unwrap();
    check_claude(&s, &s.repo, "settings.local.json");
    assert_eq!(fs::read_to_string(local).unwrap(), yes);
    assert_eq!(fs::read_to_string(user).unwrap(), original);
}

#[test]
fn claude_settings_errors() {
    let s = Sandbox::own_repo("");
    assert!(s.lastlook(&["claude", "--yes"]).0);
    let dir = s.repo.join(".claude");
    fs::create_dir(&dir).unwrap();
    let file = dir.join("settings.json");
    for bad in [
        "{",
        "[]",
        r#"{"disableAllHooks":"false"}"#,
        r#"{"disableAllHooks":1}"#,
        r#"{"disableAllHooks":null}"#,
    ] {
        fs::write(&file, bad).unwrap();
        check_claude(&s, &s.repo, "invalid");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        fs::write(&file, r#"{"disableAllHooks":false}"#).unwrap();
        let _lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&file)
            .unwrap();
        check_claude(&s, &s.repo, "could not read");
    }
    fs::remove_file(&file).unwrap();
    fs::create_dir(&file).unwrap();
    check_claude(&s, &s.repo, "could not read");
    fs::write(s.claude_dir.join("settings.json"), "{").unwrap();
    check_claude(&s, &s.repo, "invalid");
}

#[test]
fn claude_settings_locations() {
    let s = Sandbox::own_repo("");
    assert!(s.lastlook(&["claude", "--yes"]).0);
    let on =
        "checks gh commands and GitHub MCP tools before publishing, going by its settings files";
    let outside = s.root.path().join("outside");
    fs::create_dir(&outside).unwrap();
    check_claude(&s, &outside, on);
    s.git(&["commit", "--allow-empty", "-qm", "start"]);
    s.git(&["worktree", "add", "-q", "--detach", "../linked"]);
    let child = s.repo.join("child");
    fs::create_dir(&child).unwrap();
    let dir = s.repo.join(".claude");
    fs::create_dir(&dir).unwrap();
    let yes = r#"{"disableAllHooks":true}"#;
    fs::write(dir.join("settings.json"), yes).unwrap();
    check_claude(&s, &child, on);
    fs::write(dir.join("settings.local.json"), yes).unwrap();
    for folder in [child, s.root.path().join("linked")] {
        fs::create_dir(folder.join(".claude")).unwrap();
        fs::write(
            folder.join(".claude/settings.local.json"),
            r#"{"disableAllHooks":false}"#,
        )
        .unwrap();
        check_claude(
            &s,
            &folder,
            if cfg!(windows) {
                on
            } else {
                "settings.local.json"
            },
        );
    }
}

#[test]
fn instead_of_rewrites_do_not_hide_ownership_in_agent_hook() {
    let s = Sandbox::own_repo("");
    // Rewrite origin away from github.com/zofia/work so `git remote get-url origin` hides the owner.
    s.git(&[
        "config",
        "url.git@gh-zofia:.insteadOf",
        "https://github.com/zofia/",
    ]);
    let cmd = format!("gh pr create --title \"Add\" --body \"Hello\n\n{CREDIT}\"");
    let (code, stdout, stderr) = s.hook_tool("Bash", serde_json::json!({ "command": cmd }));
    assert_eq!(code, 0, "stderr: {stderr}");
    let json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        json["hookSpecificOutput"]["permissionDecision"], "deny",
        "agent hook should block AI credit on own repo through insteadOf: {json}"
    );
}
