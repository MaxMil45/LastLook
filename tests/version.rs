//! Tests for build-identifiable version output, build.rs Git inspection, and upgrading from 0.4.0.

use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use tempfile::TempDir;

#[allow(dead_code)]
mod build_script {
    include!("../build.rs");
}

struct IsolatedEnv {
    root: TempDir,
    home: PathBuf,
    lastlook_home: PathBuf,
    claude_dir: PathBuf,
    repo: PathBuf,
}

impl IsolatedEnv {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let home = root.path().join("home");
        let lastlook_home = root.path().join("lastlook");
        let claude_dir = root.path().join("claude");
        let repo = root.path().join("project");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&lastlook_home).unwrap();
        fs::create_dir_all(&claude_dir).unwrap();
        fs::create_dir_all(&repo).unwrap();
        fs::write(
            root.path().join("gitconfig"),
            "[user]\nname = Zofia\nemail = 1+zofia@users.noreply.github.com\n[init]\ndefaultBranch = main\n",
        )
        .unwrap();
        Self {
            root,
            home,
            lastlook_home,
            claude_dir,
            repo,
        }
    }

    fn command(&self, program: &str, dir: &Path) -> Command {
        let mut cmd = Command::new(program);
        cmd.current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", self.root.path().join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("LASTLOOK_HOME", &self.lastlook_home)
            .env("CLAUDE_CONFIG_DIR", &self.claude_dir)
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("USERNAME", "zofia")
            .env("USER", "zofia")
            .env("LOGNAME", "zofia");
        cmd
    }

    fn git(&self, dir: &Path, args: &[&str]) -> String {
        let out = self.command("git", dir).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?} in {} failed: {}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn lastlook(&self, dir: &Path, args: &[&str]) -> (bool, String, String) {
        let out = self
            .command(env!("CARGO_BIN_EXE_lastlook"), dir)
            .args(args)
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

#[test]
fn cli_version_and_doctor_show_matching_identifiable_build() {
    let env = IsolatedEnv::new();
    let (ok, version_out, stderr) = env.lastlook(&env.repo, &["--version"]);
    assert!(ok, "stderr: {stderr}");
    let version_line = version_out.trim();
    let version_str = version_line
        .strip_prefix("lastlook ")
        .unwrap_or_else(|| panic!("unexpected --version output: {version_out:?}"));
    let pkg = env!("CARGO_PKG_VERSION");
    assert!(
        version_str.starts_with(pkg),
        "expected version starting with {pkg}, got {version_str:?}"
    );
    assert_ne!(
        pkg, "0.4.0",
        "release preparation must distinguish this build from 0.4.0"
    );

    let (short_ok, short_out, _) = env.lastlook(&env.repo, &["-V"]);
    assert!(short_ok);
    assert_eq!(short_out.trim(), version_line);

    let (_, doctor_out, _) = env.lastlook(&env.repo, &["doctor"]);
    let first_line = doctor_out.lines().next().unwrap_or("");
    assert_eq!(
        first_line,
        format!("LastLook {version_str}"),
        "doctor header must match --version:\n{doctor_out}"
    );
}

#[test]
fn build_script_handles_git_states_worktrees_missing_git_and_override() {
    let env = IsolatedEnv::new();
    let repo = env.root.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    env.git(&repo, &["init", "-q"]);
    fs::write(repo.join("file.txt"), "hello\n").unwrap();
    env.git(&repo, &["add", "file.txt"]);
    env.git(&repo, &["commit", "-q", "-m", "initial"]);
    let short_sha = env
        .git(&repo, &["rev-parse", "--short", "HEAD"])
        .trim()
        .to_string();
    let full_sha = env.git(&repo, &["rev-parse", "HEAD"]).trim().to_string();

    // 1. Clean untagged commit -> dev build with short SHA.
    let dirs = build_script::resolve_git_dirs(&repo).expect("normal .git dir");
    assert!(!dirs.dot_git_is_file);
    let (ver, warn) = build_script::resolve_version("0.5.0", &repo, Some(&dirs), None, None, None);
    assert_eq!(warn, None);
    assert_eq!(ver, format!("0.5.0 (dev {short_sha})"));

    // 2. Dirty working tree -> dev <sha>-dirty.
    fs::write(repo.join("file.txt"), "changed\n").unwrap();
    let (ver, warn) = build_script::resolve_version("0.5.0", &repo, Some(&dirs), None, None, None);
    assert_eq!(warn, None);
    assert_eq!(ver, format!("0.5.0 (dev {short_sha}-dirty)"));
    fs::write(repo.join("file.txt"), "hello\n").unwrap();

    // 3. Exact release tag v0.5.0 on clean tree -> 0.5.0 (<sha>).
    env.git(&repo, &["tag", "v0.5.0"]);
    let (ver, warn) = build_script::resolve_version("0.5.0", &repo, Some(&dirs), None, None, None);
    assert_eq!(warn, None);
    assert_eq!(ver, format!("0.5.0 ({short_sha})"));

    // 4. Exact release tag v0.5.0 on dirty tree -> still marked dev <sha>-dirty.
    fs::write(repo.join("untracked.txt"), "temp\n").unwrap();
    let (ver, warn) = build_script::resolve_version("0.5.0", &repo, Some(&dirs), None, None, None);
    assert_eq!(warn, None);
    assert_eq!(ver, format!("0.5.0 (dev {short_sha}-dirty)"));
    fs::remove_file(repo.join("untracked.txt")).unwrap();

    // 5. Detached HEAD without release tag -> dev <sha>; GITHUB_REF fallback with matching SHA -> release.
    env.git(&repo, &["tag", "-d", "v0.5.0"]);
    env.git(&repo, &["checkout", "-q", "--detach", "HEAD"]);
    let (ver, warn) = build_script::resolve_version("0.5.0", &repo, Some(&dirs), None, None, None);
    assert_eq!(warn, None);
    assert_eq!(ver, format!("0.5.0 (dev {short_sha})"));

    let (ver, warn) = build_script::resolve_version(
        "0.5.0",
        &repo,
        Some(&dirs),
        None,
        Some("refs/tags/v0.5.0"),
        Some(&full_sha),
    );
    assert_eq!(warn, None);
    assert_eq!(ver, format!("0.5.0 ({short_sha})"));

    // 6. Git worktree where .git is a file pointing to gitdir.
    let wt = env.root.path().join("linked-wt");
    env.git(
        &repo,
        &["worktree", "add", "-q", "--detach", wt.to_str().unwrap()],
    );
    let wt_dirs = build_script::resolve_git_dirs(&wt).expect("worktree .git file");
    assert!(wt_dirs.dot_git_is_file);
    assert_ne!(wt_dirs.git_dir, wt_dirs.common_dir);
    let (ver, warn) = build_script::resolve_version("0.5.0", &wt, Some(&wt_dirs), None, None, None);
    assert_eq!(warn, None);
    assert_eq!(ver, format!("0.5.0 (dev {short_sha})"));

    // 7. Source tarball / cargo package directory (no .git), even nested inside a Git repo!
    let tarball = repo.join("target-sim").join("lastlook-0.5.0");
    fs::create_dir_all(&tarball).unwrap();
    assert!(
        build_script::resolve_git_dirs(&tarball).is_none(),
        "must not walk up to a parent .git repo"
    );
    let (ver, warn) = build_script::resolve_version("0.5.0", &tarball, None, None, None, None);
    assert_eq!(warn, None);
    assert_eq!(ver, "0.5.0");

    // 7b. Empty Git repo with no commits yet, and corrupt .git worktree file -> clean fallback.
    let empty_repo = env.root.path().join("empty-repo");
    fs::create_dir_all(&empty_repo).unwrap();
    env.git(&empty_repo, &["init", "-q"]);
    let empty_dirs = build_script::resolve_git_dirs(&empty_repo).expect("empty repo .git dir");
    let (ver, warn) =
        build_script::resolve_version("0.5.0", &empty_repo, Some(&empty_dirs), None, None, None);
    assert_eq!(warn, None);
    assert_eq!(ver, "0.5.0");

    let broken_wt = env.root.path().join("broken-wt");
    fs::create_dir_all(&broken_wt).unwrap();
    fs::write(broken_wt.join(".git"), "gitdir: /does/not/exist\n").unwrap();
    assert!(build_script::resolve_git_dirs(&broken_wt).is_none());

    // 8. LASTLOOK_BUILD_REV override: valid accepted, invalid ignored with warning.
    let (ver, warn) =
        build_script::resolve_version("0.5.0", &tarball, None, Some("abc1234"), None, None);
    assert_eq!(warn, None);
    assert_eq!(ver, "0.5.0 (abc1234)");

    let (ver, warn) = build_script::resolve_version(
        "0.5.0",
        &tarball,
        None,
        Some("bad rev\nwith control"),
        None,
        None,
    );
    assert!(warn.is_some());
    assert_eq!(ver, "0.5.0");
}

#[test]
fn upgrade_from_0_4_0_home_preserves_config_allowlist_and_unrelated_claude_settings() {
    let env = IsolatedEnv::new();

    // Set up a 0.4.0-era saved personal config.
    let saved_config = "accounts = [\"zofia\"]\nemails = [\"zofia@example.com\"]\n";
    let config_path = env.lastlook_home.join("config.toml");
    fs::write(&config_path, saved_config).unwrap();

    // Set up a project with an existing 0.4.0-era git repo, hook, and .lastlook.toml allowlist.
    env.git(&env.repo, &["init", "-q"]);
    env.git(
        &env.repo,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/zofia/project",
        ],
    );
    fs::write(env.repo.join("notes.txt"), "Home: C:\\Users\\zofia\\docs\n").unwrap();
    env.git(&env.repo, &["add", "notes.txt"]);
    env.git(&env.repo, &["commit", "-q", "-m", "Add note"]);

    // Find the finding ID and save it in .lastlook.toml as an existing 0.4.0-era allowlist.
    let (ok, _, stderr) = env.lastlook(&env.repo, &["check"]);
    assert!(!ok, "expected path finding before allowlist");
    let id = stderr
        .lines()
        .find_map(|line| line.trim().strip_prefix("id "))
        .expect("finding id in check output")
        .trim()
        .to_string();
    let allowlist =
        format!("[[allow]]\nid = \"{id}\"\nreason = \"documented example from 0.4.0\"\n");
    let project_cfg_path = env.repo.join(".lastlook.toml");
    fs::write(&project_cfg_path, &allowlist).unwrap();

    // Install Git hooks for this project.
    assert!(env.lastlook(&env.repo, &["install"]).0);

    // Simulate an existing 0.4.0-era Claude Code settings.json with unrelated settings + older hook matcher.
    let claude_settings_path = env.claude_dir.join("settings.json");
    let exe = env!("CARGO_BIN_EXE_lastlook");
    let old_claude_settings = serde_json::to_string_pretty(&json!({
        "theme": "dark",
        "permissions": {
            "allow": ["Read", "Glob"]
        },
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "^Edit$",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "echo keep-me"
                        }
                    ]
                },
                {
                    "matcher": "^(Bash|PowerShell|mcp__.*__(create_pull_request|update_pull_request))$",
                    "hooks": [
                        {
                            "type": "command",
                            "command": exe,
                            "args": ["hook", "agent"],
                            "timeout": 7
                        }
                    ]
                }
            ]
        }
    }))
    .unwrap();
    fs::write(&claude_settings_path, &old_claude_settings).unwrap();

    // 1. Doctor clearly shows 0.5.0 build version, active repo check, and outdated Claude hook.
    let (_, doctor_before, _) = env.lastlook(&env.repo, &["doctor"]);
    assert!(
        doctor_before.starts_with("LastLook 0.5.0"),
        "expected 0.5.0 header:\n{doctor_before}"
    );
    assert!(
        doctor_before.contains("1 project checked before every push"),
        "{doctor_before}"
    );
    assert!(
        doctor_before.contains("older matcher"),
        "expected outdated hook notice:\n{doctor_before}"
    );

    // 2. Project-level .claude/settings.json disabling hooks is reported accurately.
    let project_claude_dir = env.repo.join(".claude");
    fs::create_dir_all(&project_claude_dir).unwrap();
    let project_claude_file = project_claude_dir.join("settings.json");
    fs::write(&project_claude_file, r#"{"disableAllHooks": true}"#).unwrap();
    let (_, doctor_disabled, _) = env.lastlook(&env.repo, &["doctor"]);
    assert!(
        doctor_disabled.contains("disabled by disableAllHooks"),
        "{doctor_disabled}"
    );
    // Project-level settings.local.json re-enabling hooks wins.
    let project_claude_local = project_claude_dir.join("settings.local.json");
    fs::write(&project_claude_local, r#"{"disableAllHooks": false}"#).unwrap();
    let (_, doctor_reenabled, _) = env.lastlook(&env.repo, &["doctor"]);
    assert!(
        doctor_reenabled.contains("older matcher"),
        "{doctor_reenabled}"
    );

    // 3. Preview `lastlook claude --update` changes nothing.
    let (ok, preview_out, stderr) = env.lastlook(&env.repo, &["claude", "--update"]);
    assert!(ok, "stderr: {stderr}");
    assert!(preview_out.contains("Nothing has changed"), "{preview_out}");
    assert_eq!(
        fs::read_to_string(&claude_settings_path).unwrap(),
        old_claude_settings
    );

    // 4. Apply `lastlook claude --update --yes` updates hook while preserving unrelated settings.
    let (ok, apply_out, stderr) = env.lastlook(&env.repo, &["claude", "--update", "--yes"]);
    assert!(ok, "stderr: {stderr}");
    assert!(
        apply_out.contains("Updated LastLook's Claude Code hook"),
        "{apply_out}"
    );

    let updated: Value =
        serde_json::from_str(&fs::read_to_string(&claude_settings_path).unwrap()).unwrap();
    assert_eq!(updated["theme"], "dark");
    assert_eq!(updated["permissions"]["allow"], json!(["Read", "Glob"]));
    let groups = updated["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0]["matcher"], "^Edit$");
    assert_eq!(groups[0]["hooks"][0]["command"], "echo keep-me");
    assert_eq!(groups[1]["hooks"][0]["timeout"], 7);

    // 5. Doctor now reports Claude Code hook as ok.
    let (_, doctor_after, _) = env.lastlook(&env.repo, &["doctor"]);
    assert!(
        doctor_after.contains(
            "ok       Claude Code checks gh commands and GitHub MCP tools before publishing, going by its settings files"
        ),
        "{doctor_after}"
    );

    // 6. Existing saved config.toml, .lastlook.toml allowlist, and project Claude files are untouched and still work!
    assert_eq!(fs::read_to_string(&config_path).unwrap(), saved_config);
    assert_eq!(fs::read_to_string(&project_cfg_path).unwrap(), allowlist);
    assert_eq!(
        fs::read_to_string(&project_claude_file).unwrap(),
        r#"{"disableAllHooks": true}"#
    );
    assert_eq!(
        fs::read_to_string(&project_claude_local).unwrap(),
        r#"{"disableAllHooks": false}"#
    );
    let (check_ok, _, check_err) = env.lastlook(&env.repo, &["check"]);
    assert!(
        check_ok,
        "allowlist entry from 0.4.0 should still allow the finding: {check_err}"
    );
}
