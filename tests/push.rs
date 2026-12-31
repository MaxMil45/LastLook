//! Real pushes between real repos in temporary folders.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use tempfile::TempDir;

struct World {
    root: TempDir,
    repo: PathBuf,
}

const CREDIT: &str = "Co-authored-by: Claude <noreply@anthropic.com>";

impl World {
    /// A project with LastLook installed, whose remote is a folder named like a GitHub address.
    fn new(settings: &str) -> Self {
        let root = TempDir::new().unwrap();
        fs::create_dir(root.path().join("home")).unwrap();
        fs::write(root.path().join("home/config.toml"), settings).unwrap();
        fs::write(root.path().join("gitconfig"), "[user]\nname = Zofia\nemail = zofia@example.com\n[init]\ndefaultBranch = main\n[commit]\ngpgsign = false\n").unwrap();
        let world = Self {
            repo: root.path().join("work"),
            root,
        };
        world.git_in(world.root.path(), &["init", "-q", "--bare", "remote.git"]);
        world.git_in(world.root.path(), &["init", "-q", "work"]);
        world.git(&["remote", "add", "origin", "https://github.com/zofia/work"]);
        let real = format!(
            "url.{}.insteadOf",
            world.root.path().join("remote.git").display()
        );
        world.git(&[
            "config",
            &real.replace('\\', "/"),
            "https://github.com/zofia/work",
        ]);
        // Git tells hooks the rewritten address, so mark this project as Zofia's own instead.
        world.write(".lastlook.toml", "ai_credit = \"forbid\"\n");
        world.git(&["add", "."]);
        world.git(&["commit", "-qm", "start"]);
        world.git(&["push", "-q", "-u", "origin", "main"]);
        assert!(world.lastlook(&["install"]).0);
        world
    }

    fn command(&self, program: &str, dir: &Path) -> Command {
        let mut command = Command::new(program);
        let gitleaks = std::env::var("LASTLOOK_TEST_GITLEAKS").unwrap_or_default();
        let path = std::env::var("PATH").unwrap();
        let sep = if cfg!(windows) { ";" } else { ":" };
        command
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", self.root.path().join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("LASTLOOK_HOME", self.root.path().join("home"))
            .env("CLAUDE_CONFIG_DIR", self.root.path().join("claude"))
            .env("USERNAME", "zofia")
            .env("USER", "zofia")
            .env("LOGNAME", "zofia")
            .env("PATH", format!("{gitleaks}{sep}{path}"));
        command
    }

    fn try_in(&self, program: &str, dir: &Path, args: &[&str]) -> (bool, String) {
        let out = self.command(program, dir).args(args).output().unwrap();
        let text = [out.stdout, out.stderr].concat();
        (
            out.status.success(),
            String::from_utf8_lossy(&text).into_owned(),
        )
    }

    fn git_in(&self, dir: &Path, args: &[&str]) -> String {
        let (ok, text) = self.try_in("git", dir, args);
        assert!(ok, "git {args:?}: {text}");
        text
    }

    fn git(&self, args: &[&str]) -> String {
        self.git_in(&self.repo, args)
    }

    fn lastlook(&self, args: &[&str]) -> (bool, String) {
        self.try_in(env!("CARGO_BIN_EXE_lastlook"), &self.repo, args)
    }

    fn write(&self, name: &str, text: impl AsRef<[u8]>) {
        fs::write(self.repo.join(name), text).unwrap();
    }

    /// Commits without the commit-msg check, so the push has to catch it.
    fn commit(&self, name: &str, text: impl AsRef<[u8]>, message: &str) {
        self.write(name, text);
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--no-verify", "-m", message]);
    }

    fn push(&self) -> (bool, String) {
        self.try_in("git", &self.repo, &["push", "origin", "HEAD"])
    }

    fn refused(&self, expected: &str) -> String {
        let (ok, text) = self.push();
        assert!(!ok, "should have been stopped: {text}");
        assert!(
            text.contains("PUSH STOPPED") && text.contains(expected),
            "{text}"
        );
        text
    }

    fn accepted(&self) -> String {
        let (ok, text) = self.push();
        assert!(ok, "should have been pushed: {text}");
        text
    }
}

#[test]
fn an_ordinary_push_goes_through() {
    let w = World::new("");
    w.commit(
        "a.txt",
        "see C:\\Users\\alex\\dev and C:\\Users\\me\n",
        "Fix Claude parser",
    );
    let text = w.accepted();
    assert!(text.contains("found nothing in 1 new commit."), "{text}");
    assert!(!text.to_lowercase().contains("safe"));
}

#[test]
fn a_credit_stops_the_commit_and_the_push() {
    let w = World::new("");
    w.write("a.txt", "a");
    w.git(&["add", "-A"]);
    let (ok, text) = w.try_in("git", &w.repo, &["commit", "-m", "add a", "-m", CREDIT]);
    assert!(!ok && text.contains("COMMIT STOPPED"), "{text}");
    w.commit("a.txt", "a", &format!("add a\n\n{CREDIT}"));
    w.refused("Claude is credited");
}

#[test]
fn project_rules_decide_about_credit() {
    let w = World::new("");
    w.commit(
        ".lastlook.toml",
        "ai_credit = \"require\"\n",
        &format!("a\n\n{CREDIT}"),
    );
    w.accepted();
    w.commit("b.txt", "b", "no credit");
    let text = w.accepted();
    assert!(text.contains("asks for AI help to be credited"), "{text}");
}

#[test]
fn someone_elses_repo_only_gets_a_warning() {
    let w = World::new("accounts = [\"someone-else\"]\n");
    w.commit(".lastlook.toml", "", &format!("a\n\n{CREDIT}"));
    let text = w.accepted();
    assert!(
        text.contains("Warnings:") && text.contains("Claude is credited"),
        "{text}"
    );
}

#[test]
fn a_path_stops_the_push_even_when_a_later_commit_removes_it() {
    let w = World::new("");
    w.commit("a.txt", "ok\nC:\\Users\\zofia\\dev\n", "a");
    w.commit("a.txt", "ok\n", "b");
    let text = w.refused("a.txt line 2");
    assert!(
        !text.contains("Users\\zofia"),
        "must not repeat the path: {text}"
    );
}

#[test]
fn an_allowed_line_goes_through_and_others_do_not() {
    let w = World::new("");
    w.commit("a.txt", "C:\\Users\\zofia\\dev\n", "a");
    let text = w.refused("a.txt line 1");
    let id = text
        .split("id ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert!(w.lastlook(&["allow", id, "--reason", "made \"up\" name"]).0);
    w.accepted();
    w.commit("b.txt", "C:\\Users\\zofia\\other\n", "b");
    w.refused("b.txt line 1");
}

#[test]
fn personal_email_warns_or_blocks() {
    let w = World::new("emails = [\"Zofia@example.com\"]\n");
    w.commit("a.txt", "a", "a");
    let text = w.accepted();
    assert!(text.contains("1 commit uses your personal email"), "{text}");
    assert!(text.contains("--private-email"), "{text}");
    assert!(!text.contains("zofia@example.com"));
    let w = World::new("emails = [\"zofia@example.com\"]\nemail = \"block\"\n");
    w.commit("a.txt", "a", "a");
    w.refused("personal email");
}

#[test]
fn only_new_commits_are_checked() {
    let w = World::new("");
    w.commit("old.txt", "C:\\Users\\zofia\n", "old");
    w.git(&["push", "-q", "--no-verify", "origin", "main"]);
    w.git(&["switch", "-qc", "new-branch"]);
    w.commit("new.txt", "fine", "new");
    assert!(w.accepted().contains("1 new commit."));
    let (ok, text) = w.lastlook(&["check", "--all"]);
    assert!(!ok && text.contains("old.txt line 1"), "{text}");
}

#[test]
fn renaming_a_file_does_not_blame_its_old_lines() {
    let w = World::new("");
    w.commit("old.txt", "one\ntwo\nC:\\Users\\zofia\nfour\nfive\n", "old");
    w.git(&["push", "-q", "--no-verify", "origin", "main"]);
    w.git(&["mv", "old.txt", "new.txt"]);
    w.git(&["commit", "-qm", "rename"]);
    w.accepted();
}

#[test]
fn merges_are_checked_for_lines_only_they_add() {
    let w = World::new("");
    w.git(&["switch", "-qc", "side"]);
    w.commit("side.txt", "side\n", "side");
    w.git(&["switch", "-q", "main"]);
    w.commit("main.txt", "main\n", "main");
    w.git(&["merge", "-q", "--no-commit", "--no-ff", "side"]);
    w.write("side.txt", "side\n/home/zofia/x\n");
    w.write("main.txt", "main\n/home/zofia/y\n");
    w.git(&["add", "-A"]);
    w.git(&["commit", "-q", "--no-verify", "-m", "merge"]);
    // --cc hides files that match one side, so these differ from both only if a merge changed them.
    let (_, text) = w.push();
    assert!(text.contains("PUSH STOPPED"), "{text}");
}

#[test]
fn tags_deletions_and_unfetched_remote_commits() {
    let w = World::new("");
    w.commit("a.txt", "a", "a");
    w.accepted();
    w.git(&["tag", "-a", "v1", "-m", &format!("v1\n\n{CREDIT}")]);
    let (ok, text) = w.try_in("git", &w.repo, &["push", "origin", "v1"]);
    assert!(!ok && text.contains("in tag v1"), "{text}");
    w.git(&["tag", "-f", "-a", "v1", "-m", "v1"]);
    w.git(&["push", "origin", "v1"]);
    w.git(&["push", "origin", "--delete", "v1"]);

    // Someone else pushes, and we overwrite it without fetching.
    let other = w.root.path().join("other");
    w.git_in(w.root.path(), &["clone", "-q", "remote.git", "other"]);
    fs::write(other.join("theirs.txt"), "x").unwrap();
    w.git_in(&other, &["add", "-A"]);
    w.git_in(&other, &["commit", "-qm", "theirs"]);
    w.git_in(&other, &["push", "-q", "origin", "main"]);
    w.commit("b.txt", "b", "b");
    w.git(&["push", "--force", "origin", "main"]);
}

#[test]
fn awkward_files_do_not_break_it() {
    let w = World::new("");
    w.write("empty.txt", "");
    w.write("binary.bin", [0u8, 159, 146, 150, 0]);
    w.write("latin1.txt", b"caf\xe9 C:\\Users\\alex\n".as_slice());
    w.write(
        "tricky.txt",
        "@@ -1 +1 @@\n+++ b/fake\n\u{1}abc\n\\ No newline",
    );
    w.write("zażółć name.txt", "/home/zofia/x");
    w.git(&["add", "-A"]);
    w.git(&["commit", "-qm", "awkward"]);
    let text = w.refused("zażółć name.txt line 1");
    assert!(
        text.contains("1 problem in") && text.contains("1 binary file ("),
        "{text}"
    );
}

#[test]
fn unusual_git_settings_do_not_hide_anything() {
    let w = World::new("");
    for (key, value) in [
        ("diff.noprefix", "true"),
        ("diff.mnemonicPrefix", "true"),
        ("color.ui", "always"),
        ("log.showRoot", "false"),
        ("diff.context", "9"),
        ("log.diffMerges", "off"),
        ("diff.renames", "false"),
    ] {
        w.git(&["config", key, value]);
    }
    w.commit("a.txt", "ok\n/home/zofia/x\n", "a");
    w.refused("a.txt line 2");
}

#[test]
fn earlier_hooks_still_run_with_the_same_input() {
    let w = World::new("");
    assert!(w.lastlook(&["uninstall"]).0);
    let hooks = w.repo.join(".git/hooks");
    fs::create_dir_all(&hooks).unwrap();
    for (name, body) in [
        ("pre-push", "echo EARLIER $1 $(wc -l)"),
        ("pre-commit", "echo PRECOMMIT"),
    ] {
        fs::write(hooks.join(name), format!("#!/bin/sh\n{body} >&2\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(hooks.join(name), fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    assert!(w.lastlook(&["install"]).0 && w.lastlook(&["install"]).0);
    w.write("a.txt", "a");
    w.git(&["add", "-A"]);
    assert!(w.git(&["commit", "-m", "a"]).contains("PRECOMMIT"));
    let text = w.accepted();
    assert!(
        text.contains("EARLIER origin 1") && text.contains("LastLook found nothing"),
        "{text}"
    );
    assert!(w.lastlook(&["uninstall"]).0);
    assert!(
        fs::read_to_string(hooks.join("pre-push"))
            .unwrap()
            .contains("EARLIER")
    );
}

#[test]
fn worktrees_and_new_clones_are_covered() {
    let w = World::new("");
    let tree = w.root.path().join("tree");
    w.git(&[
        "worktree",
        "add",
        "-q",
        tree.to_str().unwrap(),
        "-b",
        "tree",
    ]);
    fs::write(tree.join("a.txt"), "/home/zofia/x").unwrap();
    w.git_in(&tree, &["add", "-A"]);
    w.git_in(&tree, &["commit", "-qm", "a"]);
    assert!(!w.try_in("git", &tree, &["push", "origin", "tree"]).0);

    let root = w.root.path().to_str().unwrap();
    let (ok, text) = w.lastlook(&["setup", root, "--new-projects"]);
    assert!(ok && text.contains("Nothing has changed"), "{text}");
    let (ok, text) = w.lastlook(&["setup", root, "--new-projects", "--yes"]);
    assert!(ok, "{text}");
    w.git_in(w.root.path(), &["clone", "-q", "remote.git", "clone"]);
    assert!(w.root.path().join("clone/.git/hooks/pre-push").exists());
}

#[test]
fn mistakes_in_settings_stop_the_push() {
    let w = World::new("");
    w.commit(".lastlook.toml", "ai_credits = \"allow\"\n", "typo");
    let (ok, text) = w.push();
    assert!(!ok && text.contains("could not finish"), "{text}");
}

#[test]
fn text_is_checked() {
    let w = World::new("");
    w.write(
        "pr.md",
        "Adds a thing.\n\nGenerated with [Claude Code](https://claude.com/claude-code)\n",
    );
    let (ok, text) = w.lastlook(&["text", "pr.md"]);
    assert!(!ok && text.contains("line 3"), "{text}");
}

#[test]
fn secrets_are_found_or_reported_as_not_checked() {
    let w = World::new("");
    // Put together here so that this file does not itself look like a leak.
    let key = ["ghp", "_", "x7Kq2mVb9RtLw4ZnYc6HdJf8SgPa3QeUo5Ti"].concat();
    w.commit("a.txt", format!("token = \"{key}\"\n"), "a");
    let (ok, text) = w.push();
    if text.contains("NOT checked: secrets") {
        assert!(ok);
        assert!(std::env::var("LASTLOOK_TEST_GITLEAKS").is_err(), "{text}");
    } else {
        assert!(
            !ok && text.contains("Possible secret") && !text.contains(&key),
            "{text}"
        );
    }
}

/// Windows PowerShell writes UTF-16, which Git shows only as "Binary files differ".
#[test]
fn utf16_and_binary_files_are_read_too() {
    let w = World::new("");
    let text = "\u{feff}one\r\nC:\\Users\\zofia\\dev\r\n";
    let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    w.commit("notes.md", &bytes, "notes");
    w.refused("notes.md line 2");

    let w = World::new("");
    w.commit(
        "tool.exe",
        b"MZ\0\x90C:\\Users\\zofia\\dev\\tool.pdb\0\0".as_slice(),
        "tool",
    );
    w.refused("inside tool.exe");

    let w = World::new("");
    w.write(".gitattributes", "*.lock -diff\n");
    w.commit("a.lock", "one\n/home/zofia/x\n", "lock");
    w.refused("a.lock line 2");
    w.git(&["rm", "-q", "a.lock"]);
    w.git(&["commit", "-q", "--amend", "--no-verify", "-m", "none"]);
    w.accepted();
}

/// A database puts the length of each text just before it, and that byte is often a letter.
#[test]
fn a_path_in_a_database_is_found_whatever_comes_before_it() {
    let database = |before: &[u8], text: &str| {
        [b"SQLite format 3\0\x10\0\0\x03\0", before, text.as_bytes()].concat()
    };
    for (before, path) in [
        (b"\0A".as_slice(), r"C:\Users\zofia\dev"),
        (b"\0\x1fAproject", r"C:\Users\zofia\dev"),
        (b"\0A", "C:/Users/zofia/dev"),
        (b"\0A", "/home/zofia/dev"),
        (b"\0-", "/Users/zofia/dev"),
        (b"\0\x1fAproject", "/home/zofia/dev"),
        (b"\0\x81", "/home/zofia/dev"),
    ] {
        let w = World::new("");
        w.commit("a.sqlite", database(before, path), "database");
        w.refused("inside a.sqlite");
    }
    let w = World::new("");
    for (number, text) in [
        r"AC:\Users\zofia.other\dev",
        r"AC:\Users\zofiab\dev",
        "https://example.com/home/zofia/dev",
        "https://example.com/app/home/zofia",
        "example.com/home/zofia",
        "localhost:80/home/zofia",
        "https://example.com/?next=app/home/zofia",
        "GET:/users/zofia",
        "zofia wrote this",
    ]
    .iter()
    .enumerate()
    {
        w.write(&format!("{number}.sqlite"), database(b"\0\x1f", text));
    }
    w.git(&["add", "-A"]);
    w.git(&["commit", "-qm", "databases"]);
    let text = w.accepted();
    assert!(text.contains("found nothing in 1 new commit."), "{text}");
}

#[test]
fn very_large_files_are_reported_as_skipped() {
    let w = World::new("");
    w.commit("big.txt", "0123456789abcdef\n".repeat(700_000), "big");
    assert!(w.accepted().contains("1 very large file"));
}

#[test]
fn credits_that_are_already_published_still_count_when_checking_everything() {
    let w = World::new("");
    w.commit("a.txt", "a", &format!("a\n\n{CREDIT}"));
    w.git(&["push", "-q", "--no-verify", "origin", "main"]);
    let (ok, text) = w.lastlook(&["check", "--all"]);
    assert!(!ok && text.contains("FOUND: 1 problem"), "{text}");
}

#[test]
fn commits_from_another_remote_only_get_a_warning() {
    let w = World::new("");
    w.commit("a.txt", "a", &format!("a\n\n{CREDIT}"));
    w.git(&["update-ref", "refs/remotes/upstream/main", "HEAD"]);
    assert!(w.accepted().contains("Warnings:"));
}

#[test]
fn documents_are_checked_in_a_push() {
    let w = World::new("");
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
    for (name, body) in [
        ("[Content_Types].xml", "<T/>"),
        ("word/document.xml", "<w:p xmlns:w='w'><w:ins/></w:p>"),
    ] {
        zip.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        std::io::Write::write_all(&mut zip, body.as_bytes()).unwrap();
    }
    w.commit("report.docx", zip.finish().unwrap().into_inner(), "report");
    let text = w.refused("Tracked changes");
    let id = text
        .split("id ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert!(w.lastlook(&["allow", id, "--reason", "example"]).0);
    assert!(w.accepted().contains("photos, PDFs and Office files"));
}

#[test]
fn a_pdf_made_only_of_plain_characters_is_read_whole() {
    let w = World::new("");
    // Git shows this as ordinary lines, and the username is only visible once it is unpacked.
    let hex: String = r"C:\Users\zofia\dev"
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut pdf = String::from("%PDF-1.4\n");
    let mut places = String::new();
    for (number, part) in (1..).zip([
        "<</Type/Catalog/Pages 2 0 R>>".to_string(),
        "<</Type/Pages/Kids[3 0 R]/Count 1>>".to_string(),
        "<</Type/Page/Parent 2 0 R/Contents 4 0 R>>".to_string(),
        format!(
            "<</Filter/ASCIIHexDecode/Length {}>>stream\n{hex}\nendstream",
            hex.len()
        ),
    ]) {
        places += &format!("{:010} 00000 n \n", pdf.len());
        pdf += &format!("{number} 0 obj\n{part}\nendobj\n");
    }
    let table = pdf.len();
    pdf += &format!("xref\n0 5\n0000000000 65535 f \n{places}trailer\n<</Size 5/Root 1 0 R>>\n");
    pdf += &format!("startxref\n{table}\n%%EOF\n");
    w.commit("report.PDF", pdf, "report");
    w.refused("Your username in a path");
    assert!(
        !w.lastlook(&["check"]).1.contains("NOT checked: report.PDF"),
        "it is not damaged"
    );
}

#[test]
fn what_is_already_on_github_is_checked() {
    let w = World::new("accounts = [\"zofia\"]");
    let remote = w.root.path().join("remote.git").display().to_string();
    let real = format!("url.{}.insteadOf", remote.replace('\\', "/"));
    w.git(&["config", "--global", &real, "https://github.com/zofia/work"]);
    // Added once and deleted later, on a pull request whose branch is gone.
    w.git(&["switch", "-qc", "idea"]);
    w.commit("a.txt", r"C:\Users\zofia\dev", "add");
    let added = w.git(&["rev-parse", "--short=8", "HEAD"]);
    w.commit("a.txt", "nothing", "delete");
    let pull = "HEAD:refs/pull/1/head";
    w.git(&["push", "-q", "--no-verify", "origin", pull]);

    let (ok, text) = w.lastlook(&["github", "zofia/work"]);
    assert!(!ok && text.contains(added.trim()), "{text}");
    assert!(text.contains("1 problem in 1 repo"), "{text}");
    let id = text.split("id ").nth(1).unwrap();
    let id = id.split_whitespace().next().unwrap();

    // The project's own list of false alarms counts, as it does in a push.
    w.git(&["switch", "-q", "main"]);
    assert!(w.lastlook(&["allow", id, "--reason", "example"]).0);
    w.git(&["commit", "-qam", "allow"]);
    w.git(&["push", "-q", "origin", "main"]);
    let (_, text) = w.lastlook(&["github", "zofia/work"]);
    assert!(text.contains("0 problems in 1 repo"), "{text}");
}

#[test]
fn several_repos_get_one_line_each_with_the_worst_first() {
    let w = World::new("accounts = [\"zofia\"]");
    w.commit("a.txt", r"C:\Users\zofia\dev", "add");
    w.git(&["push", "-q", "--no-verify", "origin", "main"]);
    w.git_in(w.root.path(), &["init", "-q", "--bare", "empty.git"]);
    for (folder, name) in [("remote", "work"), ("empty", "empty")] {
        let real = w.root.path().join(format!("{folder}.git"));
        let real = real.display().to_string().replace('\\', "/");
        let address = format!("https://github.com/zofia/{name}");
        w.git(&[
            "config",
            "--global",
            &format!("url.{real}.insteadOf"),
            &address,
        ]);
    }
    let repos = ["zofia/empty", "zofia/gone/", "zofia/work"];
    assert!(!w.lastlook(&["github", repos[1]]).0, "not a name");
    let (ok, text) = w.lastlook(&["github", repos[0], repos[2]]);
    assert!(!ok && text.contains("Nothing found in 1 repo."), "{text}");
    assert!(!text.contains("a.txt"), "details are left out: {text}");
    let line = text.lines().find(|l| l.starts_with("zofia/work")).unwrap();
    let numbers: Vec<_> = line.split_whitespace().skip(1).take(2).collect();
    assert_eq!(numbers, ["0", "1"], "{text}");
    let (_, text) = w.lastlook(&["github", "--list", repos[0], repos[2]]);
    assert!(text.contains("a.txt line 1"), "{text}");
}

#[test]
fn secrets_can_be_the_only_thing_looked_for() {
    let w = World::new("accounts = [\"zofia\"]");
    let key = "aws_secret = \"WIZlq83kfPx0aMd92LsTvBn47RyUe1HgCjXo5DzK\"";
    w.commit("a.txt", format!("C:\\Users\\zofia\\dev\n{key}\n"), "add");
    w.git(&["push", "-q", "--no-verify", "origin", "main"]);
    let remote = w.root.path().join("remote.git").display().to_string();
    let real = format!("url.{}.insteadOf", remote.replace('\\', "/"));
    w.git(&["config", "--global", &real, "https://github.com/zofia/work"]);
    let (ok, text) = w.lastlook(&["github", "--secrets", "zofia/work"]);
    assert!(!ok);
    // Without gitleaks there is nothing to look with, and it must say so.
    if !text.contains("needs gitleaks") {
        assert!(text.contains("1 problem in 1 repo, 1 of them"), "{text}");
        assert!(!text.contains("Your username"), "{text}");
    }
}

#[test]
fn a_repo_that_cannot_be_copied_is_not_reported_as_fine() {
    let w = World::new("");
    let real = "url./nowhere/at/all.insteadOf";
    w.git(&["config", "--global", real, "https://github.com/zofia/gone"]);
    let (ok, text) = w.lastlook(&["github", "zofia/gone"]);
    assert!(
        !ok && text.contains("NOT fully checked: zofia/gone"),
        "{text}"
    );
    assert!(!w.lastlook(&["github", "--", "--help"]).0);
}

#[test]
fn the_doctor_finds_what_is_missing_and_changes_nothing() {
    let w = World::new("accounts = [\"zofia\"]\nemails = [\"zofia@example.com\"]");
    let folder = w.root.path().display().to_string();
    let config = || fs::read_to_string(w.root.path().join("gitconfig")).unwrap();
    let before = config();
    let (ok, text) = w.lastlook(&["doctor", &folder]);
    assert!(
        !ok && text.contains("Git publishes zofia@example.com"),
        "{text}"
    );
    assert!(
        text.contains("1 project checked before every push"),
        "{text}"
    );
    assert!(text.contains("optional New projects"), "{text}");
    assert_eq!(config(), before);

    let private = "1+zofia@users.noreply.github.com";
    w.git(&["config", "--global", "user.email", private]);
    let (_, text) = w.lastlook(&["doctor"]);
    assert!(text.contains("publishes a private email"), "{text}");
    // An address chosen for one project is only a problem when it is the personal one.
    w.git(&["config", "user.email", "zofia@work.example"]);
    assert!(
        !w.lastlook(&["doctor"])
            .1
            .contains("1 project set to publish")
    );
    w.git(&["config", "user.email", "zofia@example.com"]);
    assert!(
        w.lastlook(&["doctor"])
            .1
            .contains("1 project set to publish")
    );

    let hook = w.repo.join(".git/hooks/pre-push");
    let script = fs::read_to_string(&hook).unwrap();
    fs::write(&hook, script.replace("lastlook='", "lastlook='/gone")).unwrap();
    assert!(w.lastlook(&["doctor"]).1.contains("where it no longer is"));
    assert!(w.lastlook(&["uninstall"]).0);
    assert!(w.lastlook(&["doctor"]).1.contains("1 project not checked"));
    w.git(&["config", "core.hooksPath", ".husky"]);
    assert!(w.lastlook(&["doctor"]).1.contains("folder of their own"));
    fs::create_dir(w.repo.join(".husky")).unwrap();
    for name in ["pre-push", "commit-msg"] {
        w.write(
            &format!(".husky/{name}"),
            format!("lastlook hook {name} \"$@\""),
        );
    }
    assert!(w.lastlook(&["doctor"]).1.contains("1 project checked"));
}

#[test]
fn setup_offers_a_private_address_before_changing_anything() {
    let w = World::new("");
    let folder = w.root.path().display().to_string();
    let (ok, text) = w.lastlook(&["setup", &folder]);
    assert!(
        ok && text.contains("zofia@example.com in every commit"),
        "{text}"
    );
    assert!(text.contains("Add --private-email"), "{text}");
    let (_, text) = w.lastlook(&["setup", &folder, "--private-email"]);
    assert!(
        text.contains("would use your private GitHub address"),
        "{text}"
    );
    let email = w.git(&["config", "--global", "user.email"]);
    assert_eq!(email.trim(), "zofia@example.com");
}

#[test]
fn a_username_in_a_file_or_folder_name_gives_a_warning() {
    let w = World::new("");
    let commit = |names: &[&str]| {
        for name in names {
            fs::create_dir_all(w.repo.join(name).parent().unwrap()).unwrap();
            w.write(name, "");
        }
        w.git(&["add", "-A"]);
        w.git(&["commit", "-qm", "names"]);
    };
    commit(&[
        "C--Users-zofia--claude/a.txt",
        "C--Users-zofia--claude/deep/b.txt",
        "notes/Zofia_plan.md",
    ]);
    let text = w.accepted();
    let line = |what: &str| {
        let lines: Vec<_> = text.lines().filter(|l| l.contains(what)).collect();
        assert_eq!(lines.len(), 1, "{text}");
        lines[0].to_string()
    };
    // One entry for the whole folder.
    assert!(line("username in a folder name").ends_with("C--Users-zofia--claude"));
    assert!(line("username in a file name").ends_with("notes/Zofia_plan.md"));

    // The name is already published, so a change to the file says nothing new.
    w.commit("notes/Zofia_plan.md", "more", "change");
    assert!(w.accepted().contains("found nothing"));
    w.git(&["mv", "notes/Zofia_plan.md", "notes/zofia.txt"]);
    w.git(&["commit", "-qm", "rename"]);
    let text = w.accepted();
    assert!(text.contains("notes/zofia.txt"), "{text}");
    let id = text.split("id ").nth(1).unwrap();
    let id = id.split_whitespace().next().unwrap();
    assert!(w.lastlook(&["allow", id, "--reason", "example"]).0);
    let (_, text) = w.lastlook(&["check", "--all"]);
    assert!(!text.contains("zofia.txt"), "{text}");

    // Parts of longer words, and folders of someone else.
    commit(&["zofias.txt", "zofia2/a", "Zofiapol.md", "zofia.other/a"]);
    let text = w.accepted();
    assert!(text.contains("found nothing"), "{text}");
}

#[test]
fn short_and_common_usernames_are_not_looked_for_in_names() {
    let w = World::new("usernames = [\"max\", \"user\", \"test\"]\n");
    fs::create_dir(w.repo.join("test")).unwrap();
    for name in ["max.js", "max-width.css", "user.rs", "test/a.rs"] {
        w.write(name, "");
    }
    w.git(&["add", "-A"]);
    w.git(&["commit", "-qm", "names"]);
    let text = w.accepted();
    assert!(text.contains("found nothing"), "{text}");
}

#[test]
fn a_personal_email_inside_a_file_is_found() {
    let start = || {
        let w = World::new("emails = [\"Zofia@example.com\"]\n");
        w.git(&["config", "user.email", "1+zofia@users.noreply.github.com"]);
        w
    };
    let utf16: Vec<u8> = "\u{feff}one\r\nzofia@example.com\r\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    for (name, content, place) in [
        (
            "a.md",
            "one\nAsk ZOFIA@example.com.\n".as_bytes(),
            "a.md line 2",
        ),
        (
            "a.html",
            b"<a href=\"mailto:zofia@example.com\">",
            "a.html line 1",
        ),
        ("a.txt", b"?to=zofia%40example.com&", "a.txt line 1"),
        ("b.txt", &utf16, "b.txt line 2"),
        (
            "a.sqlite",
            b"SQLite\0\0/zofia@example.com\0",
            "inside a.sqlite",
        ),
        (
            "b.sqlite",
            b"SQLite\0Azofia@example.com\0",
            "inside b.sqlite",
        ),
    ] {
        let w = start();
        w.commit(name, content, "a");
        let text = w.accepted();
        assert!(text.contains("Your personal email  "), "{name}: {text}");
        assert!(text.contains(place), "{name}: {text}");
        assert!(!text.to_lowercase().contains("zofia@example"), "{text}");
    }
    let w = start();
    for (name, content) in [
        (
            "a.txt",
            "1+zofia@users.noreply.github.com noreply@example.com",
        ),
        ("b.txt", "annazofia@example.com anna.zofia@example.com"),
        ("c.txt", "zofia@example.com.au zofia@example.community"),
        ("d.txt", "zofia at example.com, zofia, @example.com"),
        ("LICENSE", "Copyright 2024 Zofia <zofia@example.com>"),
        (
            "LICENSE-MIT.txt",
            "Copyright 2024 Zofia <zofia@example.com>",
        ),
        ("AUTHORS", "Zofia <zofia@example.com>"),
        ("package.json", r#"{"author": "Zofia <zofia@example.com>"}"#),
        ("Cargo.toml", r#"authors = ["Zofia <zofia@example.com>"]"#),
        ("thing.gemspec", r#"s.email = "zofia@example.com""#),
        ("package-lock.json", r#"{"email": "zofia@example.com"}"#),
        ("a.lock", "zofia@example.com"),
    ] {
        w.write(name, content);
    }
    w.git(&["add", "-A"]);
    w.git(&["commit", "-qm", "quiet"]);
    let text = w.accepted();
    assert!(text.contains("found nothing"), "{text}");
}

#[test]
fn the_email_setting_also_decides_about_files() {
    for (level, stops) in [("block", true), ("off", false)] {
        let w = World::new(&format!(
            "emails = [\"zofia@example.com\"]\nemail = \"{level}\"\n"
        ));
        w.git(&["config", "user.email", "1+zofia@users.noreply.github.com"]);
        w.commit("a.md", "zofia@example.com", "a");
        if stops {
            w.refused("a.md line 1");
        } else {
            assert!(w.accepted().contains("found nothing"));
        }
    }
}

#[test]
fn files_that_are_rarely_meant_to_be_shared_give_a_warning() {
    let w = World::new("");
    let commit = |names: &[&str]| {
        for name in names {
            fs::create_dir_all(w.repo.join(name).parent().unwrap()).unwrap();
            w.write(name, "");
        }
        w.git(&["add", "-fA"]);
        w.git(&["commit", "-qm", "files"]);
    };
    let private = [
        ".env",
        "app/.env.local",
        ".env.test.local",
        ".env.production",
        "keys/id_rsa",
        "id_ed25519",
        "work.ppk",
        ".claude/settings.local.json",
        "CLAUDE.local.md",
        "home/.claude/.credentials.json",
        "home/.codex/auth.json",
        ".aider.chat.history.md",
    ];
    commit(&private);
    commit(&[
        "home/.claude/projects/a/1.jsonl",
        "home/.claude/projects/a/2.jsonl",
    ]);
    let (ok, text) = w.lastlook(&["check", "--list"]);
    assert!(ok, "only a warning: {text}");
    for name in private.iter().chain(&["home/.claude/projects"]) {
        let end = format!("  {name}");
        let found = text.lines().filter(|l| l.ends_with(&end)).count();
        assert_eq!(found, 1, "{name}: {text}");
    }
    let text = w.accepted();
    assert!(text.contains(".gitignore"), "{text}");
    w.commit(".env", "A=1", "change");
    assert!(w.accepted().contains("found nothing"));

    commit(&[
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.local.example",
        ".env.test",
        ".environment",
        "env.rs",
        ".envrc",
        "id_rsa.pub",
        "docs/id_rsa.md",
        "CLAUDE.md",
        "AGENTS.md",
        ".claude/settings.json",
        ".claude/commands/fix.md",
        ".claude/skills/projects/a.md",
        ".github/copilot-instructions.md",
        ".cursor/rules/a.mdc",
        "src/auth.json",
        "src/history.jsonl",
        "projects/a.jsonl",
        "venv/.env/lib/a.py",
    ]);
    let text = w.accepted();
    assert!(text.contains("found nothing"), "{text}");
}

// Put together here so that this file does not itself look like a leak.
fn made_up_key() -> String {
    ["ghp", "_", "x7Kq2mVb9RtLw4ZnYc6HdJf8SgPa3QeUo5Ti"].concat()
}

/// Without gitleaks there is nothing to look with, and the report must say so.
fn no_scanner(text: &str) -> bool {
    // A push of only a tag has no files to look in, so it names just the messages.
    // Other things may be listed before it, such as text taken out of documents.
    let missing = text.contains("NOT checked: ")
        && (text.contains("secrets (gitleaks is not installed)")
            || text.contains("secrets in messages (gitleaks is not installed)"));
    if missing {
        assert!(std::env::var("LASTLOOK_TEST_GITLEAKS").is_err(), "{text}");
    }
    missing
}

fn first_id(text: &str) -> String {
    let id = text.split("id ").nth(1).unwrap_or_else(|| panic!("{text}"));
    id.split_whitespace().next().unwrap().into()
}

#[test]
fn utf16_secret_is_reported_by_both_file_and_push() {
    let w = World::new("");
    let key = made_up_key();
    let text = format!("\u{feff}notes\nkey = {key}\n");
    let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    w.commit("wide.txt", bytes, "test document");
    let (_, file) = w.lastlook(&["file", "wide.txt"]);
    let (ok, push) = w.push();
    if no_scanner(&push) {
        return assert!(file.contains("gitleaks is not installed"));
    }
    assert!(!ok, "{push}");
    for report in [file, push] {
        assert!(!report.contains(&key));
        assert!(report.contains("wide.txt line 2"), "{report}");
        assert!(report.contains("Possible secret"), "{report}");
    }
}

#[test]
fn a_key_in_a_commit_message_stops_the_push() {
    let w = World::new("");
    let key = made_up_key();
    w.commit("a.txt", "a", "first");
    w.commit("b.txt", "b", &format!("second\n\nworks with {key}"));
    w.commit("c.txt", "c", "third");
    let sha = w.git(&["rev-parse", "--short=8", "HEAD~1"]);
    let (ok, text) = w.push();
    if no_scanner(&text) {
        return assert!(ok, "{text}");
    }
    assert!(!ok && text.contains("PUSH STOPPED: 1 problem"), "{text}");
    let place = format!("commit {}  in the message, line 3", sha.trim());
    assert!(text.contains(&place), "{text}");
    assert!(!text.contains(&key), "must not repeat the key: {text}");
    assert!(text.contains("\"reword\""), "says how to fix it: {text}");

    // The answer stays the same when the commit is rewritten, and covers only this line.
    let id = first_id(&text);
    assert!(w.lastlook(&["allow", &id, "--reason", "made up"]).0);
    w.git(&["commit", "-q", "--amend", "--no-verify", "-am", "third"]);
    w.accepted();
    let other = key.replace("x7Kq", "y8Lr");
    w.commit("d.txt", "d", &format!("fourth\n\nworks with {other}"));
    w.refused("in the message, line 3");
}

#[test]
fn a_key_in_a_tag_message_stops_the_push() {
    let w = World::new("");
    let key = made_up_key();
    w.commit("a.txt", "a", "a");
    w.accepted();
    w.git(&["tag", "-a", "v1", "-m", &format!("v1\n\n{key}")]);
    let (ok, text) = w.try_in("git", &w.repo, &["push", "origin", "v1"]);
    if no_scanner(&text) {
        return assert!(ok, "{text}");
    }
    assert!(!ok && text.contains("in tag v1, line 3"), "{text}");
    assert!(!text.contains(&key), "must not repeat the key: {text}");
    assert!(text.contains("git tag -f -a"), "says how to fix it: {text}");
    assert!(w.lastlook(&["allow", &first_id(&text), "--reason", "x"]).0);
    assert!(w.try_in("git", &w.repo, &["push", "origin", "v1"]).0);
}

#[test]
fn allowing_one_private_key_does_not_allow_them_all() {
    let w = World::new("");
    let block = |middle: &str| {
        let mark = ["PRIVATE", " KEY-----"].concat();
        let body = format!("MIIEpAIBAAKCAQEA{middle}SgPa3QeUo5TiAAbbCCddEEffGG");
        format!("add\n\n-----BEGIN RSA {mark}\n{body}\n{body}\n-----END RSA {mark}\n")
    };
    w.commit("a.txt", "a", &block("x7Kq2mVb9RtLw4ZnYc6HdJf8"));
    let (_, text) = w.push();
    if no_scanner(&text) {
        return;
    }
    assert!(text.contains("PUSH STOPPED"), "{text}");
    assert!(w.lastlook(&["allow", &first_id(&text), "--reason", "x"]).0);
    w.accepted();
    w.commit("b.txt", "b", &block("k3Wp8nTc5YsHe2QxVd7BjGm4"));
    w.refused("in the message, line 3");
}

#[test]
fn a_personal_email_in_a_message_follows_the_email_setting() {
    let message = "Fix\n\nAsk zofia@home.example about it";
    let settings = "emails = [\"zofia@home.example\"]\n";
    let w = World::new(settings);
    w.commit("a.txt", "a", message);
    let text = w.accepted();
    assert!(text.contains("Warnings:"), "{text}");
    assert!(text.contains("in the message, line 3"), "{text}");

    let w = World::new(&format!("{settings}email = \"block\"\n"));
    w.write("a.txt", "a");
    w.git(&["add", "-A"]);
    let (ok, text) = w.try_in("git", &w.repo, &["commit", "-m", message]);
    assert!(!ok && text.contains("COMMIT STOPPED"), "{text}");
    assert!(text.contains("Nothing was committed"), "{text}");
    w.commit("a.txt", "a", message);
    let text = w.refused("in the message, line 3");
    assert!(!text.contains("zofia@home"), "{text}");
    assert!(w.lastlook(&["allow", &first_id(&text), "--reason", "x"]).0);
    w.accepted();
    // What is allowed in a push is allowed in a commit too.
    w.write("b.txt", "b");
    w.git(&["add", "-A"]);
    w.git(&["commit", "-qm", message]);

    w.git(&["tag", "-a", "v1", "-m", "Mail zofia@home.example"]);
    let (ok, text) = w.try_in("git", &w.repo, &["push", "origin", "v1"]);
    assert!(!ok && text.contains("in tag v1, line 1"), "{text}");

    let w = World::new(&format!("{settings}email = \"off\"\n"));
    w.commit("a.txt", "a", message);
    let text = w.accepted();
    assert!(!text.contains("file names, email"), "{text}");
}

#[test]
fn your_own_sign_off_line_may_have_your_personal_email() {
    let w = World::new("emails = [\"zofia@home.example\"]\nemail = \"block\"\n");
    let sign = "Signed-off-by: Zofia <zofia@home.example>";
    w.commit("a.txt", "a", &format!("a\n\n{sign}"));
    w.accepted();
    for line in [
        "Reviewed-by: Zofia <zofia@home.example>",
        "Signed-off-by: zofia@home.example <1+zofia@users.noreply.github.com>",
    ] {
        w.commit("a.txt", line, &format!("a\n\n{line}"));
        w.refused("in the message, line 3");
        w.git(&["reset", "-q", "--hard", "HEAD~1"]);
    }
}

/// Git shows the author in the editor, and leaves those lines out of the commit.
#[test]
fn notes_from_git_in_the_editor_are_not_part_of_the_message() {
    let w = World::new("emails = [\"zofia@home.example\"]\nemail = \"block\"\n");
    w.write("msg", "Fix\n\n# Author:    Zofia <zofia@home.example>\n");
    let (ok, text) = w.lastlook(&["hook", "commit-msg", "msg"]);
    assert!(ok, "{text}");
    w.git(&["config", "core.commentChar", ";"]);
    let (ok, text) = w.lastlook(&["hook", "commit-msg", "msg"]);
    assert!(!ok, "{text}");
}

#[test]
fn a_key_stops_the_commit_and_is_found_in_text() {
    let w = World::new("");
    let key = made_up_key();
    w.write("pr.md", format!("Adds a thing.\n\ntoken {key}\n"));
    let (ok, text) = w.lastlook(&["text", "pr.md"]);
    if no_scanner(&text) {
        assert!(ok, "{text}");
        // A commit stays quiet, and the push says what was not checked.
        let (ok, text) = w.lastlook(&["hook", "commit-msg", "pr.md"]);
        return assert!(ok && text.is_empty(), "{text}");
    }
    assert!(!ok && text.contains("line 3"), "{text}");
    assert!(text.contains("Checked: AI credit, file paths, secrets."));
    assert!(!text.contains(&key), "{text}");
    w.write("pr.md", "Adds a thing.");
    w.git(&["add", "-A"]);
    let message = format!("add\n\ntoken {key}");
    let (ok, text) = w.try_in("git", &w.repo, &["commit", "-m", &message]);
    assert!(!ok && text.contains("COMMIT STOPPED"), "{text}");
    assert!(!text.contains(&key), "{text}");
    assert!(text.contains("Nothing was committed"), "{text}");
    assert!(w.lastlook(&["allow", &first_id(&text), "--reason", "x"]).0);
    w.git(&["commit", "-qm", &message]);
    w.accepted();
}

/// A scanner that cannot run must not stop work, and must not be counted as a check.
#[test]
fn a_failed_secrets_check_is_reported() {
    let w = World::new("");
    w.commit(".gitleaks.toml", "invalid [", "Fix");
    let text = w.accepted();
    assert!(text.contains("NOT checked: secrets ("), "{text}");
    assert!(!text.contains("email, secrets"), "{text}");
    w.write("b.txt", "b");
    w.git(&["add", "-A"]);
    let text = w.git(&["commit", "-m", "b"]);
    assert!(!text.contains("LastLook"), "{text}");
}

/// Setup as a new user would run it, with every tool under control.
impl World {
    fn setup(&self, tools: bool, args: &[&str]) -> (bool, String) {
        let gitleaks = format!("gitleaks{}", std::env::consts::EXE_SUFFIX);
        let mut path: Vec<_> = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .filter(|folder| !folder.join(&gitleaks).is_file())
            .collect();
        if tools {
            // Setup only asks whether it starts, and this test program starts and ends well.
            let folder = self.root.path().join("tools");
            fs::create_dir_all(&folder).unwrap();
            fs::copy(std::env::current_exe().unwrap(), folder.join(&gitleaks)).unwrap();
            path.insert(0, folder);
        }
        let out = self
            .command(env!("CARGO_BIN_EXE_lastlook"), &self.repo)
            .env("PATH", std::env::join_paths(path).unwrap())
            .env("LOCALAPPDATA", self.root.path().join("local"))
            .arg("setup")
            .args(args)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
        (out.status.success(), text)
    }

    fn root(&self) -> &str {
        self.root.path().to_str().unwrap()
    }

    fn unset_settings(&self) {
        fs::remove_file(self.root.path().join("home/config.toml")).unwrap();
    }
}

fn has_line(text: &str, start: &str) {
    assert!(
        text.lines().any(|l| l.starts_with(start)),
        "{start}\n{text}"
    );
}

#[test]
fn setup_ends_with_everything_on() {
    let w = World::new("");
    w.unset_settings();
    assert!(w.lastlook(&["claude", "--yes"]).0);
    let args = [w.root(), "--account", "zofia", "--new-projects", "--yes"];
    let (ok, first) = w.setup(true, &args);
    assert!(ok, "{first}");
    let list = |text: &str| text[text.find("When LastLook checks:").unwrap()..].to_string();
    for line in [
        "  on       1 project checked before every push",
        "  on       New projects will be checked",
        "  on       Claude Code checks gh",
        "  on       File paths",
        "  on       gitleaks is installed",
        "  on       AI credit stops a push to repos of zofia",
        "  on       Your personal email gives a warning",
    ] {
        has_line(&first, line);
    }
    let first = list(&first);
    assert!(
        !first.contains("  off") && !first.contains("  partly") && !first.contains("  unknown"),
        "{first}"
    );

    // A second run changes nothing, so it ends the same way.
    let (ok, second) = w.setup(true, &args);
    assert!(ok && second.contains("Kept your settings"), "{second}");
    assert_eq!(first, list(&second));

    // The hook is still in the settings, but Claude Code no longer runs it.
    let settings = w.root.path().join("claude/settings.json");
    let on = fs::read_to_string(&settings).unwrap();
    fs::write(
        &settings,
        on.replacen('{', "{\"disableAllHooks\": true,", 1),
    )
    .unwrap();
    has_line(
        &w.setup(true, &args).1,
        "  off      Claude Code hooks are disabled",
    );
}

#[test]
fn setup_ends_with_what_is_missing_and_how_to_turn_it_on() {
    let w = World::new("");
    w.unset_settings();
    let (ok, text) = w.setup(false, &[w.root()]);
    assert!(ok && text.contains("Nothing has changed"), "{text}");
    assert!(!text.contains("What it looks for"), "{text}");

    let (ok, text) = w.setup(false, &[w.root(), "--yes"]);
    assert!(ok, "{text}");
    for line in [
        "  on       1 project checked before every push",
        "  off      New projects will not be checked",
        "           Run: lastlook setup <folder with your projects> --new-projects --yes",
        "  off      Claude Code is not set to check",
        "           Run: lastlook claude --yes",
        "  off      gitleaks is not installed, so secrets are NOT looked for",
        "  partly   Your settings do not say which accounts are yours",
        "           Add your GitHub name to accounts in ",
    ] {
        has_line(&text, line);
    }

    // Settings that are already there are kept, so a late --account does not count.
    let (_, text) = w.setup(false, &[w.root(), "--account", "zofia", "--yes"]);
    has_line(
        &text,
        "  partly   Your settings do not say which accounts are yours",
    );
}

#[test]
fn setup_lists_what_the_settings_turn_off() {
    let w = World::new("accounts = [\"zofia\"]\nai_credit = \"allow\"\nemail = \"off\"\n");
    let (_, text) = w.setup(false, &[w.root(), "--yes"]);
    has_line(&text, "  off      AI credit is allowed by your settings");
    has_line(
        &text,
        "  off      Your personal email is not looked for, because your settings turn",
    );

    let home = w.root.path().join("home/config.toml");
    fs::write(&home, "accounts = [\" \"]\n").unwrap();
    let (_, text) = w.setup(false, &[w.root(), "--yes"]);
    has_line(&text, "  partly   Your settings do not say which accounts");
    has_line(
        &text,
        "  off      Your personal email is not looked for, because your settings list",
    );

    // Such a mistake stops every push, so nothing may be called on.
    fs::write(&home, "accounts = [\"zofia\n").unwrap();
    let (_, text) = w.setup(false, &[w.root(), "--yes"]);
    has_line(&text, "  off      No check can finish: ");
    assert!(
        !text.contains("Always on") && !text.contains("AI credit"),
        "{text}"
    );
}

#[test]
fn setup_counts_skipped_projects_as_not_checked() {
    let w = World::new("");
    for n in 0..7 {
        let name = format!("own{n}");
        w.git_in(w.root.path(), &["init", "-q", &name]);
        let dir = w.root.path().join(&name);
        w.git_in(&dir, &["config", "core.hooksPath", ".husky"]);
    }
    let (ok, text) = w.setup(false, &[w.root(), "--yes"]);
    assert!(!ok, "{text}");
    has_line(&text, "  on       1 project checked before every push");
    has_line(
        &text,
        "  off      7 projects keeping hooks in a folder of their own",
    );
    let list = &text[text.find("When LastLook checks:").unwrap()..];
    assert_eq!(list.matches("own").count(), 5 + 1, "{list}");
    assert!(list.contains("and 2 more"), "{list}");
}

#[test]
fn setup_that_finds_no_projects_says_so() {
    let w = World::new("");
    let empty = w.root.path().join("empty");
    fs::create_dir(&empty).unwrap();
    for folder in [empty.to_str().unwrap(), "not-there"] {
        let (ok, text) = w.setup(false, &[folder, "--yes"]);
        assert!(ok, "{text}");
        has_line(
            &text,
            "  off      No projects were found in the folders you gave",
        );
        assert!(!text.contains("checked before every push"), "{text}");
    }
}

#[test]
fn setup_that_fails_part_way_only_lists_what_is_in_force() {
    // The settings folder cannot be made, so setup stops before it reaches any project.
    let w = World::new("");
    assert!(w.lastlook(&["uninstall"]).0);
    w.unset_settings();
    fs::remove_dir(w.root.path().join("home")).unwrap();
    fs::write(w.root.path().join("home"), "in the way").unwrap();
    let (ok, text) = w.setup(
        true,
        &[w.root(), "--account", "zofia", "--new-projects", "--yes"],
    );
    assert!(!ok && text.contains("could not finish"), "{text}");
    has_line(&text, "  off      1 project not checked");
    has_line(&text, "  off      New projects will not be checked");
    assert!(!text.contains("AI credit stops"), "{text}");
}

#[test]
fn setup_does_not_promise_new_projects_when_git_looks_elsewhere() {
    for key in ["init.templateDir", "core.hooksPath"] {
        let w = World::new("");
        let other = w.root.path().join("shared").display().to_string();
        w.git(&["config", "--global", key, &other]);
        let (ok, text) = w.setup(false, &[w.root(), "--new-projects", "--yes"]);
        assert!(!ok && text.contains("were left alone"), "{key}: {text}");
        assert!(!text.contains("New projects will be checked"), "{text}");
        has_line(
            &text,
            "  off      New projects will not be checked, because Git",
        );
    }
}

#[test]
fn check_in_a_repo_with_no_commits_is_helpful() {
    let w = World::new("");
    let empty = w.root.path().join("empty");
    w.git_in(w.root.path(), &["init", "-q", "empty"]);
    for args in [&["check"][..], &["check", "--all"][..]] {
        let (ok, text) = w.try_in(env!("CARGO_BIN_EXE_lastlook"), &empty, args);
        assert!(ok, "{args:?}: {text}");
        assert!(
            !text.contains("git -c failed") && !text.contains("bad revision"),
            "{args:?}: {text}"
        );
        assert!(
            text.to_lowercase().contains("no commits"),
            "{args:?}: {text}"
        );
    }
    // A damaged branch is not an empty one: nothing could be checked, so it must not pass.
    w.git_in(&empty, &["symbolic-ref", "HEAD", "refs/heads/broken"]);
    for content in ["1111111111111111111111111111111111111111\n", "garbage\n"] {
        fs::write(empty.join(".git/refs/heads/broken"), content).unwrap();
        for args in [&["check"][..], &["check", "--all"][..]] {
            let (ok, text) = w.try_in(env!("CARGO_BIN_EXE_lastlook"), &empty, args);
            assert!(
                !ok && text.contains("could not finish"),
                "{content:?} {args:?}: {text}"
            );
        }
    }
    // Outside a git repo, check should still report an error.
    let outside = TempDir::new().unwrap();
    let (ok, text) = w.try_in(env!("CARGO_BIN_EXE_lastlook"), outside.path(), &["check"]);
    assert!(!ok && !text.contains("git -c failed"), "{text}");
}

#[test]
fn closing_the_output_pipe_early_does_not_panic() {
    use std::io::Read;
    use std::process::Stdio;

    // 1. Truncated stdout (>128 KB so it exceeds OS pipe buffers on all platforms).
    let w = World::new("");
    let many = w.root.path().join("many");
    let pad = "a".repeat(80);
    for i in 0..1500 {
        fs::create_dir_all(many.join(format!("proj-{i:04}-{pad}/.git"))).unwrap();
    }
    let mut child = w
        .command(env!("CARGO_BIN_EXE_lastlook"), &w.repo)
        .args(["setup", many.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut byte = [0u8; 1];
    stdout.read_exact(&mut byte).unwrap();
    drop(stdout);
    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    let status = child.wait().unwrap();
    assert!(
        !err.contains("panicked") && status.code() != Some(101),
        "stdout closed early caused panic: status={status}, stderr={err}"
    );

    // 2. Truncated stderr (>128 KB of findings from `lastlook check --list`).
    let w = World::new("");
    let lines = "C:\\Users\\zofia\\dev\\path\n".repeat(2500);
    w.commit("big.txt", lines, "many paths");
    let mut child = w
        .command(env!("CARGO_BIN_EXE_lastlook"), &w.repo)
        .args(["check", "--list"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let mut byte = [0u8; 1];
    stderr.read_exact(&mut byte).unwrap();
    drop(stderr);
    let status = child.wait().unwrap();
    assert!(
        status.code() != Some(101),
        "stderr closed early caused panic: status={status}"
    );
}

#[cfg(windows)]
#[test]
fn right_click_creates_sendto_folder_when_missing() {
    let w = World::new("");
    let appdata = w.root.path().join("appdata");
    fs::create_dir(&appdata).unwrap();
    let out = w
        .command(env!("CARGO_BIN_EXE_lastlook"), &w.repo)
        .env("APPDATA", &appdata)
        .arg("right-click")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    assert!(out.status.success(), "{text}");
    let link = appdata.join(r"Microsoft\Windows\SendTo\LastLook.lnk");
    assert!(link.is_file(), "shortcut was not created: {text}");

    let out = w
        .command(env!("CARGO_BIN_EXE_lastlook"), &w.repo)
        .env("APPDATA", &appdata)
        .args(["right-click", "--remove"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    assert!(out.status.success(), "{text}");
    assert!(!link.exists(), "shortcut was not removed: {text}");
}

#[test]
fn instead_of_rewrites_do_not_hide_repo_ownership() {
    // 1. Local mirror insteadOf rewrite: remote.origin.url is zofia's repo, rewritten to bare path.
    let w = World::new("accounts = [\"zofia\"]\n");
    w.commit(".lastlook.toml", "", "remove project override");
    w.accepted();

    // commit-msg hook must treat this as zofia's own repo and stop.
    w.write("a.txt", "a");
    w.git(&["add", "-A"]);
    let (ok, text) = w.try_in("git", &w.repo, &["commit", "-m", "add", "-m", CREDIT]);
    assert!(
        !ok && text.contains("COMMIT STOPPED"),
        "commit-msg missed ownership through insteadOf: {text}"
    );

    // check and pre-push must treat this as zofia's own repo and stop.
    w.commit("a.txt", "a", &format!("add\n\n{CREDIT}"));
    let (ok, text) = w.lastlook(&["check"]);
    assert!(
        !ok && text.contains("FOUND: 1 problem"),
        "check missed ownership through insteadOf: {text}"
    );
    w.refused("Claude is credited");

    // 2. SSH host alias insteadOf that absorbs the account name.
    let w2 = World::new("accounts = [\"zofia\"]\n");
    w2.commit(".lastlook.toml", "", "remove project override");
    w2.accepted();
    let bare = w2.root.path().join("remote.git").display().to_string();
    w2.git(&[
        "config",
        "--unset",
        &format!("url.{}.insteadOf", bare.replace('\\', "/")),
    ]);
    w2.git(&[
        "config",
        "url.git@gh-zofia:.insteadOf",
        "https://github.com/zofia/",
    ]);
    w2.commit("a.txt", "a", &format!("add\n\n{CREDIT}"));
    let (ok, text) = w2.lastlook(&["check"]);
    assert!(
        !ok && text.contains("FOUND: 1 problem"),
        "SSH alias insteadOf hid ownership: {text}"
    );

    // 3. Shorthand insteadOf that expands INTO zofia's GitHub URL.
    let w3 = World::new("accounts = [\"zofia\"]\n");
    w3.commit(".lastlook.toml", "", "remove project override");
    w3.accepted();
    w3.git(&["remote", "set-url", "origin", "mygh:work"]);
    w3.git(&["config", "url.https://github.com/zofia/.insteadOf", "mygh:"]);
    w3.commit("a.txt", "a", &format!("add\n\n{CREDIT}"));
    let (ok, text) = w3.lastlook(&["check"]);
    assert!(
        !ok && text.contains("FOUND: 1 problem"),
        "expanding insteadOf missed ownership: {text}"
    );

    // 4. Someone else's repo with insteadOf must still only warn.
    let w4 = World::new("accounts = [\"zofia\"]\n");
    w4.commit(".lastlook.toml", "", "remove project override");
    w4.accepted();
    w4.git(&[
        "remote",
        "set-url",
        "origin",
        "https://github.com/other/work",
    ]);
    let bare4 = w4.root.path().join("remote.git").display().to_string();
    w4.git(&[
        "config",
        &format!("url.{}.insteadOf", bare4.replace('\\', "/")),
        "https://github.com/other/work",
    ]);
    w4.commit("a.txt", "a", &format!("add\n\n{CREDIT}"));
    let text = w4.accepted();
    assert!(
        text.contains("Warnings:") && text.contains("Claude is credited"),
        "someone else's repo should only warn: {text}"
    );
}
