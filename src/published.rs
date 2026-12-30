//! Checks what is already on GitHub. Only reads from it, using temporary copies.

use crate::{
    config::{self, Personal},
    git::{Range, Repo},
    report::{self, Fix, Wording},
    scan::{Kind, Scan},
    secrets,
};
use anyhow::{Context, Result, bail};
use std::{
    fmt::Write,
    process::{Command, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

/// An account name, or an account and a repo. Anything else could be read as an option or a path.
fn is_name(name: &str) -> bool {
    let parts: Vec<_> = name.split('/').collect();
    parts.len() <= 2
        && parts.iter().all(|part| {
            !part.is_empty()
                && !part.starts_with(['-', '.'])
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
}

/// Lists the repos of an account, or of whoever is signed in. Forks are mostly other people's work.
fn list(account: Option<&str>) -> Result<Vec<String>> {
    let out = Command::new("gh")
        .args(["repo", "list"])
        .args(account)
        .args(["--source", "--limit", "10000"])
        .args(["--json", "nameWithOwner", "--jq", ".[].nameWithOwner"])
        .stdin(Stdio::null())
        .output()
        .context(
            "listing repos needs GitHub's own tool, from https://cli.github.com. \
             Without it, name each repo: lastlook github account/repo",
        )?;
    if !out.status.success() {
        bail!(
            "GitHub did not list the repos: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(String::from)
        .collect())
}

/// How many repos are copied and checked at once.
const AT_ONCE: usize = 4;

struct Look {
    name: String,
    /// The full report, or why there is none.
    text: String,
    secrets: Vec<String>,
    /// Everything that would stop a push, secrets included.
    problems: usize,
    warnings: usize,
    missed: Option<&'static str>,
    /// Files and checks the scan had to leave out, in its own words.
    skipped: Vec<String>,
}

/// Returns false when something was found, or when a repo could not be checked.
pub fn check(names: &[String], only_secrets: bool, list: bool) -> Result<bool> {
    if let Some(name) = names.iter().find(|n| !is_name(n)) {
        bail!("{name} is not a GitHub account or repo. Write it as account or account/repo");
    }
    if only_secrets && !secrets::installed() {
        bail!("looking for secrets needs gitleaks, from https://github.com/gitleaks/gitleaks");
    }
    let mut repos = vec![];
    if names.is_empty() {
        repos = self::list(None)?;
    }
    for name in names {
        if name.contains('/') {
            repos.push(name.clone());
        } else {
            repos.extend(self::list(Some(name))?);
        }
    }
    let personal = config::personal()?;
    let (next, looks) = (AtomicUsize::new(0), Mutex::new(vec![]));
    let full = list || repos.len() == 1;
    std::thread::scope(|scope| {
        for _ in 0..AT_ONCE.min(repos.len()) {
            scope.spawn(|| {
                while let Some(name) = repos.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let look =
                        one(name, &personal, only_secrets, list).unwrap_or_else(|error| Look {
                            name: name.clone(),
                            text: format!("NOT checked: {error:#}\n"),
                            secrets: vec![],
                            problems: 0,
                            warnings: 0,
                            missed: Some("not checked"),
                            skipped: vec![],
                        });
                    let mut looks = looks.lock().expect("no other thread stops while adding");
                    if full {
                        errln!("=== {name}\n{}", look.text);
                    } else {
                        errln!("Checked {} of {}: {name}", looks.len() + 1, repos.len());
                    }
                    looks.push(look);
                }
            });
        }
    });
    let mut looks = looks.into_inner().expect("every thread has finished");
    looks.sort_by(|a, b| {
        let weight = |l: &Look| (l.secrets.len(), l.problems, l.missed.is_some(), l.warnings);
        weight(b).cmp(&weight(a)).then_with(|| a.name.cmp(&b.name))
    });
    err!("{}", summary(&looks, full, only_secrets));
    Ok(looks.iter().all(|l| l.problems == 0 && l.missed.is_none()))
}

fn summary(looks: &[Look], full: bool, only_secrets: bool) -> String {
    let mut out = String::new();
    let quiet = |l: &&Look| l.problems + l.warnings == 0 && l.missed.is_none();
    if !full {
        let wide = looks.iter().map(|l| l.name.len()).max().unwrap_or(0);
        if !looks.iter().all(|l| quiet(&l)) {
            let _ = writeln!(out, "\n{:<wide$}  Secrets  Other problems  Warnings", "");
        }
        for look in looks.iter().filter(|l| !quiet(l)) {
            let _ = writeln!(
                out,
                "{:<wide$}  {:>7}  {:>14}  {:>8}  {}",
                look.name,
                look.secrets.len(),
                look.problems.saturating_sub(look.secrets.len()),
                look.warnings,
                look.missed.unwrap_or_default()
            );
        }
        let clean = looks.iter().filter(quiet).count();
        if clean > 0 {
            let _ = writeln!(out, "\nNothing found in {}.", report::count(clean, "repo"));
        }
        if looks.iter().any(|l| !l.secrets.is_empty()) {
            let _ = writeln!(out, "\nPossible secrets:");
        }
        for look in looks {
            for secret in &look.secrets {
                let _ = writeln!(out, "  {}  {secret}", look.name);
            }
        }
    }
    let problems = looks.iter().map(|l| l.problems).sum();
    let secrets: usize = looks.iter().map(|l| l.secrets.len()).sum();
    let _ = writeln!(
        out,
        "\n{} in {}, {secrets} of them possible secrets.",
        report::count(problems, "problem"),
        report::count(looks.len(), "repo"),
    );
    if secrets > 0 {
        let _ = writeln!(
            out,
            "Replace each real secret where it was issued first. Deleting it from GitHub is not \
             enough, because others may already have a copy."
        );
    }
    if only_secrets {
        let _ = writeln!(out, "Only secrets in plain text files were looked for.");
    }
    let missed: Vec<_> = looks
        .iter()
        .filter_map(|l| Some(format!("{} ({})", l.name, l.missed?)))
        .collect();
    let partial: Vec<_> = looks
        .iter()
        .filter(|l| l.missed.is_none() && !l.skipped.is_empty())
        .map(|l| format!("{} ({})", l.name, l.skipped.join("; ")))
        .collect();
    let checked = looks.len() - missed.len() - partial.len();
    let how = match only_secrets {
        true => "checked for secrets only",
        false => "fully checked",
    };
    let _ = writeln!(
        out,
        "Pre-publication coverage: {} {how}, {} not fully checked.",
        report::count(checked, "repo"),
        missed.len() + partial.len(),
    );
    if !missed.is_empty() {
        let _ = writeln!(out, "NOT fully checked: {}.", missed.join(", "));
    }
    if !partial.is_empty() {
        let _ = writeln!(out, "Checked in part: {}.", partial.join(", "));
    }
    if !full {
        let _ = writeln!(
            out,
            "For the details of one repo, and any files that were skipped: lastlook github account/repo"
        );
    }
    out
}

fn one(name: &str, personal: &Personal, only_secrets: bool, list: bool) -> Result<Look> {
    let folder = tempfile::tempdir().context("could not make a temporary folder")?;
    let url = format!("https://github.com/{name}");
    let repo = Repo::copy(&url, folder.path())?;
    let range = Range {
        from: repo.everything()?,
        without: vec![],
    };
    let mut look = Look {
        name: name.into(),
        text: "Nothing in it yet.\n".into(),
        secrets: vec![],
        problems: 0,
        warnings: 0,
        missed: None,
        skipped: vec![],
    };
    if range.from.is_empty() {
        return Ok(look);
    }
    // The files are not unpacked, so the project's rules are read from its latest commit.
    let rules = repo.ask(&["show", &format!("HEAD:{}", config::PROJECT_FILE)]);
    let project = toml::from_str(&rules.unwrap_or_default())
        .with_context(|| format!("{} has a mistake in it", config::PROJECT_FILE))?;
    let report = Scan {
        repo: &repo,
        personal,
        project: &project,
        urls: &[url.as_str()],
        remote: None,
        only_secrets,
    }
    .run(&range)?;
    look.text = report::write(
        &report,
        &Wording {
            stopped: "FOUND",
            subject: report::commits(report.commits, "published "),
            fix: Fix::Published,
            list: (!list).then_some("lastlook github --list account/repo"),
        },
    );
    look.skipped = report.unchecked.iter().map(|s| report::clean(s)).collect();
    look.problems = report.findings.iter().filter(|f| f.blocks).count();
    look.warnings = report.findings.len() - look.problems;
    let secrets = report.findings.iter().filter(|f| f.kind == Kind::Secret);
    look.secrets = secrets
        .map(|f| {
            // A tag has a place, but no commit.
            let commit = f.commit.get(..8).map(|c| format!("commit {c}  "));
            report::clean(&(commit.unwrap_or_default() + &f.place))
        })
        .collect();
    if !report.checked.contains(&"secrets") {
        look.missed = Some("no secrets check");
    }
    Ok(look)
}

#[cfg(test)]
mod tests {
    use super::{Look, is_name, summary};

    #[test]
    fn summary_reports_checked_and_missed_repos_explicitly() {
        let looks = vec![
            Look {
                name: "me/clean".into(),
                text: String::new(),
                secrets: vec![],
                problems: 0,
                warnings: 0,
                missed: None,
                skipped: vec![],
            },
            Look {
                name: "me/partial".into(),
                text: String::new(),
                secrets: vec![],
                problems: 0,
                warnings: 0,
                missed: Some("no secrets check"),
                skipped: vec![],
            },
            Look {
                name: "me/large".into(),
                text: String::new(),
                secrets: vec![],
                problems: 0,
                warnings: 0,
                missed: None,
                skipped: vec!["1 very large file (over 10 MB, skipped)".into()],
            },
        ];
        let text = summary(&looks, false, false);
        assert!(
            text.contains("Pre-publication coverage: 1 repo fully checked, 2 not fully checked."),
            "{text}"
        );
        assert!(
            text.contains("NOT fully checked: me/partial (no secrets check)."),
            "{text}"
        );
        assert!(
            text.contains("Checked in part: me/large (1 very large file (over 10 MB, skipped))."),
            "{text}"
        );
        assert!(!text.to_lowercase().contains("safe"), "{text}");
        let text = summary(&looks, false, true);
        assert!(
            text.contains("1 repo checked for secrets only, 2 not fully checked."),
            "{text}"
        );
        assert!(!text.contains("repo fully checked"), "{text}");
    }

    #[test]
    fn only_accounts_and_repos_are_accepted() {
        for name in ["sam", "sam/repo", "sam-b/my_repo.js"] {
            assert!(is_name(name), "{name}");
        }
        for name in [
            "",
            "/",
            "sam/",
            "a/b/c",
            "--upload-pack=x",
            "sam/..",
            "sam/-x",
            "a b",
        ] {
            assert!(!is_name(name), "{name}");
        }
    }
}
