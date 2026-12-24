//! Checks what is already on GitHub. Only reads from it, using temporary copies.

use crate::{
    config::{self, Personal},
    git::{Range, Repo},
    report::{self, Wording},
    scan::{Kind, Scan},
};
use anyhow::{Context, Result, bail};
use std::process::{Command, Stdio};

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

#[derive(Default)]
struct Total {
    problems: usize,
    secrets: usize,
    /// Repos that were not looked at, or not for secrets.
    missed: Vec<String>,
}

/// Returns false when something was found, or when a repo could not be checked.
pub fn check(names: &[String]) -> Result<bool> {
    if let Some(name) = names.iter().find(|n| !is_name(n)) {
        bail!("{name} is not a GitHub account or repo. Write it as account or account/repo");
    }
    let mut repos = vec![];
    if names.is_empty() {
        repos = list(None)?;
    }
    for name in names {
        if name.contains('/') {
            repos.push(name.clone());
        } else {
            repos.extend(list(Some(name))?);
        }
    }
    let personal = config::personal()?;
    let mut total = Total::default();
    for (number, name) in (1..).zip(&repos) {
        eprintln!("\n=== {name} ({number} of {})", repos.len());
        if let Err(error) = one(name, &personal, &mut total) {
            eprintln!("NOT checked: {error:#}");
            total.missed.push(name.clone());
        }
    }
    eprintln!(
        "\n=== {} in {}, {} of them possible secrets.",
        report::count(total.problems, "problem"),
        report::count(repos.len(), "repo"),
        total.secrets
    );
    if total.secrets > 0 {
        eprintln!(
            "Replace each real secret where it was issued first. Deleting it from GitHub is not \
             enough, because others may already have a copy."
        );
    }
    if !total.missed.is_empty() {
        eprintln!("NOT fully checked: {}.", total.missed.join(", "));
    }
    Ok(total.problems == 0 && total.missed.is_empty())
}

fn one(name: &str, personal: &Personal, total: &mut Total) -> Result<()> {
    let folder = tempfile::tempdir().context("could not make a temporary folder")?;
    let url = format!("https://github.com/{name}");
    let repo = Repo::copy(&url, folder.path())?;
    let range = Range {
        from: repo.everything()?,
        without: vec![],
    };
    if range.from.is_empty() {
        eprintln!("Nothing in it yet.");
        return Ok(());
    }
    // The files are not unpacked, so the project's rules are read from its latest commit.
    let rules = repo.ask(&["show", &format!("HEAD:{}", config::PROJECT_FILE)]);
    let project = toml::from_str(&rules.unwrap_or_default())
        .with_context(|| format!("{} has a mistake in it", config::PROJECT_FILE))?;
    let report = Scan {
        repo: &repo,
        personal,
        project: &project,
        url: Some(&url),
        remote: None,
    }
    .run(&range)?;
    let wording = Wording {
        stopped: "FOUND",
        subject: report::commits(report.commits, "published "),
        can_amend: false,
    };
    eprint!("{}", report::write(&report, &wording));
    let stops = report.findings.iter().filter(|f| f.blocks);
    total.problems += stops.clone().count();
    total.secrets += stops.filter(|f| f.kind == Kind::Secret).count();
    if !report.checked.contains(&"secrets") {
        total.missed.push(format!("{name} (secrets)"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::is_name;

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
