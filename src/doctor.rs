//! Says what is missing, and how to fix it. Changes nothing.

use crate::{
    claude, config,
    email::{self, Address},
    git::Repo,
    hooks::{self, Cover},
    report, secrets,
};
use anyhow::Result;
use std::path::PathBuf;

#[derive(Default)]
struct Visit {
    problems: usize,
}

impl Visit {
    fn good(&self, what: &str) {
        println!("  ok       {}", report::clean(what));
    }

    fn fix(&mut self, what: &str, how: &str) {
        self.problems += 1;
        println!("  TO FIX   {}\n           {how}", report::clean(what));
    }

    fn optional(&self, what: &str, how: &str) {
        println!("  optional {}\n           {how}", report::clean(what));
    }
}

const SETUP: &str = "Run: lastlook setup <folder with your projects> --account <your GitHub name> --new-projects --yes";

/// Returns false when something needs fixing.
pub fn run(folders: &[PathBuf]) -> Result<bool> {
    let mut visit = Visit::default();
    let here = Repo::at(".");
    if here.ask(&["--version"]).is_none() {
        visit.fix("Git is not installed", "Get it from https://git-scm.com");
        return Ok(false);
    }
    settings(&mut visit)?;
    if secrets::installed() {
        visit.good("gitleaks is installed, so secrets are looked for");
    } else {
        visit.fix(
            "gitleaks is not installed, so secrets are NOT looked for",
            if cfg!(windows) {
                "Run: winget install Gitleaks.Gitleaks"
            } else {
                "Get it from https://github.com/gitleaks/gitleaks"
            },
        );
    }
    if email::signed_in() {
        visit.good("GitHub's tool is signed in, so lastlook github works");
    } else {
        visit.optional(
            "GitHub's tool is missing or not signed in, so lastlook github needs the name of each repo",
            "Get it from https://cli.github.com, then run: gh auth login",
        );
    }
    if hooks::template_is_ours(&config::folder()?) {
        visit.good("New projects will be checked");
    } else {
        visit.optional("New projects will not be checked", SETUP);
    }
    match claude::status() {
        claude::Status::Active => {
            visit.good("Claude Code checks gh commands and GitHub MCP tools before publishing");
        }
        claude::Status::Outdated { matcher, args } => {
            visit.optional(
                &format!(
                    "Claude Code hook has an older {} than this version installs",
                    claude::describe_outdated(matcher, args)
                ),
                "Run: lastlook claude --remove --yes, then: lastlook claude --yes",
            );
        }
        claude::Status::Broken => {
            visit.optional(
                "Claude Code hook points to LastLook where it no longer is",
                "Run: lastlook claude --remove --yes, then: lastlook claude --yes",
            );
        }
        claude::Status::Off => {
            visit.optional(
                "Claude Code is not set to check gh commands and GitHub MCP tools before publishing",
                "Run: lastlook claude",
            );
        }
    }
    let mut projects: Vec<_> = folders.iter().flat_map(|f| hooks::projects(f)).collect();
    if folders.is_empty() {
        projects.extend(here.top().ok());
    }
    projects.sort();
    projects.dedup();
    // Projects with the same problem go together, so a long list is still quick to read.
    let install = "In each of these, run: lastlook install";
    let mut groups = [
        ("not checked", install, vec![]),
        (
            "looking for LastLook where it no longer is",
            install,
            vec![],
        ),
        (
            "keeping hooks in a folder of their own, without LastLook",
            "In each of these, run lastlook install to see which lines to add",
            vec![],
        ),
        (
            "set to publish a personal email address",
            "In each of these, run: git config --local --unset user.email",
            vec![],
        ),
    ];
    let mut covered = 0;
    for project in &projects {
        let name = project.display().to_string();
        let repo = Repo::at(project);
        if let Address::Personal(_) = email::of_project(&repo) {
            groups[3].2.push(name.clone());
        }
        match hooks::cover(&repo) {
            Ok(Cover::Full) => covered += 1,
            Ok(Cover::None) => groups[0].2.push(name),
            Ok(Cover::Broken) => groups[1].2.push(name),
            Ok(Cover::OwnFolder) => groups[2].2.push(name),
            Err(error) => visit.fix(&format!("{name}: {error:#}"), "Look at that project first"),
        }
    }
    for (what, how, names) in groups.iter().filter(|(_, _, names)| !names.is_empty()) {
        visit.fix(
            &format!("{} {what}", report::count(names.len(), "project")),
            how,
        );
        for name in names {
            println!("             {}", report::clean(name));
        }
    }
    if covered > 0 {
        visit.good(&format!(
            "{} checked before every push",
            report::count(covered, "project")
        ));
    }
    if folders.is_empty() {
        println!("\nTo look at all your projects: lastlook doctor <folder with your projects>");
    }
    println!(
        "\n{}",
        match visit.problems {
            0 => "Nothing needs fixing.".into(),
            n => format!("{} to fix.", report::count(n, "thing")),
        }
    );
    Ok(visit.problems == 0)
}

fn settings(visit: &mut Visit) -> Result<()> {
    let file = config::folder()?.join("config.toml");
    if !file.is_file() {
        visit.fix("There are no settings yet", SETUP);
    }
    match config::personal() {
        Err(error) => visit.fix(
            &format!("{error:#}"),
            "Correct it, or delete it and run setup",
        ),
        Ok(personal) if file.is_file() => {
            if personal.accounts.is_empty() {
                visit.fix(
                    "Your settings do not say which accounts are yours, so AI credits only give a warning",
                    &format!("Add your GitHub name to accounts in {}", file.display()),
                );
            } else {
                visit.good(&format!("Settings are in {}", file.display()));
            }
        }
        Ok(_) => {}
    }
    match email::of_computer() {
        Address::Private => visit.good("Git publishes a private email address"),
        Address::Personal(address) => visit.fix(
            &format!("Git publishes {address} in every commit"),
            "Run: lastlook setup <folder with your projects> --private-email --yes",
        ),
        Address::Missing => visit.fix(
            "Git has no email address, so it cannot make commits",
            "Run: lastlook setup <folder with your projects> --private-email --yes",
        ),
    }
    Ok(())
}
