//! Says what is missing, and how to fix it. Changes nothing.

use crate::{
    claude,
    config::{self, Credit, Level, Personal},
    email::{self, Address},
    git::Repo,
    hooks::{self, Cover},
    report, secrets,
};
use anyhow::Result;
use std::path::{Path, PathBuf};

/// Whether a check is in force. `Partly` means that it runs, but does less than it could.
#[derive(Clone, Copy, PartialEq, Debug)]
enum State {
    On,
    Partly,
    Unknown,
    Off,
}

/// One thing that was looked at.
struct Entry {
    state: State,
    /// Doctor counts this as something to fix. Other entries that are not on are optional.
    needed: bool,
    what: String,
    how: String,
    /// The projects it is about, when only some of them have the problem.
    projects: Vec<String>,
}

impl Entry {
    fn on(what: impl Into<String>) -> Self {
        Self {
            state: State::On,
            needed: false,
            what: what.into(),
            how: String::new(),
            projects: vec![],
        }
    }

    fn not_on(state: State, needed: bool, what: impl Into<String>, how: impl Into<String>) -> Self {
        Self {
            state,
            needed,
            how: how.into(),
            ..Self::on(what)
        }
    }

    fn fix(what: impl Into<String>, how: impl Into<String>) -> Self {
        Self::not_on(State::Off, true, what, how)
    }

    fn optional(what: impl Into<String>, how: impl Into<String>) -> Self {
        Self::not_on(State::Off, false, what, how)
    }

    fn print(&self, label: &str, most: usize) {
        println!("  {label:<8} {}", report::clean(&self.what));
        if !self.how.is_empty() {
            println!("           {}", report::clean(&self.how));
        }
        for project in self.projects.iter().take(most) {
            println!("             {}", report::clean(project));
        }
        if self.projects.len() > most {
            println!(
                "             and {} more. See them all with lastlook doctor and the same folders",
                self.projects.len() - most
            );
        }
    }
}

#[derive(Default)]
struct Visit {
    problems: usize,
}

impl Visit {
    fn show(&mut self, entry: &Entry) {
        let label = match entry {
            Entry {
                state: State::On, ..
            } => "ok",
            Entry { needed: true, .. } => {
                self.problems += 1;
                "TO FIX"
            }
            _ => "optional",
        };
        entry.print(label, usize::MAX);
    }
}

const SETUP: &str = "Run: lastlook setup <folder with your projects> --account <your GitHub name> --new-projects --yes";

/// Returns false when something needs fixing.
pub fn run(folders: &[PathBuf]) -> Result<bool> {
    let mut visit = Visit::default();
    if let Some(missing) = git_missing() {
        visit.show(&missing);
        return Ok(false);
    }
    let file = config::folder()?.join("config.toml");
    if !file.is_file() {
        visit.show(&Entry::fix("There are no settings yet", SETUP));
    }
    match config::personal() {
        Err(error) => visit.show(&mistake(&error)),
        Ok(personal) if file.is_file() => {
            let credit = credit(&personal, &file);
            if credit.state == State::On {
                visit.show(&Entry::on(format!("Settings are in {}", file.display())));
            } else {
                visit.show(&credit);
            }
        }
        Ok(_) => {}
    }
    visit.show(&published_address());
    visit.show(&secrets());
    visit.show(&if email::signed_in() {
        Entry::on("GitHub's tool is signed in, so lastlook github works")
    } else {
        Entry::optional(
            "GitHub's tool is missing or not signed in, so lastlook github needs the name of each repo",
            "Get it from https://cli.github.com, then run: gh auth login",
        )
    });
    visit.show(&new_projects()?);
    visit.show(&claude_code());
    let (covered, personal) = projects(folders);
    for entry in covered.iter().chain(&personal) {
        visit.show(entry);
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

/// The end of setup: which checks are in force now, looked up again instead of taken from what setup did.
pub fn after_setup(folders: &[PathBuf]) -> Result<()> {
    let show = |entries: &[Entry]| {
        for entry in entries {
            let label = match entry.state {
                State::On => "on",
                State::Partly => "partly",
                State::Off => "off",
                State::Unknown => "unknown",
            };
            // Setup has already named every project, so a few are enough here.
            entry.print(label, 5);
        }
    };
    println!("\nWhen LastLook checks:");
    if let Some(missing) = git_missing() {
        show(&[missing]);
        return Ok(());
    }
    show(&projects(folders).0);
    show(&[new_projects()?, claude_code()]);
    println!("\nWhat it looks for:");
    let file = config::folder()?.join("config.toml");
    match config::personal() {
        // No check can finish without the settings, so nothing else is worth listing.
        Err(error) => show(&[mistake(&error)]),
        Ok(personal) => show(&[
            Entry::on(
                "File paths, file names, private files, photos, Office files and PDFs. Always on",
            ),
            secrets(),
            credit(&personal, &file),
            personal_email(&personal, &file),
        ]),
    }
    Ok(())
}

fn git_missing() -> Option<Entry> {
    Repo::at(".")
        .ask(&["--version"])
        .is_none()
        .then(|| Entry::fix("Git is not installed", "Get it from https://git-scm.com"))
}

fn mistake(error: &anyhow::Error) -> Entry {
    Entry::fix(
        format!("No check can finish: {error:#}"),
        "Correct it, or delete it and run setup",
    )
}

fn secrets() -> Entry {
    if secrets::installed() {
        return Entry::on("gitleaks is installed, so secrets are looked for");
    }
    Entry::fix(
        "gitleaks is not installed, so secrets are NOT looked for",
        if cfg!(windows) {
            "Run: winget install Gitleaks.Gitleaks"
        } else {
            "Get it from https://github.com/gitleaks/gitleaks"
        },
    )
}

fn credit(personal: &Personal, file: &Path) -> Entry {
    let accounts: Vec<_> = personal
        .accounts
        .iter()
        .map(|a| a.trim())
        .filter(|a| !a.is_empty())
        .collect();
    match personal.ai_credit {
        Credit::Allow => Entry::optional(
            "AI credit is allowed by your settings, so it is only looked for in projects with their own rule",
            format!("Set ai_credit to \"forbid\" in {}", file.display()),
        ),
        Credit::Require => Entry::on("AI credit is asked for by your settings"),
        Credit::Forbid if accounts.is_empty() => Entry::not_on(
            State::Partly,
            true,
            "Your settings do not say which accounts are yours, so AI credits only give a warning",
            if file.is_file() {
                format!("Add your GitHub name to accounts in {}", file.display())
            } else {
                SETUP.into()
            },
        ),
        Credit::Forbid => Entry::on(format!(
            "AI credit stops a push to repos of {}, unless the project has its own rule",
            accounts.join(", ")
        )),
    }
}

fn personal_email(personal: &Personal, file: &Path) -> Entry {
    if personal.email == Level::Off {
        return Entry::optional(
            "Your personal email is not looked for, because your settings turn that off",
            format!("Set email to \"warn\" in {}", file.display()),
        );
    }
    if email::Listed::new(personal).is_ok_and(|listed| listed.is_empty()) {
        return Entry::optional(
            "Your personal email is not looked for, because your settings list no personal address",
            format!(
                "To be warned about one, add it to emails in {}",
                file.display()
            ),
        );
    }
    Entry::on(if personal.email == Level::Block {
        "Your personal email stops a push"
    } else {
        "Your personal email gives a warning"
    })
}

fn published_address() -> Entry {
    let how = "Run: lastlook setup <folder with your projects> --private-email --yes";
    match email::of_computer() {
        Address::Private => Entry::on("Git publishes a private email address"),
        Address::Personal(address) => {
            Entry::fix(format!("Git publishes {address} in every commit"), how)
        }
        Address::Missing => Entry::fix("Git has no email address, so it cannot make commits", how),
    }
}

fn new_projects() -> Result<Entry> {
    let folder = config::folder()?;
    // Setup keeps settings that are already there, so an account would do nothing then.
    let setup = if folder.join("config.toml").is_file() {
        "Run: lastlook setup <folder with your projects> --new-projects --yes"
    } else {
        SETUP
    };
    Ok(match hooks::cover_new(&folder) {
        Cover::Full => Entry::on("New projects will be checked"),
        Cover::None => Entry::optional("New projects will not be checked", setup),
        Cover::Broken => Entry::fix(
            "New projects will look for LastLook where it no longer is",
            setup,
        ),
        Cover::OwnFolder => Entry::optional(
            "New projects will not be checked, because Git gets their hooks from another folder",
            "In each new project, run: lastlook install",
        ),
    })
}

fn claude_code() -> Entry {
    let unknown = |reason: String| {
        Entry::not_on(
            State::Unknown,
            false,
            format!("Claude Code hook status is unknown. {reason}"),
            "Check /status and /hooks in Claude Code",
        )
    };
    let status = match claude::status() {
        Ok(status) => status,
        Err(error) => return unknown(error.to_string()),
    };
    match status {
        claude::Status::Disabled(path) => Entry::optional(
            format!(
                "Claude Code hooks are disabled by disableAllHooks in {}",
                path.display()
            ),
            "Review disableAllHooks in that file and check /hooks in Claude Code",
        ),
        claude::Status::Unverified => unknown(
            "LastLook is installed but cannot verify managed settings or session overrides".into(),
        ),
        claude::Status::Active => {
            Entry::on("Claude Code checks gh commands and GitHub MCP tools before publishing")
        }
        claude::Status::Outdated { matcher, args } => Entry::not_on(
            State::Partly,
            false,
            format!(
                "Claude Code hook has an older {} than this version installs",
                claude::describe_outdated(matcher, args)
            ),
            "Run: lastlook claude --update --yes",
        ),
        claude::Status::Broken => Entry::optional(
            "Claude Code hook points to LastLook where it no longer is",
            "Run: lastlook claude --update --yes",
        ),
        claude::Status::Off => Entry::optional(
            "Claude Code is not set to check gh commands and GitHub MCP tools before publishing",
            "Run: lastlook claude --yes",
        ),
    }
}

/// Which projects are checked, and which ones publish a personal address.
fn projects(folders: &[PathBuf]) -> (Vec<Entry>, Option<Entry>) {
    let mut projects: Vec<_> = folders.iter().flat_map(|f| hooks::projects(f)).collect();
    if folders.is_empty() {
        projects.extend(Repo::at(".").top().ok());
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
            "that could not be looked at",
            "Look at each of these first",
            vec![],
        ),
    ];
    let mut personal = vec![];
    let mut covered = 0;
    for project in &projects {
        let name = project.display().to_string();
        let repo = Repo::at(project);
        if let Address::Personal(_) = email::of_project(&repo) {
            personal.push(name.clone());
        }
        match hooks::cover(&repo) {
            Ok(Cover::Full) => covered += 1,
            Ok(Cover::None) => groups[0].2.push(name),
            Ok(Cover::Broken) => groups[1].2.push(name),
            Ok(Cover::OwnFolder) => groups[2].2.push(name),
            Err(error) => groups[3].2.push(format!("{name}: {error:#}")),
        }
    }
    let group = |what: &str, how: &str, names: Vec<String>| {
        (!names.is_empty()).then(|| Entry {
            projects: names.clone(),
            ..Entry::fix(
                format!("{} {what}", report::count(names.len(), "project")),
                how,
            )
        })
    };
    let mut entries = vec![];
    if covered > 0 {
        entries.push(Entry::on(format!(
            "{} checked before every push",
            report::count(covered, "project")
        )));
    }
    entries.extend(
        groups
            .into_iter()
            .filter_map(|(what, how, names)| group(what, how, names)),
    );
    if projects.is_empty() && !folders.is_empty() {
        entries.push(Entry::optional(
            "No projects were found in the folders you gave",
            "Run setup with the folder that holds your projects",
        ));
    }
    let personal = group(
        "set to publish a personal email address",
        "In each of these, run: git config --local --unset user.email",
        personal,
    );
    (entries, personal)
}
