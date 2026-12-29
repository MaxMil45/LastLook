macro_rules! outln {
    ($($arg:tt)*) => {
        crate::report::write_out(format_args!($($arg)*), true)
    };
}

macro_rules! err {
    ($($arg:tt)*) => {
        crate::report::write_err(format_args!($($arg)*), false)
    };
}

macro_rules! errln {
    ($($arg:tt)*) => {
        crate::report::write_err(format_args!($($arg)*), true)
    };
}

mod agent;
mod claude;
mod config;
mod credit;
mod doctor;
mod documents;
mod email;
mod files;
mod git;
mod hooks;
mod names;
mod paths;
mod pdfs;
mod photos;
mod private;
mod published;
mod report;
mod right_click;
mod scan;
mod secrets;
mod shell;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use email::Address;
use git::{Range, Repo};
use report::{Fix, Wording};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::ExitCode,
};

pub const VERSION: &str = env!("LASTLOOK_VERSION");

/// Checks what you are about to push for things you did not mean to share.
#[derive(Parser)]
#[command(version = VERSION)]
struct Cli {
    #[command(subcommand)]
    command: Task,
}

#[derive(Subcommand)]
enum Task {
    /// Check commits that are not on any remote yet
    Check {
        /// Check the whole history instead, including what is already published
        #[arg(long)]
        all: bool,
        /// Show every problem, even when there are many of the same kind
        #[arg(long)]
        list: bool,
    },
    /// Check everything already on GitHub, for all your repos or the ones you name
    Github {
        /// An account, or one repo as account/repo. Leave out for your own account
        names: Vec<String>,
        /// Look for keys and tokens only
        #[arg(long)]
        secrets: bool,
        /// Show every problem in every repo, instead of a summary
        #[arg(long)]
        list: bool,
    },
    /// Check a pull request description or other text, from a file or typed in
    Text { file: Option<PathBuf> },
    /// Look inside photos, PDFs, Office files and text files, or everything in a folder
    File {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Keep the window open until Enter is pressed
        #[arg(long)]
        wait: bool,
        /// Show every problem, even when there are many of the same kind
        #[arg(long)]
        list: bool,
    },
    /// Make copies of photos without the location, name and camera number
    Clean {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Add LastLook to Send to, in the right-click menu in Windows
    RightClick {
        #[arg(long)]
        remove: bool,
    },
    /// Check gh commands and GitHub MCP tools in Claude Code before publishing
    Claude {
        /// Refresh the installed hook for this version (preview unless --yes)
        #[arg(long, conflicts_with = "remove")]
        update: bool,
        /// Turn the Claude Code check off again
        #[arg(long)]
        remove: bool,
        /// Make the change instead of only showing what would change
        #[arg(long)]
        yes: bool,
    },
    /// Find your projects and check every push from them
    Setup {
        /// Folders to look in
        #[arg(required = true)]
        folders: Vec<PathBuf>,
        /// Your account name, such as your GitHub username
        #[arg(long)]
        account: Vec<String>,
        /// Also add the check to projects you create or clone later
        #[arg(long)]
        new_projects: bool,
        /// Use your private GitHub address in new commits, instead of a personal one
        #[arg(long)]
        private_email: bool,
        /// Make the changes instead of only listing them
        #[arg(long)]
        yes: bool,
    },
    /// Say what is missing, and how to fix it. Changes nothing
    Doctor {
        /// Folders with your projects. Leave out for the project you are in
        folders: Vec<PathBuf>,
    },
    /// Check every push from this project
    Install,
    /// Stop checking pushes from this project
    Uninstall,
    /// Accept one finding as fine
    Allow {
        id: String,
        #[arg(long)]
        reason: String,
    },
    #[command(hide = true)]
    Hook {
        #[command(subcommand)]
        hook: Hook,
    },
}

#[derive(Subcommand)]
enum Hook {
    CommitMsg { file: PathBuf },
    PrePush { remote: String, url: String },
    Agent,
}

fn main() -> ExitCode {
    let task = Cli::parse().command;
    if matches!(task, Task::Hook { hook: Hook::Agent }) {
        agent::run();
        return ExitCode::SUCCESS;
    }
    let stops = matches!(task, Task::Hook { .. });
    match run(task) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            errln!("LastLook could not finish: {error:#}");
            if stops {
                errln!(
                    "Stopped, because nothing was checked. To go ahead anyway, add --no-verify."
                );
            }
            ExitCode::from(2)
        }
    }
}

/// Returns false when something should be stopped.
fn run(task: Task) -> Result<bool> {
    let here = Repo::at(".");
    match task {
        Task::Check { all, list } => check(&here, all, list),
        Task::Github {
            names,
            secrets,
            list,
        } => published::check(&names, secrets, list),
        Task::Text { file } => {
            let mut text = String::new();
            match file {
                Some(file) => {
                    text = fs::read_to_string(&file)
                        .with_context(|| format!("could not read {}", file.display()))?
                }
                None => _ = std::io::stdin().read_to_string(&mut text)?,
            }
            message(&here, &text, false)
        }
        Task::Setup {
            folders,
            account,
            new_projects,
            private_email,
            yes,
        } => setup(&folders, account, new_projects, private_email, yes),
        Task::Doctor { folders } => doctor::run(&folders),
        Task::File { files, wait, list } => {
            let result = look_inside(&files, list);
            if wait {
                if let Err(error) = &result {
                    errln!("LastLook could not finish: {error:#}");
                }
                errln!("\nPress Enter to close.");
                std::io::stdin().read_line(&mut String::new())?;
            }
            result
        }
        Task::Clean { files } => {
            let mut done = true;
            for file in &files {
                match files::clean(file) {
                    Ok(copy) => outln!("Made {}", copy.display()),
                    Err(error) => {
                        done = false;
                        errln!("{}: {error:#}", file.display());
                    }
                }
            }
            Ok(done)
        }
        Task::RightClick { remove: true } => {
            right_click::remove()?;
            outln!("LastLook is removed from Send to.");
            Ok(true)
        }
        Task::RightClick { remove: false } => {
            right_click::add()?;
            outln!(
                "Right-click any file, then choose Send to > LastLook. In Windows 11, look under Show more options."
            );
            Ok(true)
        }
        Task::Claude {
            remove,
            update,
            yes,
        } => claude::run(remove, update, yes),
        Task::Install => {
            hooks::install(&here)?;
            outln!("LastLook now checks every push from this project.");
            Ok(true)
        }
        Task::Uninstall => {
            let removed = hooks::uninstall(&here)?;
            outln!(
                "{}",
                if removed {
                    "LastLook is removed from this project."
                } else {
                    "LastLook was not installed here."
                }
            );
            Ok(true)
        }
        Task::Allow { id, reason } => allow(&here, &id, &reason),
        Task::Hook {
            hook: Hook::CommitMsg { file },
        } => {
            let text =
                fs::read(&file).with_context(|| format!("could not read {}", file.display()))?;
            let text = String::from_utf8_lossy(&text);
            // `git commit --verbose` adds the whole change below this line, for reading only.
            let text = text
                .split("------------------------ >8 ------------------------")
                .next()
                .unwrap_or_default();
            message(&here, text, true)
        }
        Task::Hook {
            hook: Hook::PrePush { remote, url },
        } => pre_push(&here, &remote, &url),
        Task::Hook { hook: Hook::Agent } => {
            agent::run();
            Ok(true)
        }
    }
}

fn origin(repo: &Repo) -> Vec<String> {
    repo.remote_urls("origin", true)
}

/// Whether Git will leave this line out of the message, as it does with its own notes in the editor.
fn is_git_note(repo: &Repo, line: &str) -> bool {
    match repo
        .ask(&["config", "--get", "core.commentChar"])
        .as_deref()
    {
        None | Some("") => line.starts_with('#'),
        // Git picks a sign that no line of the message starts with.
        Some("auto") => line.starts_with(|c: char| "#;@!$%^&|:".contains(c)),
        Some(sign) => line.starts_with(sign),
    }
}

/// Checks a message about to be committed, or other loose text.
fn message(repo: &Repo, text: &str, commit: bool) -> Result<bool> {
    let personal = config::personal()?;
    let top = repo.top().ok();
    let project = top
        .as_deref()
        .map_or_else(|| Ok(config::Project::default()), config::project)?;
    let origins = origin(repo);
    let origin_refs: Vec<_> = origins.iter().map(String::as_str).collect();
    let policy = scan::policy(&personal, &project, &origin_refs);
    let mut report = scan::text(text, &policy, &personal)?;
    scan::text_emails(
        text,
        &personal,
        |line| commit && is_git_note(repo, line),
        &mut report,
    )?;
    let folder = top.as_deref().unwrap_or(Path::new("."));
    scan::text_secrets(folder, text, &mut report);
    report
        .findings
        .retain(|f| !project.allow.iter().any(|a| a.id == f.id));
    // Committing should stay quiet unless there is something to say. A push checks the same again,
    // and says when secrets could not be checked.
    if !commit || !report.findings.is_empty() {
        err!(
            "{}",
            report::write(
                &report,
                &Wording {
                    stopped: if commit {
                        "COMMIT STOPPED"
                    } else {
                        "TEXT HAS PROBLEMS"
                    },
                    subject: if commit {
                        "the commit message".into()
                    } else {
                        "the text".into()
                    },
                    fix: if commit { Fix::Message } else { Fix::Text },
                    list: None
                }
            )
        );
    }
    Ok(!report.blocks())
}

fn look_inside(files: &[PathBuf], list: bool) -> Result<bool> {
    let (looked, report) = scan::files(files, &config::personal()?)?;
    let wording = Wording {
        stopped: "FOUND",
        subject: report::count(looked, "file"),
        fix: Fix::Files,
        list: (!list).then_some("lastlook file --list <files>"),
    };
    err!("{}", report::write(&report, &wording));
    Ok(!report.blocks() && !report.incomplete)
}

fn check(repo: &Repo, all: bool, list: bool) -> Result<bool> {
    repo.top()?;
    if repo.unborn() {
        errln!(
            "Nothing to check: there are no commits on this branch yet. To check files before committing, use: lastlook file <files>"
        );
        return Ok(true);
    }
    let without = if all { vec![] } else { repo.remote_tips(None)? };
    let range = Range {
        from: vec!["HEAD".into()],
        without,
    };
    let urls = origin(repo);
    let url_refs: Vec<_> = urls.iter().map(String::as_str).collect();
    look(None, repo, &range, &url_refs, |commits| Wording {
        stopped: "FOUND",
        subject: report::commits(commits, if all { "" } else { "unpushed " }),
        fix: if all { Fix::Published } else { Fix::Commits },
        list: match (list, all) {
            (true, _) => None,
            (false, true) => Some("lastlook check --all --list"),
            (false, false) => Some("lastlook check --list"),
        },
    })
}

fn look(
    remote: Option<&str>,
    repo: &Repo,
    range: &Range,
    urls: &[&str],
    wording: impl FnOnce(usize) -> Wording,
) -> Result<bool> {
    let personal = config::personal()?;
    let project = config::project(&repo.top()?)?;
    let report = scan::Scan {
        repo,
        personal: &personal,
        project: &project,
        urls,
        remote,
        only_secrets: false,
    }
    .run(range)?;
    err!("{}", report::write(&report, &wording(report.commits)));
    Ok(!report.blocks())
}

fn pre_push(repo: &Repo, remote: &str, url: &str) -> Result<bool> {
    let input = std::io::read_to_string(std::io::stdin())?;
    let nothing = |sha: &str| sha.bytes().all(|b| b == b'0');
    let mut range = Range {
        from: vec![],
        without: repo.remote_tips(Some(remote))?,
    };
    for line in input.lines().filter(|l| !l.trim().is_empty()) {
        // Branch names cannot contain spaces, but the local side can be an expression that does.
        let mut parts = line.rsplitn(4, ' ');
        let (Some(theirs), Some(_), Some(ours)) = (parts.next(), parts.next(), parts.next()) else {
            bail!("git described the push in a way LastLook cannot read");
        };
        if nothing(ours) {
            continue;
        }
        if repo.has_commit(ours) {
            range.from.push(ours.into());
        }
        // Their latest commit may be one that was never fetched here.
        if !nothing(theirs) && repo.has_commit(theirs) {
            range.without.push(theirs.into());
        }
    }
    if range.from.is_empty() {
        return Ok(true);
    }
    let mut urls = repo.configured_remote_urls(remote, true);
    if urls.is_empty() {
        urls.push(remote.to_string());
    }
    if !urls.iter().any(|u| u == url) {
        urls.push(url.to_string());
    }
    let url_refs: Vec<_> = urls.iter().map(String::as_str).collect();
    look(Some(remote), repo, &range, &url_refs, |commits| Wording {
        stopped: "PUSH STOPPED",
        subject: report::commits(commits, "new "),
        fix: Fix::Commits,
        list: Some("lastlook check --list"),
    })
}

fn allow(repo: &Repo, id: &str, reason: &str) -> Result<bool> {
    if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("an id has 16 letters and numbers, as shown next to the finding");
    }
    if reason.trim().is_empty() {
        bail!("give a reason, so you know later why this was fine");
    }
    let path = repo.top()?.join(config::PROJECT_FILE);
    let mut text = if path.exists() {
        fs::read_to_string(&path)?
    } else {
        String::new()
    };
    if config::project(&repo.top()?)?
        .allow
        .iter()
        .any(|a| a.id == id)
    {
        outln!("Already allowed.");
        return Ok(true);
    }
    if !text.is_empty() {
        text.push_str(if text.ends_with('\n') { "\n" } else { "\n\n" });
    }
    let reason = toml::Value::String(reason.into());
    text.push_str(&format!("[[allow]]\nid = \"{id}\"\nreason = {reason}\n"));
    toml::from_str::<config::Project>(&text).context("could not add this to .lastlook.toml")?;
    fs::write(&path, text)?;
    outln!(
        "Allowed. This is saved in {}, which you can commit.",
        config::PROJECT_FILE
    );
    Ok(true)
}

fn setup(
    folders: &[PathBuf],
    accounts: Vec<String>,
    new_projects: bool,
    private_email: bool,
    yes: bool,
) -> Result<bool> {
    let mut found: Vec<_> = folders.iter().flat_map(|f| hooks::projects(f)).collect();
    found.dedup();
    if !yes {
        outln!(
            "LastLook would check pushes from {}:",
            report::count(found.len(), "project")
        );
        found.iter().for_each(|p| outln!("  {}", p.display()));
        if let Address::Personal(address) = email::of_computer() {
            outln!("\nGit publishes {address} in every commit you make.");
            outln!(
                "{}",
                if private_email {
                    "New commits would use your private GitHub address instead."
                } else {
                    "Add --private-email to use your private GitHub address instead."
                }
            );
        }
        outln!("\nNothing has changed. Run this again with --yes to go ahead.");
        return Ok(true);
    }
    let result = set_up(&found, accounts, new_projects, private_email);
    // Also when something went wrong, because the steps before it are in force.
    let shown = doctor::after_setup(folders);
    let done = result?;
    shown?;
    Ok(done)
}

/// Makes the changes. Returns false when some of them could not be made.
fn set_up(
    found: &[PathBuf],
    accounts: Vec<String>,
    new_projects: bool,
    private_email: bool,
) -> Result<bool> {
    let folder = config::folder()?;
    fs::create_dir_all(&folder)?;
    let settings = folder.join("config.toml");
    if settings.exists() {
        outln!("Kept your settings in {}", settings.display());
    } else {
        let email = Repo::at(".").ask(&["config", "--global", "user.email"]);
        let emails: Vec<_> = email
            .into_iter()
            .filter(|e| !e.ends_with("@users.noreply.github.com"))
            .collect();
        let list = |items: Vec<String>| toml::Value::from(items);
        fs::write(
            &settings,
            format!(
                "# Your own LastLook settings. Keep this file private.\n\n\
             # Accounts whose repos are yours. Elsewhere, AI credits only give a warning.\n\
             accounts = {}\n\n\
             # Addresses you would rather not publish. email can be \"warn\", \"block\" or \"off\".\n\
             emails = {}\nemail = \"warn\"\n\n\
             # \"forbid\" or \"allow\". A project's own .lastlook.toml always wins.\n\
             ai_credit = \"forbid\"\n",
                list(accounts.clone()),
                list(emails)
            ),
        )?;
        outln!("Wrote your settings to {}", settings.display());
        if accounts.is_empty() {
            outln!("No --account given, so AI credits will only give a warning.");
        }
    }
    let mut failed = false;
    if private_email && let old @ (Address::Personal(_) | Address::Missing) = email::of_computer() {
        match email::make_private() {
            Ok(address) => {
                outln!("New commits will use {address}. Older ones keep the address they have.");
                // Settings from an earlier setup may not know about the address yet.
                if let Address::Personal(old) = old
                    && !config::personal()?
                        .emails
                        .iter()
                        .any(|e| e.eq_ignore_ascii_case(&old))
                {
                    outln!(
                        "To be warned about {old}, add it to emails in {}",
                        settings.display()
                    );
                }
            }
            Err(e) => {
                failed = true;
                outln!("Your email address was not changed: {e:#}");
            }
        }
    }
    for project in found {
        match hooks::install(&Repo::at(project)) {
            Ok(()) => outln!("  added    {}", project.display()),
            Err(e) => {
                failed = true;
                outln!("  skipped  {}: {e:#}", project.display());
            }
        }
    }
    if new_projects {
        match hooks::install_template(&folder) {
            Ok(()) => outln!("New projects will be checked too."),
            Err(e) => {
                failed = true;
                outln!("{e:#}");
            }
        }
    }
    Ok(!failed)
}
