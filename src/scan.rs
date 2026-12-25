//! Runs the checks over a range of commits.

use crate::{
    config::{self, Credit, Level, Personal, Project},
    credit,
    email::{self, Listed},
    files::{self, Weight},
    git::{Change, Commit, Range, Repo},
    names::Names,
    paths::{Hit, Matcher},
    pdfs, photos, private, secrets,
};
use anyhow::Result;
use std::{collections::HashSet, fs, path::PathBuf};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Credit,
    Path,
    Name,
    File,
    Email,
    Secret,
    Photo,
    Document,
    Pdf,
}

pub struct Finding {
    pub kind: Kind,
    pub blocks: bool,
    /// Empty for text that is not a commit.
    pub commit: String,
    pub place: String,
    pub what: String,
    /// Stays the same when a commit is rewritten, except for credits, which belong to one commit.
    pub id: String,
}

#[derive(Default)]
pub struct Report {
    pub commits: usize,
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
    pub unchecked: Vec<String>,
    pub checked: Vec<&'static str>,
    /// Something that was asked for could not be checked.
    pub incomplete: bool,
}

impl Report {
    pub fn blocks(&self) -> bool {
        self.findings.iter().any(|f| f.blocks)
    }
}

/// How this project wants AI help to be handled, and whether breaking that stops a push.
pub struct Policy {
    pub credit: Credit,
    pub strict: bool,
}

/// A project's own rule always wins. Without one, someone else's repo only gets warnings.
pub fn policy(personal: &Personal, project: &Project, url: Option<&str>) -> Policy {
    match project.ai_credit {
        Some(credit) => Policy {
            credit,
            strict: true,
        },
        None => Policy {
            credit: personal.ai_credit,
            strict: url.is_none_or(|url| {
                account(url)
                    .is_some_and(|a| personal.accounts.iter().any(|m| m.eq_ignore_ascii_case(a)))
            }),
        },
    }
}

/// The account in a remote address such as `https://github.com/account/repo`.
fn account(url: &str) -> Option<&str> {
    let path = match url.split_once("://") {
        Some((_, rest)) => rest.split_once('/')?.1,
        None => url.split_once(':')?.1,
    };
    path.split_once('/')
        .map(|(account, _)| account)
        .filter(|a| !a.is_empty())
}

fn id(parts: &[&[u8]]) -> String {
    // FNV-1a. Only has to tell findings apart, not keep anything secret.
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in parts.iter().flat_map(|p| p.iter().chain(&[0])) {
        hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

pub struct Scan<'a> {
    pub repo: &'a Repo,
    pub personal: &'a Personal,
    pub project: &'a Project,
    pub url: Option<&'a str>,
    /// The remote being pushed to. `None` when nothing is being pushed.
    pub remote: Option<&'a str>,
    pub only_secrets: bool,
}

impl Scan<'_> {
    pub fn run(&self, range: &Range) -> Result<Report> {
        let commits = self.repo.commits(range)?;
        let mut report = Report {
            commits: commits.len(),
            ..Report::default()
        };
        if self.only_secrets {
            report
                .unchecked
                .push("anything but secrets, and files that are not plain text".into());
        } else {
            report
                .checked
                .extend(["AI credit", "file paths", "file names", "email"]);
        }
        if !commits.is_empty() {
            let top = self.repo.top()?;
            let shas: Vec<_> = commits.iter().map(|c| c.sha.as_str()).collect();
            // gitleaks is the slowest part, so it runs alongside the rest.
            std::thread::scope(|scope| {
                let leaks = scope.spawn(|| secrets::find(&top, &shas));
                if !self.only_secrets {
                    self.messages(&commits, range, &mut report)?;
                    self.lines(range, &mut report)?;
                }
                let leaks = leaks
                    .join()
                    .unwrap_or_else(|_| Err("the check crashed".into()));
                add_secrets(leaks, &mut report);
                anyhow::Ok(())
            })?;
        }
        if !self.only_secrets {
            self.tags(range, &mut report)?;
        }
        let allowed: HashSet<_> = self.project.allow.iter().map(|a| a.id.as_str()).collect();
        report.findings.retain(|f| !allowed.contains(f.id.as_str()));
        Ok(report)
    }

    fn tags(&self, range: &Range, report: &mut Report) -> Result<()> {
        for sha in &range.from {
            let Some((name, tagger, message)) = self.repo.tag(sha) else {
                continue;
            };
            let policy = policy(self.personal, self.project, self.url);
            let found = text(&message, &policy, self.personal)?.findings;
            report.findings.extend(found.into_iter().map(|f| Finding {
                place: format!("in tag {name}, {}", f.place),
                id: id(&[
                    b"tag",
                    name.as_bytes(),
                    f.what.as_bytes(),
                    f.place.as_bytes(),
                ]),
                ..f
            }));
            let mine = self.personal.emails.iter();
            if self.personal.email != Level::Off
                && mine
                    .map(|m| m.to_lowercase())
                    .any(|m| tagger.to_lowercase().contains(&format!("<{m}>")))
            {
                report.findings.push(Finding {
                    kind: Kind::Email,

                    blocks: self.personal.email == Level::Block,
                    commit: String::new(),
                    place: format!("in tag {name}"),
                    what: "Your personal email".into(),
                    id: id(&[b"email", name.as_bytes()]),
                });
            }
        }
        Ok(())
    }

    fn messages(&self, commits: &[Commit], range: &Range, report: &mut Report) -> Result<()> {
        let policy = policy(self.personal, self.project, self.url);
        let paths = Matcher::new(&config::usernames(self.personal))?;
        let mut credited = false;
        for commit in commits {
            let people = [&commit.author, &commit.committer];
            let tool = people
                .iter()
                .find_map(|(name, email)| {
                    credit::identity(name, email).map(|t| (t, "as the author"))
                })
                .or_else(|| {
                    commit
                        .message
                        .lines()
                        .find_map(credit::in_line)
                        .map(|t| (t, "in the message"))
                });
            credited |= tool.is_some();
            if let (Some((tool, place)), Credit::Forbid) = (tool, policy.credit) {
                report.findings.push(Finding {
                    kind: Kind::Credit,
                    blocks: policy.strict,
                    commit: commit.sha.clone(),
                    place: place.into(),
                    what: format!("{tool} is credited"),
                    id: id(&[b"credit", commit.sha.as_bytes()]),
                });
            }
            for line in commit.message.lines() {
                add_path(
                    &paths,
                    &commit.sha,
                    "in the message",
                    "",
                    line.as_bytes(),
                    report,
                );
            }
            let mine = |email: &str| {
                self.personal
                    .emails
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(email))
            };
            if self.personal.email != Level::Off && people.iter().any(|(_, email)| mine(email)) {
                report.findings.push(Finding {
                    kind: Kind::Email,
                    blocks: self.personal.email == Level::Block,
                    commit: commit.sha.clone(),
                    place: String::new(),
                    what: "Your personal email".into(),
                    id: id(&[b"email", commit.sha.as_bytes()]),
                });
            }
        }
        if policy.credit == Credit::Require && !credited {
            report.notes.push(
                "This project asks for AI help to be credited, and none of these commits has a credit. \
                 If you used AI, add one."
                    .into(),
            );
        }
        self.soften_already_shared(range, report)
    }

    /// Commits that are already on another remote, such as a fork's original, are not yours to fix.
    fn soften_already_shared(&self, range: &Range, report: &mut Report) -> Result<()> {
        let about_commit = |f: &Finding| f.blocks && matches!(f.kind, Kind::Credit | Kind::Email);
        let Some(remote) = self
            .remote
            .filter(|_| report.findings.iter().any(about_commit))
        else {
            return Ok(());
        };
        let mut wider = range.clone();
        wider.without.extend(self.repo.other_remote_tips(remote)?);
        let unshared = self.repo.shas(&wider)?;
        for finding in report.findings.iter_mut().filter(|f| about_commit(f)) {
            finding.blocks = unshared.contains(&finding.commit);
        }
        Ok(())
    }

    fn lines(&self, range: &Range, report: &mut Report) -> Result<()> {
        let paths = Matcher::new(&config::usernames(self.personal))?;
        let emails = Listed::new(self.personal)?;
        let mut named = Named::new(self.personal)?;
        let mut opaque = vec![];
        self.repo.changes(range, |change| match change {
            Change::Named { commit, file } => named.add(commit, file, file, report),
            // Some PDFs have only plain characters, so Git shows them line by line. Read them whole.
            Change::Added {
                commit, file, blob, ..
            } if file.to_lowercase().ends_with(".pdf") => {
                if !opaque
                    .last()
                    .is_some_and(|(c, f, _)| c == commit && f == file)
                {
                    opaque.push((commit.to_string(), file.to_string(), blob.to_string()));
                }
            }
            Change::Added {
                commit,
                file,
                line,
                text,
                ..
            } => {
                let place = format!("{file} line {line}");
                add_path(&paths, commit, &place, file, text, report);
                add_email(&emails, commit, &place, file, text, report);
            }
            Change::Opaque { commit, file, blob } => {
                opaque.push((commit.to_string(), file.to_string(), blob.to_string()));
            }
        })?;
        let blobs: Vec<_> = opaque.iter().map(|(_, _, blob)| blob.as_str()).collect();
        let (mut binary, mut large, mut text, mut inside) = (0, 0, 0, 0);
        self.repo.blobs(&blobs, |index, content| {
            let (commit, file, _) = &opaque[index];
            let Some(content) = content else {
                large += 1;
                return;
            };
            if let Some(readable) = decode(content) {
                text += 1;
                for (number, line) in (1..).zip(readable.lines()) {
                    let place = format!("{file} line {number}");
                    add_path(&paths, commit, &place, file, line.as_bytes(), report);
                    add_email(&emails, commit, &place, file, line.as_bytes(), report);
                }
            } else {
                match add_hidden(&paths, &emails, commit, file, content, report) {
                    Look::Inside => inside += 1,
                    Look::Failed => {}
                    Look::Outside => binary += 1,
                }
            }
        })?;
        if inside > 0 {
            report.checked.push("photos, PDFs and Office files");
        }
        for (n, what, how) in [
            (binary, "binary file", "searched for your username only"),
            (large, "very large file", "over 10 MB, skipped"),
            (
                text,
                "UTF-16 or marked-as-binary text file",
                "not checked for secrets",
            ),
        ] {
            if n > 0 {
                report
                    .unchecked
                    .push(format!("{} ({how})", crate::report::count(n, what)));
            }
        }
        Ok(())
    }
}

fn add_secrets(leaks: Result<Vec<secrets::Leak>, String>, report: &mut Report) {
    match leaks {
        Ok(leaks) => {
            report.checked.push("secrets");
            // One line can hold several, and one entry for the line is enough.
            let mut seen = HashSet::new();
            for leak in leaks {
                let line = leak.start_line.to_string();
                let id = id(&[
                    b"secret",
                    leak.rule.as_bytes(),
                    leak.file.as_bytes(),
                    line.as_bytes(),
                ]);
                if seen.insert((id.clone(), leak.commit.clone())) {
                    report.findings.push(Finding {
                        kind: Kind::Secret,
                        blocks: true,
                        id,
                        place: format!("{} line {line}", leak.file),
                        what: format!("Possible secret ({})", leak.rule),
                        commit: leak.commit,
                    });
                }
            }
        }
        Err(reason) => report.unchecked.push(format!("secrets ({reason})")),
    }
}

fn add_path(
    paths: &Matcher,
    commit: &str,
    place: &str,
    file: &str,
    text: &[u8],
    report: &mut Report,
) {
    if let Some(hit) = paths.find(text) {
        let id = id(&[b"path", file.as_bytes(), text.trim_ascii()]);
        report.findings.push(path(hit, commit, place, id));
    }
}

fn path(hit: Hit, commit: &str, place: &str, id: String) -> Finding {
    Finding {
        kind: Kind::Path,
        blocks: hit == Hit::Sure,
        commit: commit.into(),
        place: place.into(),
        what: match hit {
            Hit::Sure => "Your username in a path".into(),
            Hit::Unsure => "Maybe your username in a path".into(),
        },
        id,
    }
}

fn add_email(
    emails: &Listed,
    commit: &str,
    place: &str,
    file: &str,
    text: &[u8],
    report: &mut Report,
) {
    if emails.find_in_line(file, text) {
        let id = id(&[b"email", file.as_bytes(), text.trim_ascii()]);
        report.findings.push(email(emails, commit, place, id));
    }
}

fn email(emails: &Listed, commit: &str, place: &str, id: String) -> Finding {
    Finding {
        kind: Kind::Email,
        blocks: emails.weight == Weight::Stops,
        commit: commit.into(),
        place: place.into(),
        what: email::FOUND.into(),
        id,
    }
}

/// Checks the names of files and folders, and mentions each only once.
pub(crate) struct Named {
    names: Names,
    seen: HashSet<(&'static str, String)>,
}

impl Named {
    pub(crate) fn new(personal: &Personal) -> Result<Self> {
        Ok(Self {
            names: Names::new(&config::usernames(personal))?,
            seen: HashSet::new(),
        })
    }

    /// `file` is the name that others will see, and `whole` also says where the file is kept.
    pub(crate) fn add(&mut self, commit: &str, file: &str, whole: &str, report: &mut Report) {
        let name = self.names.find(file).map(|place| {
            let what = if place == file {
                "Your username in a file name"
            } else {
                "Your username in a folder name"
            };
            (Kind::Name, "name", what, place)
        });
        let private = private::find(whole).map(|(what, place)| (Kind::File, "file", what, place));
        for (kind, mark, what, place) in name.into_iter().chain(private) {
            if self.seen.insert((what, place.into())) {
                report.findings.push(Finding {
                    kind,
                    // Many usernames are also ordinary words, and some projects share these files on
                    // purpose, so a name on its own proves little.
                    blocks: false,
                    commit: commit.into(),
                    place: place.into(),
                    what: what.into(),
                    id: id(&[mark.as_bytes(), place.as_bytes()]),
                });
            }
        }
    }
}

/// Reads text that Git treats as binary, such as the UTF-16 files that Windows PowerShell writes.
pub fn decode(content: &[u8]) -> Option<String> {
    let utf16 = |bytes: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<_> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| unit(*pair))
            .collect();
        String::from_utf16_lossy(&units)
    };
    match content {
        _ if pdfs::is_pdf(content) => None,
        [0xff, 0xfe, rest @ ..] => Some(utf16(rest, u16::from_le_bytes)),
        [0xfe, 0xff, rest @ ..] => Some(utf16(rest, u16::from_be_bytes)),
        _ if !content.contains(&0) => Some(String::from_utf8_lossy(content).into_owned()),
        _ => None,
    }
}

enum Look {
    Inside,
    Failed,
    /// Not a kind of file LastLook understands, so it was only searched as it is.
    Outside,
}

/// Looks inside photos and documents, and searches everything else for the username.
fn add_hidden(
    paths: &Matcher,
    emails: &Listed,
    commit: &str,
    file: &str,
    content: &[u8],
    report: &mut Report,
) -> Look {
    let Some((found, problem)) = files::inspect(content, paths, emails) else {
        add_binary(paths, commit, file, content, report);
        add_email_in_binary(emails, commit, file, content, report);
        return Look::Outside;
    };
    if let Some(reason) = &problem {
        report.unchecked.push(format!("{file} ({reason:#})"));
        if found.is_empty() {
            return Look::Failed;
        }
    }
    let kind = if photos::is_photo(content) {
        Kind::Photo
    } else if pdfs::is_pdf(content) {
        Kind::Pdf
    } else {
        Kind::Document
    };
    if kind == Kind::Photo {
        add_binary(paths, commit, file, content, report);
        add_email_in_binary(emails, commit, file, content, report);
    }
    report
        .findings
        .extend(found.into_iter().map(|hidden| Finding {
            kind: if hidden.what == email::FOUND {
                Kind::Email
            } else {
                kind
            },
            blocks: hidden.weight == Weight::Stops,
            commit: commit.into(),
            place: file.into(),
            what: hidden.what.into(),
            id: id(&[b"inside", file.as_bytes(), hidden.what.as_bytes()]),
        }));
    Look::Inside
}

/// Checks files that are not in Git, and everything in any folders given.
pub fn files(given: &[PathBuf], personal: &Personal) -> Result<(usize, Report)> {
    const MOST: u64 = 200 * 1024 * 1024;
    let paths = Matcher::new(&config::usernames(personal))?;
    let mut report = Report {
        checked: vec![
            "file paths",
            "file names",
            "email",
            "photos, PDFs and Office files",
        ],
        ..Report::default()
    };
    let mut left: Vec<_> = given
        .iter()
        .rev()
        .map(|file| {
            // Where a file is kept is not sent with it, only its own name.
            let name = file.file_name().unwrap_or_default().to_string_lossy();
            (file.clone(), name.into_owned(), true)
        })
        .collect();
    let (mut looked, mut others) = (0, 0);
    let emails = Listed::new(personal)?;
    let mut names = Named::new(personal)?;
    while let Some((file, sent, named)) = left.pop() {
        let name = file.display().to_string();
        let size = match fs::metadata(&file) {
            Ok(about) if about.is_dir() => {
                match fs::read_dir(&file) {
                    // Links are skipped, because they can lead back to where they started.
                    Ok(list) => left.extend(
                        list.flatten()
                            .filter(|e| e.file_type().is_ok_and(|t| !t.is_symlink()))
                            .map(|e| {
                                let own = e.file_name();
                                let sent = format!("{sent}/{}", own.to_string_lossy());
                                (e.path(), sent, false)
                            }),
                    ),
                    Err(error) => report.unchecked.push(format!("{name} ({error})")),
                }
                continue;
            }
            Ok(about) => about.len(),
            Err(error) => {
                report.unchecked.push(format!("{name} ({error})"));
                continue;
            }
        };
        names.add("", &sent, &name.replace('\\', "/"), &mut report);
        if size > MOST {
            report.unchecked.push(format!("{name} (over 200 MB)"));
            continue;
        }
        let content = match fs::read(&file) {
            Ok(content) => content,
            Err(error) => {
                report.unchecked.push(format!("{name} ({error})"));
                continue;
            }
        };
        if let Some(text) = decode(&content) {
            looked += 1;
            for (number, line) in (1..).zip(text.lines()) {
                let place = format!("{name} line {number}");
                let line = line.as_bytes();
                add_path(&paths, "", &place, "", line, &mut report);
                add_email(&emails, "", &place, &name, line, &mut report);
            }
            continue;
        }
        match add_hidden(&paths, &emails, "", &name, &content, &mut report) {
            Look::Inside => looked += 1,
            Look::Failed => {}
            Look::Outside if named => {
                report.unchecked.push(format!(
                    "{name} (LastLook cannot look inside this kind of file yet)"
                ));
            }
            Look::Outside => others += 1,
        }
    }
    report.incomplete = !report.unchecked.is_empty();
    if others > 0 {
        report.unchecked.push(
            crate::report::count(others, "other file") + " (not a photo, PDF, Office file or text)",
        );
    }
    // There is nowhere to save an exception for a file outside a project.
    report.findings.iter_mut().for_each(|f| f.id.clear());
    Ok((looked, report))
}

/// Programs and debug files often contain the folder they were built in, as plain text or UTF-16.
fn add_binary(paths: &Matcher, commit: &str, file: &str, content: &[u8], report: &mut Report) {
    let narrow = || {
        content
            .iter()
            .copied()
            .filter(|b| *b != 0)
            .collect::<Vec<_>>()
    };
    let found = paths
        .find_in_binary(content)
        .or_else(|| paths.find_in_binary(&narrow()));
    if let Some(hit) = found {
        // The whole file is not a useful fingerprint, because every rebuild changes it.
        let id = id(&[b"path", file.as_bytes()]);
        let place = format!("inside {file}");
        report.findings.push(path(hit, commit, &place, id));
    }
}

fn add_email_in_binary(
    emails: &Listed,
    commit: &str,
    file: &str,
    content: &[u8],
    report: &mut Report,
) {
    if emails.find_in_binary(content) {
        let id = id(&[b"email", file.as_bytes()]);
        let place = format!("inside {file}");
        report.findings.push(email(emails, commit, &place, id));
    }
}

/// Checks loose text, such as a pull request description or a message about to be committed.
pub fn text(text: &str, policy: &Policy, personal: &Personal) -> Result<Report> {
    let paths = Matcher::new(&config::usernames(personal))?;
    let mut report = Report {
        checked: vec!["AI credit", "file paths"],
        ..Report::default()
    };
    for (number, line) in (1..).zip(text.lines()) {
        let place = format!("line {number}");
        if let (Some(tool), Credit::Forbid) = (credit::in_line(line), policy.credit) {
            report.findings.push(Finding {
                kind: Kind::Credit,
                blocks: policy.strict,
                commit: String::new(),
                place: place.clone(),
                what: format!("{tool} is credited"),
                id: String::new(),
            });
        }
        add_path(&paths, "", &place, "", line.as_bytes(), &mut report);
    }
    Ok(report)
}

/// Checks file content without AI credit, matching `Scan::lines` on a normal push.
pub(crate) fn file_text(text: &str, personal: &Personal) -> Result<Report> {
    let paths = Matcher::new(&config::usernames(personal))?;
    let mut report = Report {
        checked: vec!["file paths"],
        ..Report::default()
    };
    for (number, line) in (1..).zip(text.lines()) {
        let place = format!("line {number}");
        add_path(&paths, "", &place, "", line.as_bytes(), &mut report);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::account;

    #[test]
    fn reads_the_account_from_remote_addresses() {
        for url in [
            "https://github.com/sam/repo.git",
            "https://token@github.com/sam/repo",
            "git@github.com:sam/repo.git",
            "ssh://git@github.com:22/sam/repo.git",
        ] {
            assert_eq!(account(url), Some("sam"), "{url}");
        }
        assert_eq!(account("C:/code/repo"), None);
        assert_eq!(account("../repo"), None);
    }
}
