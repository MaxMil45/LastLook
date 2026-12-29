//! Turns a report into words. Never says "safe", and never repeats what was found.

use crate::scan::{Finding, Kind, Report};
use std::{
    collections::HashSet,
    fmt::{self, Write as _},
    io::{self, Write as _},
    sync::atomic::{AtomicBool, Ordering},
};

static STDOUT_CLOSED: AtomicBool = AtomicBool::new(false);
static STDERR_CLOSED: AtomicBool = AtomicBool::new(false);

/// Prints to stdout without panicking if the consumer closes the pipe early (e.g. `| head`).
pub fn write_out(args: fmt::Arguments<'_>, newline: bool) {
    if STDOUT_CLOSED.load(Ordering::Relaxed) {
        return;
    }
    let mut out = io::stdout().lock();
    let res = if newline {
        writeln!(out, "{args}")
    } else {
        write!(out, "{args}")
    };
    if res.is_err() {
        STDOUT_CLOSED.store(true, Ordering::Relaxed);
    }
}

/// Prints to stderr without panicking if the consumer closes the pipe early.
pub fn write_err(args: fmt::Arguments<'_>, newline: bool) {
    if STDERR_CLOSED.load(Ordering::Relaxed) {
        return;
    }
    let mut err = io::stderr().lock();
    let res = if newline {
        writeln!(err, "{args}")
    } else {
        write!(err, "{args}")
    };
    if res.is_err() {
        STDERR_CLOSED.store(true, Ordering::Relaxed);
    }
}

/// Up to this many problems of one kind are all shown. With more, only the first few are.
const MANY: usize = 10;
const FEW: usize = 3;

/// File names and Git's messages can contain control characters that would confuse a terminal.
pub fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

pub fn count(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

fn row(out: &mut String, finding: &Finding) {
    let commit = finding
        .commit
        .get(..8)
        .map(|c| format!("commit {c}  "))
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "  {:<32} {commit}{}",
        clean(&finding.what),
        clean(&finding.place)
    );
    if !finding.id.is_empty() {
        let _ = writeln!(out, "  {:<32} id {}", "", finding.id);
    }
}

/// The same problem again and again is one entry, so it cannot bury the others. Secrets are always
/// shown one by one, because each needs its own action.
fn rows(out: &mut String, findings: &[&Finding], list: Option<&str>) {
    let mut kinds: Vec<&str> = vec![];
    for finding in findings {
        if !kinds.contains(&finding.what.as_str()) {
            kinds.push(&finding.what);
        }
    }
    let mut folded = false;
    for kind in kinds {
        let same: Vec<_> = findings.iter().filter(|f| f.what == kind).collect();
        if list.is_none() || same.len() <= MANY || same[0].kind == Kind::Secret {
            same.iter().for_each(|f| row(out, f));
            continue;
        }
        folded = true;
        same.iter().take(FEW).for_each(|f| row(out, f));
        let files: HashSet<_> = same
            .iter()
            .map(|f| {
                f.place
                    .rsplit_once(" line ")
                    .map_or(&*f.place, |(file, _)| file)
            })
            .collect();
        let _ = writeln!(
            out,
            "  ... and {} more like this, {} in {}",
            same.len() - FEW,
            same.len(),
            count(files.len(), "place")
        );
    }
    if let Some(command) = list.filter(|_| folded) {
        let _ = writeln!(out, "\n  To see every one: {command}");
    }
}

/// What the text is, which decides how to fix it.
#[derive(Clone, Copy, PartialEq)]
pub enum Fix {
    /// Commits and tags that are not published yet.
    Commits,
    /// Already public, so amending is the wrong advice.
    Published,
    /// A message that is about to be committed.
    Message,
    /// Loose text, such as a pull request description.
    Text,
    Files,
}

pub struct Wording {
    /// Printed when something stops, such as "PUSH STOPPED".
    pub stopped: &'static str,
    /// Such as "3 new commits".
    pub subject: String,
    pub fix: Fix,
    /// The command that shows everything. `None` when this already does.
    pub list: Option<&'static str>,
}

pub fn commits(n: usize, kind: &str) -> String {
    count(n, &format!("{kind}commit"))
}

pub fn write(report: &Report, wording: &Wording) -> String {
    let mut out = String::new();
    let (emails, others): (Vec<_>, Vec<_>) = report
        .findings
        .iter()
        // An address inside a file has a place. The one Git puts in the commit itself does not.
        .partition(|f| f.kind == Kind::Email && !f.blocks && f.place.is_empty());
    let (mut stops, warnings): (Vec<_>, Vec<_>) = others.into_iter().partition(|f| f.blocks);
    // The most urgent come first.
    stops.sort_by_key(|f| f.kind != Kind::Secret);

    if report.incomplete && stops.is_empty() && warnings.is_empty() {
        let _ = writeln!(
            out,
            "LastLook COULD NOT CHECK EVERYTHING. It looked inside {}.",
            wording.subject
        );
    } else if stops.is_empty() && warnings.is_empty() && emails.is_empty() {
        let _ = writeln!(out, "LastLook found nothing in {}.", wording.subject);
    } else if stops.is_empty() {
        let _ = writeln!(out, "LastLook has warnings about {}.\n", wording.subject);
    } else {
        let problems = count(stops.len(), "problem");
        let _ = writeln!(
            out,
            "{}: {problems} in {}\n",
            wording.stopped, wording.subject
        );
        rows(&mut out, &stops, wording.list);
    }
    if !warnings.is_empty() {
        let _ = writeln!(out, "{}Warnings:", if stops.is_empty() { "" } else { "\n" });
        rows(&mut out, &warnings, wording.list);
    }
    if !emails.is_empty() {
        let use_ = if emails.len() == 1 { "uses" } else { "use" };
        let gap = if stops.is_empty() && warnings.is_empty() {
            ""
        } else {
            "\n"
        };
        let _ = writeln!(
            out,
            "{gap}  {} {use_} your personal email.",
            commits(emails.len(), "")
        );
        let _ = writeln!(
            out,
            "  For a private address in new commits: lastlook setup <folder> --private-email --yes, or set email = \"off\" in config.toml."
        );
    }
    for note in &report.notes {
        let _ = writeln!(out, "\nNote: {note}");
    }
    let has = |kind| stops.iter().chain(&warnings).any(|f| f.kind == kind);
    help(&mut out, report, wording, &has);

    let _ = writeln!(out, "\nChecked: {}.", report.checked.join(", "));
    if !report.unchecked.is_empty() {
        let _ = writeln!(out, "NOT checked: {}.", clean(&report.unchecked.join("; ")));
    }
    out
}

fn help(out: &mut String, report: &Report, wording: &Wording, has: &dyn Fn(Kind) -> bool) {
    let mut tips = vec![];
    if has(Kind::Credit) {
        tips.push("Credit: remove it from the message, unless this project asks for AI help to be credited.");
    }
    if has(Kind::Path) {
        tips.push("Path: use an example name instead, such as C:\\Users\\you.");
    }
    if has(Kind::Name) {
        tips.push("Name: rename the file or folder, or leave it out.");
    }
    if has(Kind::File) {
        tips.push(
            "File: take it out and add it to .gitignore. If it held a key or a sign-in, replace that where it was issued.",
        );
    }
    if has(Kind::Email) {
        tips.push(
            "Email: use an address you do not mind sharing, or you@example.com in an example.",
        );
    }
    if has(Kind::Secret) {
        tips.push(
            "Secret: take it out. If it was ever shared, also replace it where it was issued.",
        );
    }
    if has(Kind::Photo) {
        tips.push("Photo: lastlook clean <photo> makes a copy without these details.");
    }
    if has(Kind::Document) {
        tips.push(
            "Document: in Office, accept or reject the changes, then use File > Info > Inspect Document.",
        );
    }
    if has(Kind::Pdf) {
        tips.push(
            "PDF: remove this in the program the PDF came from, then export it again. A black box over text does not remove it.",
        );
    }
    if tips.is_empty() {
        return;
    }
    let _ = writeln!(out, "\nTo fix:");
    tips.iter().for_each(|tip| {
        let _ = writeln!(out, "  {tip}");
    });
    let found = |start: &str| report.findings.iter().any(|f| f.place.starts_with(start));
    let mut advice = vec![];
    match wording.fix {
        Fix::Commits => {
            if report.commits > 0 {
                advice.push(
                    "Change the commit itself (git commit --amend for the latest, git rebase -i for older ones).\n  \
                     A new commit on top is not enough: the old one would still be published.",
                );
            }
            if found("in the message") {
                advice.push(
                    "In a message: git commit --amend rewords the latest commit, and \"reword\" in git rebase -i an older one.",
                );
            }
            if found("in tag ") {
                advice.push("In a tag: make it again with another message (git tag -f -a <name>).");
            }
        }
        Fix::Published => advice.push(
            "Anything already published can only be removed by rewriting history, which affects everyone \
             using the repo.",
        ),
        Fix::Message if report.blocks() => {
            advice.push("Nothing was committed. Change the message, then commit again.");
        }
        Fix::Message | Fix::Text | Fix::Files => {}
    }
    for line in advice {
        let _ = writeln!(out, "  {line}");
    }
    let can_allow = match wording.fix {
        Fix::Files => false,
        _ => report.findings.iter().any(|f| !f.id.is_empty()),
    };
    if can_allow {
        let _ = writeln!(
            out,
            "  False alarm? lastlook allow <id> --reason \"why it is fine\""
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeats_are_folded_but_secrets_never_are() {
        let finding = |kind, what: &str| Finding {
            kind,
            blocks: true,
            commit: String::new(),
            place: String::new(),
            what: what.into(),
            id: String::new(),
        };
        let mut findings: Vec<_> = (0..12).map(|_| finding(Kind::Path, "Path")).collect();
        findings.extend((0..12).map(|_| finding(Kind::Secret, "Possible secret")));
        let report = Report {
            findings,
            ..Report::default()
        };
        let mut wording = Wording {
            stopped: "FOUND",
            subject: "a test".into(),
            fix: Fix::Published,
            list: Some("lastlook check --list"),
        };
        let text = write(&report, &wording);
        assert!(text.contains("24 problems"), "{text}");
        assert!(text.contains("... and 9 more like this, 12 in 1 place\n"));
        assert!(text.contains("To see every one: lastlook check --list"));
        assert_eq!(text.matches("  Possible secret").count(), 12);
        assert!(text.find("Possible secret") < text.find("  Path "));
        wording.list = None;
        let text = write(&report, &wording);
        assert_eq!(text.matches("  Path ").count(), 12);
        assert!(!text.contains("more like this"));
    }
}
