//! Turns a report into words. Never says "safe", and never repeats what was found.

use crate::scan::{Finding, Kind, Report};
use std::fmt::Write;

const SHOWN: usize = 20;

/// File names and Git's messages can contain control characters that would confuse a terminal.
fn clean(text: &str) -> String {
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
        "  {:<30} {commit}{}",
        clean(&finding.what),
        clean(&finding.place)
    );
    if !finding.id.is_empty() {
        let _ = writeln!(out, "  {:<30} id {}", "", finding.id);
    }
}

fn rows(out: &mut String, findings: &[&Finding]) {
    findings.iter().take(SHOWN).for_each(|f| row(out, f));
    if findings.len() > SHOWN {
        let _ = writeln!(out, "  ... and {} more", findings.len() - SHOWN);
    }
}

pub struct Wording {
    /// Printed when something stops, such as "PUSH STOPPED".
    pub stopped: &'static str,
    /// Such as "3 new commits".
    pub subject: String,
    /// False when the commits are already published, so amending is the wrong advice.
    pub can_amend: bool,
}

pub fn commits(n: usize, kind: &str) -> String {
    count(n, &format!("{kind}commit"))
}

pub fn write(report: &Report, wording: &Wording) -> String {
    let mut out = String::new();
    let (emails, others): (Vec<_>, Vec<_>) = report
        .findings
        .iter()
        .partition(|f| f.kind == Kind::Email && !f.blocks && !f.commit.is_empty());
    let (mut stops, warnings): (Vec<_>, Vec<_>) = others.into_iter().partition(|f| f.blocks);
    // Only the first ones are shown, and a secret must never be among the rest.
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
        rows(&mut out, &stops);
    }
    if !warnings.is_empty() {
        let _ = writeln!(out, "{}Warnings:", if stops.is_empty() { "" } else { "\n" });
        rows(&mut out, &warnings);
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
    if report.commits > 0 {
        let advice = if wording.can_amend {
            "Change the commit itself (git commit --amend for the latest, git rebase -i for older ones).\n  \
             A new commit on top is not enough: the old one would still be published."
        } else {
            "Anything already published can only be removed by rewriting history, which affects everyone \
             using the repo."
        };
        let _ = writeln!(out, "  {advice}");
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
    fn a_secret_is_shown_even_after_many_other_problems() {
        let finding = |kind, what: &str| Finding {
            kind,
            blocks: true,
            commit: String::new(),
            place: String::new(),
            what: what.into(),
            id: String::new(),
        };
        let mut findings: Vec<_> = (0..=SHOWN).map(|_| finding(Kind::Path, "Path")).collect();
        findings.push(finding(Kind::Secret, "Possible secret"));
        let report = Report {
            findings,
            ..Report::default()
        };
        let wording = Wording {
            stopped: "FOUND",
            subject: "a test".into(),
            can_amend: false,
        };
        let text = write(&report, &wording);
        assert!(text.contains("Possible secret") && text.contains("... and 2 more"));
    }
}
