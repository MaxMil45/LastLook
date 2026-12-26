//! The address Git puts in every commit, which anyone can read once it is published.

use crate::{
    config::{self, Level, Personal},
    files::Weight,
    git::Repo,
};
use anyhow::{Context, Result, bail};
use regex::bytes::Regex;
use std::process::{Command, Stdio};

const PRIVATE: &str = "@users.noreply.github.com";

#[derive(Debug, PartialEq)]
pub enum Address {
    Private,
    Personal(String),
    Missing,
}

fn sort(address: Option<String>) -> Address {
    match address.filter(|a| !a.trim().is_empty()) {
        None => Address::Missing,
        Some(a) if a.to_lowercase().ends_with(PRIVATE) => Address::Private,
        Some(a) => Address::Personal(a),
    }
}

/// What Git uses when a project does not say otherwise.
pub fn of_computer() -> Address {
    sort(Repo::at(".").ask(&["config", "--global", "user.email"]))
}

/// What one project uses instead, if you listed that address as personal. Any other address, such as
/// one from work, was probably chosen on purpose.
pub fn of_project(repo: &Repo) -> Address {
    let own = sort(repo.ask(&["config", "--local", "user.email"]));
    if let Address::Personal(address) = &own {
        let listed = config::personal().is_ok_and(|personal| {
            personal
                .emails
                .iter()
                .any(|e| e.eq_ignore_ascii_case(address))
        });
        if !listed {
            return Address::Missing;
        }
    }
    own
}

pub const FOUND: &str = "Your personal email";

/// Files where an address is there on purpose, or was put there by a tool.
fn belongs_in(file: &str) -> bool {
    let name = file.rsplit(['/', '\\']).next().unwrap_or(file);
    let name = name.to_lowercase();
    let starts = [
        "license",
        "licence",
        "copying",
        "copyright",
        "notice",
        "authors",
        "contributors",
        "maintainers",
        "codeowners",
        ".mailmap",
        "citation.cff",
        // Package metadata and lock files.
        "package.json",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "pnpm-lock.yaml",
        "composer.json",
        "cargo.toml",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "pkg-info",
        "pom.xml",
        "pubspec.yaml",
    ];
    let ends = [".lock", ".gemspec", ".podspec", ".nuspec"];
    // LICENSE and LICENSE-MIT.txt, but not licenseserver.txt.
    let whole = |rest: &str| !rest.starts_with(char::is_alphanumeric);
    starts
        .iter()
        .any(|s| name.strip_prefix(s).is_some_and(whole))
        || ends.iter().any(|e| name.ends_with(e))
}

/// Only the exact form Git writes, with one address and nothing after it.
fn is_sign_off(line: &str) -> bool {
    line.split_once(':').is_some_and(|(key, person)| {
        key.eq_ignore_ascii_case("signed-off-by")
            && person.trim_end().ends_with('>')
            && person.matches('@').count() == 1
    })
}

/// Looks for the addresses you listed as personal, inside files.
pub struct Listed {
    patterns: Option<Patterns>,
    pub weight: Weight,
}

struct Patterns {
    /// Only the addresses. Much quicker, and enough to pass over most large files.
    any: Regex,
    text: Regex,
    binary: Regex,
}

impl Listed {
    pub fn new(personal: &Personal) -> Result<Self> {
        let addresses: Vec<_> = personal
            .emails
            .iter()
            .map(|e| e.trim().to_lowercase())
            // Private addresses are made to be published.
            .filter(|e| e.contains('@') && !e.ends_with(PRIVATE))
            .map(|e| regex::escape(&e).replace('@', "(?:@|%40)"))
            .collect();
        let any = format!("(?i:{})", addresses.join("|"));
        // With more letters on either side, it is a different address.
        let start = r"[^\p{L}\p{N}_.+\-]";
        let end = r"(?:\.*(?:[^\p{L}\p{N}_.\-]|$))";
        // A database can put one byte with the length right before a text.
        let length = r"[\x00-\x1f\u{fffd}][\x21-\x7e]";
        let patterns = if personal.email == Level::Off || addresses.is_empty() {
            None
        } else {
            Some(Patterns {
                any: Regex::new(&any)?,
                text: Regex::new(&format!("(?:^|{start}){any}{end}"))?,
                binary: Regex::new(&format!("(?:^|{start}|{length}){any}{end}"))?,
            })
        };
        Ok(Self {
            patterns,
            weight: if personal.email == Level::Block {
                Weight::Stops
            } else {
                Weight::Warns
            },
        })
    }

    /// Nothing will be looked for.
    pub fn is_empty(&self) -> bool {
        self.patterns.is_none()
    }

    pub fn find(&self, text: &[u8]) -> bool {
        self.patterns
            .as_ref()
            .is_some_and(|p| p.text.is_match(text))
    }

    /// Like `find`, for a commit or tag message. `git commit -s` adds a line with your own name and
    /// address on purpose, because some projects ask for it, so that line may have them.
    pub fn find_in_message(&self, line: &str) -> bool {
        self.find(line.as_bytes()) && !is_sign_off(line)
    }

    pub fn find_in_line(&self, file: &str, line: &[u8]) -> bool {
        self.find(line) && !belongs_in(file)
    }

    pub fn find_in_binary(&self, content: &[u8]) -> bool {
        self.patterns.as_ref().is_some_and(|p| {
            let found = |content: &[u8]| p.any.is_match(content) && p.binary.is_match(content);
            let narrow = || {
                let kept = content.iter().copied().filter(|b| *b != 0);
                kept.collect::<Vec<_>>()
            };
            found(content) || found(&narrow())
        })
    }
}

fn gh(args: &[&str]) -> Option<String> {
    let out = Command::new("gh")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn signed_in() -> bool {
    gh(&["auth", "status", "--active"]).is_some()
}

/// Makes Git use the private address GitHub gives every account. Returns that address.
pub fn make_private() -> Result<String> {
    let find = r#""\(.id)+\(.login)@users.noreply.github.com""#;
    let address = gh(&["api", "user", "--jq", find]).context(
        "could not ask GitHub for your private address. Copy it from \
         https://github.com/settings/emails, then run: git config --global user.email <address>",
    )?;
    let (id, name) = address.split_once('+').unwrap_or_default();
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) || !name.ends_with(PRIVATE) {
        bail!("GitHub gave an address LastLook does not understand");
    }
    Repo::at(".").run(&["config", "--global", "user.email", &address], "")?;
    Ok(address)
}
