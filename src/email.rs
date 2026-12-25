//! The address Git puts in every commit, which anyone can read once it is published.

use crate::{config, git::Repo};
use anyhow::{Context, Result, bail};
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
