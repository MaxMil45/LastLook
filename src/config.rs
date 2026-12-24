//! Personal settings (never in a project) and project rules (`.lastlook.toml`).

use anyhow::{Context, Result};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
};

pub const PROJECT_FILE: &str = ".lastlook.toml";

#[derive(Deserialize, Clone, Copy, PartialEq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum Credit {
    #[default]
    Forbid,
    Allow,
    Require,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Off,
    #[default]
    Warn,
    Block,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Personal {
    /// Accounts whose repos are yours, such as your GitHub username.
    pub accounts: Vec<String>,
    /// Email addresses you would rather not publish.
    pub emails: Vec<String>,
    /// Extra usernames to look for, besides the one on this computer.
    pub usernames: Vec<String>,
    pub ai_credit: Credit,
    pub email: Level,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allowed {
    pub id: String,
    /// Kept for whoever reads the file later.
    #[serde(rename = "reason")]
    pub _reason: String,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Project {
    pub ai_credit: Option<Credit>,
    pub allow: Vec<Allowed>,
}

fn read<T: for<'a> Deserialize<'a> + Default>(path: &Path) -> Result<T> {
    match fs::read_to_string(path) {
        Ok(text) => {
            toml::from_str(&text).with_context(|| format!("{} has a mistake in it", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e).with_context(|| format!("could not read {}", path.display())),
    }
}

pub fn folder() -> Result<PathBuf> {
    if let Some(dir) = env::var_os("LASTLOOK_HOME") {
        return Ok(dir.into());
    }
    if let Some(dir) = env::var_os("APPDATA").or_else(|| env::var_os("XDG_CONFIG_HOME")) {
        return Ok(PathBuf::from(dir).join("lastlook"));
    }
    let home = env::var_os("HOME").context("could not find your home folder")?;
    Ok(PathBuf::from(home).join(".config/lastlook"))
}

pub fn personal() -> Result<Personal> {
    read(&folder()?.join("config.toml"))
}

pub fn project(top: &Path) -> Result<Project> {
    read(&top.join(PROJECT_FILE))
}

/// The names this computer uses for its user, plus any extra ones from the settings.
pub fn usernames(personal: &Personal) -> Vec<String> {
    let mut names: BTreeSet<String> = personal.usernames.iter().cloned().collect();
    for key in ["USERNAME", "USER", "LOGNAME"] {
        names.extend(env::var(key));
    }
    for key in ["USERPROFILE", "HOME"] {
        let path = env::var(key).unwrap_or_default();
        names.extend(
            path.trim_end_matches(['/', '\\'])
                .rsplit(['/', '\\'])
                .next()
                .map(String::from),
        );
    }
    names.into_iter().filter(|n| !n.trim().is_empty()).collect()
}
