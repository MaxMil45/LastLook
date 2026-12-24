//! Secrets are found by gitleaks, a separate tool that already does this well.

use serde::Deserialize;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Leak {
    #[serde(rename = "RuleID")]
    pub rule: String,
    pub file: String,
    pub start_line: u64,
    pub commit: String,
}

/// Programs that were already open when winget installed gitleaks do not have it in their PATH yet.
fn program() -> PathBuf {
    let name = format!("gitleaks{}", env::consts::EXE_SUFFIX);
    let path = env::var_os("PATH").unwrap_or_default();
    let known = env::split_paths(&path).any(|folder| folder.join(&name).is_file());
    let winget = env::var_os("LOCALAPPDATA")
        .filter(|_| !known)
        .and_then(|local| {
            let packages = PathBuf::from(local).join("Microsoft/WinGet/Packages");
            fs::read_dir(packages).ok()?.flatten().find_map(|entry| {
                let ours = entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("Gitleaks.Gitleaks_");
                Some(entry.path().join(&name)).filter(|file| ours && file.is_file())
            })
        });
    winget.unwrap_or_else(|| "gitleaks".into())
}

pub fn installed() -> bool {
    Command::new(program())
        .arg("version")
        .output()
        .is_ok_and(|out| out.status.success())
}

/// Returns the reason when the check could not be done.
pub fn find(top: &Path, shas: &[&str]) -> Result<Vec<Leak>, String> {
    let program = program();
    let mut leaks = vec![];
    // Command lines have a length limit, so long lists go in parts.
    for part in shas.chunks(400) {
        let out = Command::new(&program)
            .current_dir(top)
            .args([
                "git",
                "--redact",
                "--no-banner",
                "--log-level=error",
                "--exit-code=0",
            ])
            .args(["--report-format=json", "--report-path=-"])
            .arg(format!("--log-opts=--no-walk {}", part.join(" ")))
            .arg(".")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => "gitleaks is not installed".to_string(),
                _ => format!("gitleaks did not start: {e}"),
            })?;
        if !out.status.success() {
            let message = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "gitleaks failed: {}",
                message.lines().next().unwrap_or("no reason given")
            ));
        }
        leaks.extend(
            serde_json::from_slice::<Vec<Leak>>(&out.stdout)
                .map_err(|_| "gitleaks gave an unreadable report".to_string())?,
        );
    }
    Ok(leaks)
}
