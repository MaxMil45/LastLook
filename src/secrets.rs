//! Secrets are found by gitleaks, a separate tool that already does this well.

use serde::Deserialize;
use std::{
    path::Path,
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

/// Returns the reason when the check could not be done.
pub fn find(top: &Path, shas: &[&str]) -> Result<Vec<Leak>, String> {
    let mut leaks = vec![];
    // Command lines have a length limit, so long lists go in parts.
    for part in shas.chunks(400) {
        let out = Command::new("gitleaks")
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
