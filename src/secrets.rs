//! Secrets are found by gitleaks, a separate tool that already does this well.

use serde::Deserialize;
use std::{
    env, fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::Duration,
};

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Leak {
    #[serde(rename = "RuleID")]
    pub rule: String,
    pub file: String,
    pub start_line: u64,
    #[serde(default)]
    pub end_line: u64,
    pub commit: String,
}

/// How long to wait where someone is waiting too: for a commit, or for one tool call. It normally
/// takes under a second, but a busy computer can need several, and giving up means no check at all.
pub const SHORT: Duration = Duration::from_secs(15);
/// How long the messages of a whole push may take. One push can hold a very long history.
pub const LONG: Duration = Duration::from_secs(60);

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
        let out = scanner(&program, top, "git")
            .arg(format!("--log-opts=--no-walk {}", part.join(" ")))
            .arg(".")
            .stdin(Stdio::null())
            .output()
            .map_err(start_error)?;
        if !out.status.success() {
            let message = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "gitleaks failed: {}",
                message.lines().next().unwrap_or("no reason given")
            ));
        }
        leaks.extend(parse(&out.stdout)?);
    }
    Ok(leaks)
}

fn scanner(program: &Path, top: &Path, source: &str) -> Command {
    let mut command = Command::new(program);
    command.current_dir(top).args([
        source,
        "--redact",
        "--no-banner",
        "--log-level=error",
        "--exit-code=0",
        "--report-format=json",
        "--report-path=-",
    ]);
    command
}

/// Gitleaks is optional, so a scan without it says so but does not fail.
pub const MISSING: &str = "gitleaks is not installed";

fn start_error(e: io::Error) -> String {
    match e.kind() {
        io::ErrorKind::NotFound => MISSING.into(),
        _ => "gitleaks did not start".into(),
    }
}

fn parse(bytes: &[u8]) -> Result<Vec<Leak>, String> {
    serde_json::from_slice(bytes).map_err(|_| "gitleaks gave an unreadable report".into())
}

/// Keep both pipes moving while the parent enforces a deadline, even if the
/// scanner stops reading. Diagnostics can include input, so discard them.
pub fn stdin(top: &Path, input: &[u8], limit: Duration) -> Result<Vec<Leak>, String> {
    run(scanner(&program(), top, "stdin"), input, limit)
}

/// Checks many texts in one call, because starting gitleaks is what takes time. Says which text
/// each leak is in, and counts lines from the start of that text.
pub fn in_texts(top: &Path, texts: &[&str], limit: Duration) -> Result<Vec<(usize, Leak)>, String> {
    let mut input = String::new();
    let mut starts = vec![];
    let mut line = 1;
    for text in texts {
        starts.push(line);
        input.push_str(text);
        input.push_str("\n\n");
        line += text.matches('\n').count() as u64 + 2;
    }
    if input.trim().is_empty() {
        return Ok(vec![]);
    }
    stdin(top, input.as_bytes(), limit)?
        .into_iter()
        .map(|mut leak| {
            let after = starts.partition_point(|start| *start <= leak.start_line);
            let index = after
                .checked_sub(1)
                .ok_or("gitleaks gave an invalid line number")?;
            leak.end_line = leak.end_line.max(leak.start_line) - (starts[index] - 1);
            leak.start_line -= starts[index] - 1;
            Ok((index, leak))
        })
        .collect()
}

fn run(mut command: Command, input: &[u8], timeout: Duration) -> Result<Vec<Leak>, String> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(start_error)?;
    let mut writer = child.stdin.take().unwrap();
    let mut reader = child.stdout.take().unwrap();
    thread::scope(|scope| {
        let send = scope.spawn(move || writer.write_all(input));
        let receive = scope.spawn(move || {
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).map(|_| bytes)
        });
        let start = std::time::Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if start.elapsed() < timeout => thread::sleep(Duration::from_millis(3)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("gitleaks timed out".into());
                }
            }
        };
        if !status.success() || !matches!(send.join(), Ok(Ok(()))) {
            return Err("gitleaks failed".into());
        }
        match receive.join() {
            Ok(Ok(bytes)) => parse(&bytes),
            _ => Err("gitleaks failed".into()),
        }
    })
}

/// stdin has no filename. Restore path-only exceptions after mapping the
/// report back to the original files. Leave content rules to gitleaks.
pub struct FileExceptions {
    fingerprints: std::collections::HashSet<String>,
    paths: Vec<(Option<String>, regex::Regex)>,
}

impl FileExceptions {
    pub fn load(top: &Path) -> Self {
        let fingerprints = fs::read_to_string(top.join(".gitleaksignore"))
            .unwrap_or_default()
            .lines()
            .map(|s| s.trim().replace('\\', "/"))
            .collect();
        let mut exceptions = Self {
            fingerprints,
            paths: Vec::new(),
        };
        let config = if let Some(file) = env::var_os("GITLEAKS_CONFIG") {
            fs::read_to_string(top.join(file)).ok()
        } else {
            env::var("GITLEAKS_CONFIG_TOML")
                .ok()
                .or_else(|| fs::read_to_string(top.join(".gitleaks.toml")).ok())
        };
        let config = config.and_then(|s| s.parse::<toml::Table>().ok());
        if config.as_ref().is_none_or(|c| {
            c.get("extend")
                .and_then(|e| e.get("useDefault"))
                .and_then(toml::Value::as_bool)
                == Some(true)
        }) {
            exceptions.add(&include_str!("gitleaks-paths.toml").parse().unwrap());
        }
        if let Some(config) = config {
            exceptions.add(&config);
        }
        exceptions
    }

    fn add(&mut self, config: &toml::Table) {
        self.add_paths(config, None);
        if let Some(rules) = config.get("rules").and_then(toml::Value::as_array) {
            for rule in rules {
                if let Some(id) = rule.get("id").and_then(toml::Value::as_str) {
                    self.add_paths(rule.as_table().unwrap(), Some(id));
                }
            }
        }
    }

    fn add_paths(&mut self, table: &toml::Table, rule: Option<&str>) {
        let lists = table.get("allowlists").and_then(toml::Value::as_array);
        for list in table
            .get("allowlist")
            .into_iter()
            .chain(lists.into_iter().flatten())
        {
            // A path alone cannot satisfy a combined AND exception.
            if list
                .get("condition")
                .and_then(toml::Value::as_str)
                .is_some_and(|c| c.eq_ignore_ascii_case("and"))
                || list.get("targetRules").is_some()
            {
                continue;
            }
            if let Some(paths) = list.get("paths").and_then(toml::Value::as_array) {
                for pattern in paths.iter().filter_map(toml::Value::as_str) {
                    if let Ok(regex) = regex::Regex::new(pattern) {
                        self.paths.push((rule.map(str::to_owned), regex));
                    }
                }
            }
        }
    }

    pub fn allows(&self, leak: &Leak) -> bool {
        self.fingerprints
            .contains(&format!("{}:{}:{}", leak.file, leak.rule, leak.start_line))
            || self.paths.iter().any(|(rule, path)| {
                rule.as_ref().is_none_or(|id| id == &leak.rule) && path.is_match(&leak.file)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_scanner_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let command = Command::new(dir.path().join("absent"));
        let result = run(command, b"text", Duration::from_secs(1));
        assert_eq!(result.err().as_deref(), Some("gitleaks is not installed"));
    }

    #[test]
    fn path_rules_are_scoped_to_their_detector() {
        let mut exceptions = FileExceptions {
            paths: Vec::new(),
            fingerprints: Default::default(),
        };
        exceptions.add(&include_str!("gitleaks-paths.toml").parse().unwrap());
        let mut leak = Leak {
            rule: "github-pat".into(),
            file: "@octokit/auth-token/README.md".into(),
            start_line: 1,
            end_line: 1,
            commit: String::new(),
        };
        assert!(exceptions.allows(&leak));
        leak.rule = "another-rule".into();
        assert!(!exceptions.allows(&leak));
        leak.file = "web/package-lock.json".into();
        assert!(exceptions.allows(&leak));
    }

    #[test]
    fn timeout_includes_a_blocked_stdin_writer() {
        if env::var_os("LASTLOOK_TEST_STALL").is_some() {
            thread::sleep(Duration::from_secs(10));
            return;
        }
        let mut command = Command::new(env::current_exe().unwrap());
        command
            .arg("timeout_includes_a_blocked_stdin_writer")
            .env("LASTLOOK_TEST_STALL", "1");
        let result = run(command, &vec![0; 1024 * 1024], Duration::from_millis(100));
        assert_eq!(result.err().as_deref(), Some("gitleaks timed out"));
    }
}
