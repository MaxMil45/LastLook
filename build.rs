use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

const MAX_REV_LEN: usize = 64;

pub(crate) struct GitDirs {
    pub(crate) git_dir: PathBuf,
    pub(crate) common_dir: PathBuf,
    pub(crate) dot_git_is_file: bool,
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=LASTLOOK_BUILD_REV");
    println!("cargo:rerun-if-env-changed=GITHUB_REF");
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");

    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".into());
    let manifest_dir = env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));

    let git_dirs = resolve_git_dirs(&manifest_dir);
    if let Some(dirs) = &git_dirs {
        emit_git_rerun_hints(&manifest_dir, dirs);
    }

    let build_rev = env::var("LASTLOOK_BUILD_REV").ok();
    let github_ref = env::var("GITHUB_REF").ok();
    let github_sha = env::var("GITHUB_SHA").ok();
    let (version, warning) = resolve_version(
        &pkg_version,
        &manifest_dir,
        git_dirs.as_ref(),
        build_rev.as_deref(),
        github_ref.as_deref(),
        github_sha.as_deref(),
    );
    if let Some(warning) = warning {
        println!("cargo:warning={warning}");
    }
    println!("cargo:rustc-env=LASTLOOK_VERSION={version}");
}

pub(crate) fn resolve_version(
    pkg_version: &str,
    manifest_dir: &Path,
    git_dirs: Option<&GitDirs>,
    build_rev: Option<&str>,
    github_ref: Option<&str>,
    github_sha: Option<&str>,
) -> (String, Option<&'static str>) {
    let mut warning = None;
    if let Some(trimmed) = build_rev.map(str::trim).filter(|s| !s.is_empty()) {
        if is_valid_rev(trimmed) {
            return (format!("{pkg_version} ({trimmed})"), None);
        }
        warning = Some("Ignoring invalid LASTLOOK_BUILD_REV");
    }

    if git_dirs.is_some()
        && let Some(version) = git_version(manifest_dir, pkg_version, github_ref, github_sha)
    {
        return (version, warning);
    }

    (pkg_version.to_string(), warning)
}

fn git_version(
    manifest_dir: &Path,
    pkg_version: &str,
    github_ref: Option<&str>,
    github_sha: Option<&str>,
) -> Option<String> {
    let short_sha = run_git(manifest_dir, &["rev-parse", "--short", "HEAD"])?;
    let short_sha = short_sha.trim();
    if !is_hex_sha(short_sha, 4, 40) {
        return None;
    }

    let status = run_git(manifest_dir, &["status", "--porcelain"])?;
    let dirty = !status.trim().is_empty();

    let expected_tag = format!("v{pkg_version}");
    let mut exact_release_tag = run_git(manifest_dir, &["tag", "--points-at", "HEAD"])
        .is_some_and(|tags| tags.lines().any(|line| line.trim() == expected_tag));

    if !exact_release_tag
        && let (Some(gref), Some(gsha)) = (github_ref, github_sha)
        && gref.trim() == format!("refs/tags/{expected_tag}")
        && let Some(full_sha) = run_git(manifest_dir, &["rev-parse", "HEAD"])
    {
        let full_sha = full_sha.trim();
        let gsha = gsha.trim();
        if is_hex_sha(full_sha, 40, 64) && full_sha.eq_ignore_ascii_case(gsha) {
            exact_release_tag = true;
        }
    }

    let formatted = if exact_release_tag && !dirty {
        format!("{pkg_version} ({short_sha})")
    } else if dirty {
        format!("{pkg_version} (dev {short_sha}-dirty)")
    } else {
        format!("{pkg_version} (dev {short_sha})")
    };
    Some(formatted)
}

fn run_git(manifest_dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .current_dir(manifest_dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

pub(crate) fn resolve_git_dirs(manifest_dir: &Path) -> Option<GitDirs> {
    let dot_git = manifest_dir.join(".git");
    if dot_git.is_dir() {
        return Some(GitDirs {
            common_dir: dot_git.clone(),
            git_dir: dot_git,
            dot_git_is_file: false,
        });
    }
    if !dot_git.is_file() {
        return None;
    }
    let raw = fs::read_to_string(&dot_git).ok()?;
    let gitdir_value = raw.lines().next()?.strip_prefix("gitdir:")?.trim();
    if gitdir_value.is_empty() || gitdir_value.contains('\0') {
        return None;
    }
    let git_dir = manifest_dir.join(gitdir_value);
    if !git_dir.is_dir() {
        return None;
    }
    let common_dir = fs::read_to_string(git_dir.join("commondir"))
        .ok()
        .and_then(|text| {
            let trimmed = text.lines().next()?.trim();
            if trimmed.is_empty() || trimmed.contains('\0') {
                return None;
            }
            let path = git_dir.join(trimmed);
            path.is_dir().then_some(path)
        })
        .unwrap_or_else(|| git_dir.clone());
    Some(GitDirs {
        git_dir,
        common_dir,
        dot_git_is_file: true,
    })
}

fn emit_git_rerun_hints(manifest_dir: &Path, dirs: &GitDirs) {
    if dirs.dot_git_is_file {
        rerun_if_changed(&manifest_dir.join(".git"));
    }
    let head_path = dirs.git_dir.join("HEAD");
    rerun_if_changed(&head_path);
    rerun_if_changed(&dirs.git_dir.join("index"));
    rerun_if_changed(&dirs.git_dir.join("logs").join("HEAD"));
    rerun_if_changed(&dirs.common_dir.join("packed-refs"));
    rerun_if_changed(&dirs.common_dir.join("refs").join("tags"));

    if let Ok(head) = fs::read_to_string(&head_path)
        && let Some(ref_name) = head
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("ref:"))
            .map(str::trim)
        && is_safe_ref_path(ref_name)
    {
        let in_git_dir = dirs.git_dir.join(ref_name);
        if in_git_dir.exists() {
            rerun_if_changed(&in_git_dir);
        } else {
            let in_common_dir = dirs.common_dir.join(ref_name);
            if in_common_dir.exists() {
                rerun_if_changed(&in_common_dir);
            }
        }
    }
}

fn rerun_if_changed(path: &Path) {
    if path.exists() {
        let display = path.display().to_string();
        if !display.contains(['\r', '\n']) {
            println!("cargo:rerun-if-changed={display}");
        }
    }
}

fn is_safe_ref_path(ref_name: &str) -> bool {
    !ref_name.is_empty()
        && !ref_name.starts_with(['/', '\\'])
        && !ref_name.contains("..")
        && !ref_name.chars().any(|c| c.is_control() || c == ':')
}

fn is_valid_rev(rev: &str) -> bool {
    !rev.is_empty()
        && rev.len() <= MAX_REV_LEN
        && rev
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

fn is_hex_sha(s: &str, min_len: usize, max_len: usize) -> bool {
    (min_len..=max_len).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}
