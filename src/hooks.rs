//! Puts LastLook into a project's Git hooks and takes it out again.

use crate::git::Repo;
use anyhow::{Context, Result, bail};
use std::{
    env, fs,
    path::{Path, PathBuf},
};

const NAMES: [&str; 2] = ["commit-msg", "pre-push"];
const MARK: &str = "# Installed by LastLook";
const KEPT: &str = "before-lastlook";

fn script(name: &str) -> Result<String> {
    let exe = env::current_exe()?
        .to_string_lossy()
        .replace('\\', "/")
        .replace('\'', r"'\''");
    // The earlier hook must get the same input, and Git only sends it once.
    let (keep, send) = match name {
        "pre-push" => ("input=$(cat)\n", "printf '%s\\n' \"$input\" | "),
        _ => ("", ""),
    };
    Ok(format!(
        "#!/bin/sh\n{MARK}. Remove with: lastlook uninstall\n\
         lastlook='{exe}'\n\
         if [ ! -f \"$lastlook\" ]; then\n  \
           echo \"LastLook is missing, so nothing was checked. Reinstall it, or delete $0\" >&2\n  \
           exit 1\nfi\n\
         {keep}{send}\"$lastlook\" hook {name} \"$@\" || exit 1\n\
         earlier=\"$(dirname \"$0\")/{name}.{KEPT}\"\n\
         if [ -x \"$earlier\" ]; then\n  {send}\"$earlier\" \"$@\" || exit $?\nfi\n"
    ))
}

fn write(path: &Path, text: &str) -> Result<()> {
    fs::write(path, text).with_context(|| format!("could not write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

fn is_ours(path: &Path) -> bool {
    fs::read(path).is_ok_and(|text| String::from_utf8_lossy(&text).contains(MARK))
}

pub fn install(repo: &Repo) -> Result<()> {
    if let Some(folder) = repo.ask(&["config", "--get", "core.hooksPath"]) {
        bail!(
            "this project keeps its hooks in {folder}. Add this line to the pre-push file there:\n  \
             lastlook hook pre-push \"$@\" || exit 1\n\
             and this one to commit-msg:\n  lastlook hook commit-msg \"$@\" || exit 1"
        );
    }
    let folder = repo.hooks()?;
    fs::create_dir_all(&folder)?;
    let taken = |name: &&&str| {
        let hook = folder.join(name);
        hook.exists() && !is_ours(&hook) && folder.join(format!("{name}.{KEPT}")).exists()
    };
    if let Some(name) = NAMES.iter().find(taken) {
        bail!(
            "{name} was replaced after LastLook was installed. Look at both {name} files in {}",
            folder.display()
        );
    }
    for name in NAMES {
        let hook = folder.join(name);
        if hook.exists() && !is_ours(&hook) {
            fs::rename(&hook, folder.join(format!("{name}.{KEPT}")))?;
        }
        write(&hook, &script(name)?)?;
    }
    Ok(())
}

pub fn uninstall(repo: &Repo) -> Result<bool> {
    let folder = repo.hooks()?;
    let mut removed = false;
    for name in NAMES {
        let hook = folder.join(name);
        if is_ours(&hook) {
            fs::remove_file(&hook)?;
            removed = true;
            let earlier = folder.join(format!("{name}.{KEPT}"));
            if earlier.exists() {
                fs::rename(earlier, hook)?;
            }
        }
    }
    Ok(removed)
}

#[derive(Debug, PartialEq)]
pub enum Cover {
    Full,
    None,
    /// The hooks are there, but LastLook has moved.
    Broken,
    /// The project keeps its hooks somewhere else, and LastLook is not in them.
    OwnFolder,
}

pub fn cover(repo: &Repo) -> Result<Cover> {
    if let Some(folder) = repo.ask(&["config", "--get", "--type=path", "core.hooksPath"]) {
        return Ok(cover_own(&repo.top()?.join(folder)));
    }
    Ok(cover_ours(&repo.hooks()?))
}

/// For a folder that LastLook does not manage.
fn cover_own(folder: &Path) -> Cover {
    let called = |name: &&str| {
        let needle = format!("hook {name}");
        fs::read(folder.join(name)).is_ok_and(|text| {
            String::from_utf8_lossy(&text).lines().any(|l| {
                let l = l.trim_start();
                !l.starts_with('#')
                    && l.to_ascii_lowercase().contains("lastlook")
                    && l.contains(&needle)
            })
        })
    };
    if NAMES.iter().all(called) {
        Cover::Full
    } else {
        Cover::OwnFolder
    }
}

fn cover_ours(folder: &Path) -> Cover {
    if !NAMES.iter().all(|name| is_ours(&folder.join(name))) {
        return Cover::None;
    }
    let works = |name: &&str| {
        let text = fs::read_to_string(folder.join(name)).unwrap_or_default();
        text.lines()
            .find_map(|l| l.strip_prefix("lastlook='")?.strip_suffix('\''))
            .is_some_and(|exe| Path::new(&exe.replace(r"'\''", "'")).is_file())
    };
    if NAMES.iter().all(works) {
        Cover::Full
    } else {
        Cover::Broken
    }
}

fn template(folder: &Path) -> (PathBuf, String) {
    let template = folder.join("template");
    let wanted = template.to_string_lossy().replace('\\', "/");
    (template, wanted)
}

fn same_path(a: &str, b: &str) -> bool {
    if let (Ok(ca), Ok(cb)) = (
        fs::canonicalize(Path::new(a)),
        fs::canonicalize(Path::new(b)),
    ) {
        return ca == cb;
    }
    let norm = |s: &str| s.trim().replace('\\', "/").trim_end_matches('/').to_owned();
    let (na, nb) = (norm(a), norm(b));
    if cfg!(windows) {
        na.eq_ignore_ascii_case(&nb)
    } else {
        na == nb
    }
}

/// Whether projects made or cloned from now on will be checked.
pub fn cover_new(folder: &Path) -> Cover {
    let ask = |args: &[&str]| {
        let start = ["config", "--global", "--get"];
        Repo::at(".").ask(&[&start, args].concat())
    };
    // Git ignores the hooks in a new project when it is told to look in one folder for all of them.
    if let Some(shared) = ask(&["--type=path", "core.hooksPath"]) {
        let shared = Path::new(&shared);
        return if shared.is_absolute() {
            cover_own(shared)
        } else {
            Cover::OwnFolder
        };
    }
    let (template, wanted) = template(folder);
    match ask(&["--type=path", "init.templateDir"]) {
        None => Cover::None,
        Some(current) if !same_path(&current, &wanted) => Cover::OwnFolder,
        Some(_) => cover_ours(&template.join("hooks")),
    }
}

/// Makes `git init` and `git clone` add the hooks to every new project.
pub fn install_template(folder: &Path) -> Result<()> {
    let anywhere = Repo::at(folder);
    let (template, wanted) = template(folder);
    if let Some(current) = anywhere.ask(&[
        "config",
        "--global",
        "--get",
        "--type=path",
        "init.templateDir",
    ]) && !same_path(&current, &wanted)
    {
        bail!("Git already uses a template folder ({current}), so new projects were left alone");
    }
    if let Some(shared) = anywhere.ask(&["config", "--global", "--get", "core.hooksPath"])
        && cover_new(folder) == Cover::OwnFolder
    {
        bail!(
            "Git takes the hooks of every project from {shared}, so new projects were left alone"
        );
    }
    fs::create_dir_all(template.join("hooks"))?;
    for name in NAMES {
        write(&template.join("hooks").join(name), &script(name)?)?;
    }
    anywhere.run(&["config", "--global", "init.templateDir", &wanted], "")?;
    Ok(())
}

/// Projects in a folder and up to three folders below it.
pub fn projects(folder: &Path) -> Vec<PathBuf> {
    fn look(folder: &Path, depth: u8, found: &mut Vec<PathBuf>) {
        // Worktrees have a .git file, and share the hooks of their main project.
        if folder.join(".git").is_dir() {
            found.push(folder.to_path_buf());
        }
        if depth == 0 {
            return;
        }
        for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let skip =
                name.starts_with('.') || ["node_modules", "target", "AppData"].contains(&&*name);
            if !skip && entry.file_type().is_ok_and(|t| t.is_dir()) {
                look(&entry.path(), depth - 1, found);
            }
        }
    }
    let mut found = vec![];
    look(folder, 3, &mut found);
    found.sort();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cover_own_requires_lastlook_and_hook_name() {
        let dir = tempfile::tempdir().unwrap();
        for name in NAMES {
            fs::write(
                dir.path().join(name),
                format!("#!/bin/sh\necho \"not calling hook {name}\"\n"),
            )
            .unwrap();
        }
        assert_eq!(cover_own(dir.path()), Cover::OwnFolder);

        for name in NAMES {
            fs::write(
                dir.path().join(name),
                format!("#!/bin/sh\nlastlook hook {name} \"$@\" || exit 1\n"),
            )
            .unwrap();
        }
        assert_eq!(cover_own(dir.path()), Cover::Full);
    }

    #[test]
    fn same_path_normalizes_separators_and_trailing_slashes() {
        assert!(same_path("C:\\Users\\a\\template\\", "C:/Users/a/template"));
        assert!(!same_path("/tmp/one", "/tmp/two"));
    }
}
