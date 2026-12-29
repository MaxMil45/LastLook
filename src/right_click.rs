//! Adds LastLook to Send to, in the right-click menu in Windows.

use anyhow::{Context, Result, bail};
use std::{env, fs, path::PathBuf, process::Command};

fn shortcut() -> Result<PathBuf> {
    if !cfg!(windows) {
        bail!("the right-click menu only works on Windows. Use: lastlook file <files>");
    }
    let base = env::var_os("APPDATA")
        .filter(|v| !v.is_empty())
        .context("could not find your settings folder")?;
    Ok(PathBuf::from(base).join(r"Microsoft\Windows\SendTo\LastLook.lnk"))
}

pub fn add() -> Result<()> {
    let link = shortcut()?;
    if let Some(folder) = link.parent() {
        fs::create_dir_all(folder)
            .with_context(|| format!("could not create {}", folder.display()))?;
    }
    // A shortcut passes file names straight to LastLook. A script would let a file name run commands.
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(
            "$ErrorActionPreference='Stop'; \
             $s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:LASTLOOK_LINK); \
             $s.TargetPath=$env:LASTLOOK_EXE; $s.Arguments='file --wait'; \
             $s.Description='Check for private details'; $s.Save()",
        )
        .env("LASTLOOK_LINK", &link)
        .env("LASTLOOK_EXE", env::current_exe()?)
        .output()
        .context("could not start PowerShell")?;
    if !out.status.success() || !link.is_file() {
        bail!(
            "Windows did not add the shortcut: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

pub fn remove() -> Result<()> {
    match fs::remove_file(shortcut()?) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}
