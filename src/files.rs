//! Checks inside photos and documents, wherever they come from.

use crate::{documents, email::Listed, paths::Matcher, pdfs, photos};
use anyhow::{Context, Error, Result, bail};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Weight {
    Stops,
    Warns,
}

#[derive(Debug, PartialEq)]
pub struct Hidden {
    pub what: &'static str,
    pub weight: Weight,
}

/// What was found, and the reason when not everything could be read. `None` means this is not a kind
/// of file LastLook can look inside.
pub fn inspect(
    content: &[u8],
    paths: &Matcher,
    emails: &Listed,
    capture: &mut dyn FnMut(&str),
) -> Option<(Vec<Hidden>, Option<Error>)> {
    let whole = |result: Result<_>| match result {
        Ok(found) => (found, None),
        Err(reason) => (vec![], Some(reason)),
    };
    if photos::is_photo(content) {
        Some(whole(photos::inspect(content)))
    } else if documents::is_document(content) {
        Some(whole(documents::inspect(content, paths, emails, capture)))
    } else if pdfs::is_pdf(content) {
        Some(pdfs::inspect(content, paths, emails, capture))
    } else {
        None
    }
}

/// Writes a clean copy next to the original, which is never changed.
pub fn clean(file: &Path) -> Result<PathBuf> {
    let content = fs::read(file).context("could not read it")?;
    if !photos::is_photo(&content) {
        bail!("only photos can be cleaned. For Office files, use File > Info > Inspect Document");
    }
    let cleaned = photos::clean(&content)?;
    let name = file
        .file_stem()
        .context("it has no name")?
        .to_string_lossy();
    let kind = file
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    let copy = file.with_file_name(format!("{name} (clean){kind}"));
    let mut out = fs::File::create_new(&copy)
        .with_context(|| format!("could not make {}", copy.display()))?;
    std::io::Write::write_all(&mut out, &cleaned)?;
    Ok(copy)
}
