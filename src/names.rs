//! Finds this computer's username in the names of files and folders.

use crate::paths::COMMON;
use anyhow::Result;
use regex::Regex;

/// Shorter usernames, such as "max", are too often ordinary words in a file name.
const SHORTEST: usize = 4;

pub struct Names {
    folder: Option<Regex>,
    file: Option<Regex>,
}

impl Names {
    pub fn new(usernames: &[String]) -> Result<Self> {
        let names: Vec<_> = usernames
            .iter()
            .filter(|n| n.trim().chars().count() >= SHORTEST)
            .filter(|n| !COMMON.contains(&n.to_lowercase().as_str()))
            .map(|n| regex::escape(n))
            .collect();
        // A longer word or a number next to it makes it a different name. So does a full stop in a
        // folder, but in a file that is usually where the file type starts.
        let build = |end: &str| {
            let pattern = format!(
                r"(?i)(?:^|[^\p{{L}}\p{{N}}])(?:{})(?:[^\p{{L}}\p{{N}}{end}]|$)",
                names.join("|")
            );
            Regex::new(&pattern)
        };
        Ok(if names.is_empty() {
            Self {
                folder: None,
                file: None,
            }
        } else {
            Self {
                folder: Some(build(".")?),
                file: Some(build("")?),
            }
        })
    }

    /// The path up to the first folder or file with the username in its name, so that everything in
    /// one folder counts once. `file` uses `/` between its parts.
    pub fn find<'a>(&self, file: &'a str) -> Option<&'a str> {
        let mut start = 0;
        for part in file.split('/') {
            let end = start + part.len();
            let pattern = if end == file.len() {
                &self.file
            } else {
                &self.folder
            };
            if pattern.as_ref().is_some_and(|p| p.is_match(part)) {
                return Some(&file[..end]);
            }
            start = end + 1;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::Names;

    #[test]
    fn only_the_whole_username_counts() {
        let names = Names::new(&["zofia".into(), "max".into(), "admin".into()]).unwrap();
        for (file, found) in [
            ("zofia.txt", "zofia.txt"),
            ("a/backup_ZOFIA/b/c.txt", "a/backup_ZOFIA"),
            ("a/notes.zofia.tar.gz", "a/notes.zofia.tar.gz"),
            ("Users/zofia/a", "Users/zofia"),
        ] {
            assert_eq!(names.find(file), Some(found), "{file}");
        }
        for file in [
            "zofias.txt",
            "myzofia/a",
            "zofia2.md",
            "ZofiaNotes.md",
            "Users/zofia.other/a",
            "max.js",
            "admin/a",
            "",
        ] {
            assert_eq!(names.find(file), None, "{file}");
        }
        assert_eq!(Names::new(&[]).unwrap().find("a/b"), None);
    }
}
