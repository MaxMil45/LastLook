//! Finds home folder paths that contain this computer's real username.

use anyhow::Result;
use regex::bytes::Regex;

/// Names used so often in examples that a match proves little.
pub const COMMON: &[&str] = &[
    "admin",
    "administrator",
    "dev",
    "home",
    "me",
    "root",
    "runner",
    "runneradmin",
    "test",
    "ubuntu",
    "user",
    "username",
    "vagrant",
    "you",
];

struct Patterns {
    /// Only the names. Much quicker, and enough to pass over most large files.
    names: Regex,
    text: Regex,
    /// For files that are not text, where the byte before a path says nothing about the path.
    binary: Regex,
}

pub struct Matcher {
    sure: Option<Patterns>,
    unsure: Option<Patterns>,
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Hit {
    Sure,
    /// The username is a common example name, so this may not be a real path.
    Unsure,
}

fn build(names: &[&String]) -> Result<Option<Patterns>> {
    if names.is_empty() {
        return Ok(None);
    }
    let names = names
        .iter()
        .map(|n| regex::escape(n))
        .collect::<Vec<_>>()
        .join("|");
    // The pattern below ignores plain spaces, and names can contain them.
    let names = names.replace(' ', r"\ ");
    // One or more separators: plain, escaped in JSON or code, or encoded in a URL.
    let sep = r"(?:[\\/]|%5C|%2F)+";
    // A full stop can end a sentence. With more letters after it, it is someone else's name.
    let end = r"(?:\.*(?:[^\p{L}\p{N}_.-]|$))";
    let text = format!(
        r"(?x)
          (?i:\b[a-z](?::|%3A) {sep} (?:users|documents\ and\ settings) {sep} (?:{names})) {end}
        | (?i:/[a-z]/users/(?:{names})) {end}
        | (?:^|[^\w.\-]) /Users/ (?i:{names}) {end}
        | (?:^|[^\w.\-]) /home/ (?i:{names}) {end}
        | (?i:\\+home\\+(?:{names})) {end}
        | (?i:\b[a-z]--Users-(?:{names})) (?:[^\p{{L}}\p{{N}}_]|$)
        "
    );
    // Databases put the length of a text, or the text before it, right against a path. Web addresses
    // look much like Mac and Linux paths, so before those only one unbroken word is accepted.
    let binary = format!(
        r"{text}
        | (?i:[a-z]:\\+(?:users|documents\ and\ settings)\\+(?:{names})) {end}
        | [A-Za-z]:/+Users/+ (?i:{names}) {end}
        | (?:^|[^\w.\-/:=?&%]) [\w\-]+ /(?:Users|home)/ (?i:{names}) {end}
        | (?i:[a-z]--Users-(?:{names})) (?:[^\p{{L}}\p{{N}}_]|$)
        "
    );
    Ok(Some(Patterns {
        names: Regex::new(&format!("(?ix){names}"))?,
        text: Regex::new(&text)?,
        binary: Regex::new(&binary)?,
    }))
}

impl Matcher {
    pub fn new(usernames: &[String]) -> Result<Self> {
        let (unsure, sure): (Vec<_>, Vec<_>) = usernames
            .iter()
            .filter(|n| !n.trim().is_empty())
            .partition(|n| COMMON.contains(&n.to_lowercase().as_str()));
        Ok(Self {
            sure: build(&sure)?,
            unsure: build(&unsure)?,
        })
    }

    fn hit(&self, matches: impl Fn(&Patterns) -> bool) -> Option<Hit> {
        if self.sure.as_ref().is_some_and(&matches) {
            Some(Hit::Sure)
        } else if self.unsure.as_ref().is_some_and(&matches) {
            Some(Hit::Unsure)
        } else {
            None
        }
    }

    pub fn find(&self, line: &[u8]) -> Option<Hit> {
        self.hit(|patterns| patterns.text.is_match(line))
    }

    pub fn find_in_binary(&self, content: &[u8]) -> Option<Hit> {
        self.hit(|patterns| patterns.names.is_match(content))?;
        // Bytes that are not letters in any encoding must not hide a path next to them.
        let content = String::from_utf8_lossy(content);
        self.hit(|patterns| patterns.binary.is_match(content.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find(name: &str, text: &str) -> Option<Hit> {
        Matcher::new(&[name.to_string()])
            .unwrap()
            .find(text.as_bytes())
    }

    #[test]
    fn finds_the_real_name_in_every_form() {
        for text in [
            r"C:\Users\zofia\dev",
            r"c:/users/ZOFIA/dev",
            r#""path": "C:\\Users\\zofia\\dev""#,
            r"file:///C:/Users/zofia/a.txt",
            r"file:///C%3A/Users/zofia/a.txt",
            r"/c/Users/zofia/dev",
            r"/mnt/c/Users/zofia",
            r"cd /Users/zofia/dev",
            r"HOME=/home/zofia",
            r"\\wsl$\Ubuntu\home\zofia\dev",
            r"C--Users-zofia--claude",
            r"C:\Users\zofia",
            r"It is in C:\Users\zofia.",
            r"/home/zofia...",
            r"/home/zofia/.ssh",
        ] {
            assert_eq!(find("zofia", text), Some(Hit::Sure), "missed: {text}");
        }
        assert_eq!(
            find("Zoë Müller", r"C:\Users\zoë müller\x"),
            Some(Hit::Sure)
        );
    }

    #[test]
    fn ignores_examples_other_people_and_web_addresses() {
        for text in [
            r"C:\Users\alex\dev",
            r"C:\Users\me",
            r"C:\Users\zofia2\dev",
            r"C:\Users\zofiab",
            r"C:\Users\zofia.other\dev",
            r"/home/zofia.other/dev",
            r#""C:\\Users\\zofia.other\\dev""#,
            r"C:\Users\zofia.2\dev",
            "https://api.github.com/users/zofia/repos",
            "https://example.com/home/zofia",
            "GET /users/zofia",
            "zofia wrote this",
        ] {
            assert_eq!(find("zofia", text), None, "false alarm: {text}");
        }
    }

    #[test]
    fn a_common_username_is_only_a_maybe() {
        assert_eq!(find("user", r"C:\Users\user\dev"), Some(Hit::Unsure));
    }
}
