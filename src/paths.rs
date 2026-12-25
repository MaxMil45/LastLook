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

pub struct Matcher {
    sure: Option<Regex>,
    unsure: Option<Regex>,
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Hit {
    Sure,
    /// The username is a common example name, so this may not be a real path.
    Unsure,
}

fn build(names: &[&String]) -> Result<Option<Regex>> {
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
    let end = r"(?:[^\p{L}\p{N}_-]|$)";
    Ok(Some(Regex::new(&format!(
        r"(?x)
          (?i:\b[a-z](?::|%3A) {sep} (?:users|documents\ and\ settings) {sep} (?:{names})) {end}
        | (?i:/[a-z]/users/(?:{names})) {end}
        | (?:^|[^\w.\-]) /Users/ (?i:{names}) {end}
        | (?:^|[^\w.\-]) /home/ (?i:{names}) {end}
        | (?i:\\+home\\+(?:{names})) {end}
        | (?i:\b[a-z]--Users-(?:{names})) (?:[^\p{{L}}\p{{N}}_]|$)
        "
    ))?))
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

    pub fn find(&self, line: &[u8]) -> Option<Hit> {
        let hit = |re: &Option<Regex>| re.as_ref().is_some_and(|re| re.is_match(line));
        if hit(&self.sure) {
            Some(Hit::Sure)
        } else if hit(&self.unsure) {
            Some(Hit::Unsure)
        } else {
            None
        }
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
