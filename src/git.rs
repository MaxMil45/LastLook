//! Everything read from Git. Nothing here changes a repo.

use anyhow::{Context, Result, bail};
use std::{
    collections::HashSet,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
};

/// Files above this size are reported as not checked instead of slowing down a push.
const BIG_FILE: u64 = 10 * 1024 * 1024;

#[derive(Clone)]
pub struct Repo {
    dir: PathBuf,
}

pub struct Commit {
    pub sha: String,
    pub author: (String, String),
    pub committer: (String, String),
    pub message: String,
}

/// Which commits to look at: everything reachable from `from`, minus everything in `without`.
#[derive(Clone, Default)]
pub struct Range {
    pub from: Vec<String>,
    pub without: Vec<String>,
}

impl Range {
    fn stdin(&self) -> String {
        let from = self.from.iter().map(|r| format!("{r}\n"));
        from.chain(self.without.iter().map(|r| format!("^{r}\n")))
            .collect()
    }
}

pub enum Change<'a> {
    /// A file that has this name for the first time, because it is new or was renamed.
    Named { commit: &'a str, file: &'a str },
    Added {
        commit: &'a str,
        file: &'a str,
        blob: &'a str,
        line: u64,
        text: &'a [u8],
    },
    /// Git shows no lines for this file, because it is binary, UTF-16 or very large.
    Opaque {
        commit: &'a str,
        file: &'a str,
        blob: &'a str,
    },
}

impl Repo {
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Copies a repo with all its branches, tags and pull requests, but without unpacking its files.
    pub fn copy(url: &str, folder: &Path) -> Result<Self> {
        let repo = Self::at(folder);
        // An empty template keeps hooks out. Never stop to ask for a password.
        let out = repo
            .command(&["clone", "--quiet", "--no-checkout", "--template="])
            .args(["--config", "remote.origin.fetch=+refs/*:refs/published/*"])
            .args(["--", url, "."])
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GCM_INTERACTIVE", "never")
            .stdin(Stdio::null())
            .output()
            .context("could not start git")?;
        if !out.status.success() {
            bail!(
                "it could not be copied: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(repo)
    }

    /// The latest commit of every branch and pull request, and every tag.
    pub fn everything(&self) -> Result<Vec<String>> {
        let list = self.run(
            &["for-each-ref", "--format=%(objecttype) %(objectname)"],
            "",
        )?;
        let unique: HashSet<_> = list
            .lines()
            .filter_map(|l| l.split_once(' '))
            .filter(|(kind, _)| ["commit", "tag"].contains(kind))
            .map(|(_, sha)| sha.to_string())
            .collect();
        Ok(unique.into_iter().collect())
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new("git");
        command
            .current_dir(&self.dir)
            .args(["--no-replace-objects", "--no-pager"])
            .args(args);
        command
    }

    /// Runs Git and returns what it printed, or an error with Git's own message.
    pub fn run(&self, args: &[&str], input: &str) -> Result<String> {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("could not start git")?;
        let mut stdin = child.stdin.take().expect("piped");
        let input = input.to_owned();
        let writer = thread::spawn(move || stdin.write_all(input.as_bytes()));
        let out = child.wait_with_output()?;
        // Git may stop reading early, and its exit code says whether that mattered.
        let _ = writer.join();
        if !out.status.success() {
            bail!(
                "git {} failed: {}",
                subcommand(args),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Like `run`, for questions where failure simply means no.
    pub fn ask(&self, args: &[&str]) -> Option<String> {
        self.run(args, "").ok().map(|s| s.trim_end().to_string())
    }

    /// Configured URLs for `remote` before `url.<base>.insteadOf` rewrites.
    /// When `push` is true, `pushurl` wins over `url`, matching `git push`.
    pub fn configured_remote_urls(&self, remote: &str, push: bool) -> Vec<String> {
        let get = |field: &str| {
            self.ask(&[
                "config",
                "--get-all",
                "--",
                &format!("remote.{remote}.{field}"),
            ])
            .map(|s| {
                s.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(String::from)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
        };
        if push {
            let push_urls = get("pushurl");
            if !push_urls.is_empty() {
                return push_urls;
            }
        }
        get("url")
    }

    /// Both the configured URL(s) and the `insteadOf`-rewritten URL for `remote`.
    pub fn remote_urls(&self, remote: &str, push: bool) -> Vec<String> {
        let mut urls = self.configured_remote_urls(remote, push);
        let rewritten = if push {
            self.ask(&["remote", "get-url", "--push", "--", remote])
        } else {
            self.ask(&["remote", "get-url", "--", remote])
        };
        if let Some(url) = rewritten
            && !url.is_empty()
            && !urls.contains(&url)
        {
            urls.push(url);
        }
        urls
    }

    pub fn top(&self) -> Result<PathBuf> {
        Ok(self
            .run(&["rev-parse", "--show-toplevel"], "")?
            .trim_end()
            .into())
    }

    /// The hooks folder shared by the project and all its worktrees.
    pub fn hooks(&self) -> Result<PathBuf> {
        let dir = self.run(
            &["rev-parse", "--path-format=absolute", "--git-common-dir"],
            "",
        )?;
        Ok(Path::new(dir.trim_end()).join("hooks"))
    }

    pub fn has_commit(&self, sha: &str) -> bool {
        self.ask(&["cat-file", "-e", &format!("{sha}^{{commit}}")])
            .is_some()
    }

    /// Whether nothing has been committed on this branch yet. A branch that exists but can't be read
    /// is not unborn, so a damaged project still fails the check instead of passing it.
    pub fn unborn(&self) -> bool {
        self.ask(&["symbolic-ref", "-q", "HEAD"])
            .is_some_and(|branch| {
                self.ask(&["rev-parse", "--verify", "-q", "HEAD"]).is_none()
                    && self
                        .ask(&["rev-parse", "--git-path", &branch])
                        .is_some_and(|file| !self.dir.join(file).exists())
            })
    }

    /// Commits the given remote is known to have, or all remotes when `remote` is `None`.
    pub fn remote_tips(&self, remote: Option<&str>) -> Result<Vec<String>> {
        let place = remote.map_or("refs/remotes".into(), |r| format!("refs/remotes/{r}"));
        let list = self.run(&["for-each-ref", "--format=%(objectname)", &place], "")?;
        let unique: HashSet<_> = list.lines().map(String::from).collect();
        Ok(unique.into_iter().collect())
    }

    /// Commits that remotes besides this one are known to have.
    pub fn other_remote_tips(&self, remote: &str) -> Result<Vec<String>> {
        let own = format!("refs/remotes/{remote}/");
        let list = self.run(
            &[
                "for-each-ref",
                "--format=%(objectname) %(refname)",
                "refs/remotes",
            ],
            "",
        )?;
        let others = list
            .lines()
            .filter_map(|l| l.split_once(' '))
            .filter(|(_, r)| !r.starts_with(&own));
        Ok(others.map(|(sha, _)| sha.to_string()).collect())
    }

    /// Name, tagger and message, if this is an annotated tag.
    pub fn tag(&self, sha: &str) -> Option<(String, String, String)> {
        let raw = self.ask(&["cat-file", "tag", sha])?;
        let (head, message) = raw.split_once("\n\n").unwrap_or((&raw, ""));
        let field = |key: &str| {
            head.lines()
                .find_map(|l| l.strip_prefix(key))
                .unwrap_or_default()
        };
        Some((
            field("tag ").into(),
            field("tagger ").into(),
            message.into(),
        ))
    }

    pub fn shas(&self, range: &Range) -> Result<HashSet<String>> {
        if range.from.is_empty() {
            return Ok(HashSet::new());
        }
        let list = self.run(&["rev-list", "--stdin"], &range.stdin())?;
        Ok(list.lines().map(String::from).collect())
    }

    /// Newest first.
    pub fn commits(&self, range: &Range) -> Result<Vec<Commit>> {
        if range.from.is_empty() {
            return Ok(vec![]);
        }
        let list = self.run(
            &[
                "-c",
                "i18n.logOutputEncoding=UTF-8",
                "-c",
                "log.showSignature=false",
                "log",
                "-z",
                "--no-color",
                "--stdin",
                "--format=%H%n%an%n%ae%n%cn%n%ce%n%B",
            ],
            &range.stdin(),
        )?;
        list.split('\0')
            .filter(|c| !c.is_empty())
            .map(|commit| {
                let mut parts = commit.splitn(6, '\n').map(String::from);
                let mut next = || parts.next().context("git gave an incomplete commit");
                Ok(Commit {
                    sha: next()?,
                    author: (next()?, next()?),
                    committer: (next()?, next()?),
                    message: next()?,
                })
            })
            .collect()
    }

    /// Reads whole files, giving `None` for any that are too large.
    pub fn blobs(&self, blobs: &[&str], mut each: impl FnMut(usize, Option<&[u8]>)) -> Result<()> {
        if blobs.is_empty() {
            return Ok(());
        }
        let ask: String = blobs.iter().map(|b| format!("{b}\n")).collect();
        let sizes = self.run(&["cat-file", "--batch-check=%(objectsize)"], &ask)?;
        let small: Vec<bool> = sizes
            .lines()
            .map(|s| s.parse::<u64>().is_ok_and(|size| size <= BIG_FILE))
            .collect();
        if small.len() != blobs.len() {
            bail!("git did not describe every file");
        }
        let wanted: String = blobs
            .iter()
            .zip(&small)
            .filter(|(_, ok)| **ok)
            .map(|(b, _)| format!("{b}\n"))
            .collect();
        let mut child = self
            .command(&["cat-file", "--batch=%(objectsize)"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("could not start git")?;
        let mut stdin = child.stdin.take().expect("piped");
        let writer = thread::spawn(move || stdin.write_all(wanted.as_bytes()));
        let mut out = BufReader::new(child.stdout.take().expect("piped"));
        for (index, small) in small.into_iter().enumerate() {
            if !small {
                each(index, None);
                continue;
            }
            let mut size = String::new();
            out.read_line(&mut size)?;
            // The content is followed by one line break.
            let mut content = vec![
                0;
                size.trim()
                    .parse::<usize>()
                    .context("git could not read a file")?
                    + 1
            ];
            out.read_exact(&mut content)?;
            content.pop();
            each(index, Some(&content));
        }
        let _ = writer.join();
        child.wait()?;
        Ok(())
    }

    /// Calls `each` for every line added by every commit, including ones a later commit removes.
    pub fn changes(&self, range: &Range, mut each: impl FnMut(Change)) -> Result<()> {
        if range.from.is_empty() {
            return Ok(());
        }
        let big_file = format!("core.bigFileThreshold={BIG_FILE}");
        let mut child = self
            .command(&[
                "-c",
                &big_file,
                "-c",
                "core.quotePath=false",
                "-c",
                "log.showSignature=false",
                "-c",
                "log.showRoot=true",
                "log",
                "--stdin",
                "--format=%x01%H",
                "--raw",
                "--patch",
                "--cc",
                "--unified=0",
                "--inter-hunk-context=0",
                "-M",
                "--no-color",
                "--no-ext-diff",
                "--no-textconv",
                "--submodule=short",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                "--full-index",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("could not start git")?;
        let mut stdin = child.stdin.take().expect("piped");
        let input = range.stdin();
        let writer = thread::spawn(move || stdin.write_all(input.as_bytes()));
        let mut errors = child.stderr.take().expect("piped");
        let errors = thread::spawn(move || std::io::read_to_string(&mut errors));

        let mut out = BufReader::with_capacity(1 << 16, child.stdout.take().expect("piped"));
        let (mut commit, mut file, mut blob) = (String::new(), String::new(), String::new());
        let mut hunk = Hunk::default();
        let mut line = Vec::new();
        loop {
            line.clear();
            if out.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            if line.ends_with(b"\n") {
                line.pop();
            }
            if hunk.open() {
                if let Some((number, text)) = hunk.take(&line) {
                    each(Change::Added {
                        commit: &commit,
                        file: &file,
                        blob: &blob,
                        line: number,
                        text,
                    });
                }
            } else if let Some(sha) = line.strip_prefix(b"\x01") {
                commit = String::from_utf8_lossy(sha).into_owned();
            } else if line.starts_with(b":") {
                if let Some(name) = new_name(&line) {
                    each(Change::Named {
                        commit: &commit,
                        file: &name,
                    });
                }
            } else if let Some(name) = line.strip_prefix(b"+++ ") {
                file = file_name(name);
            } else if line.starts_with(b"@@") {
                hunk = Hunk::parse(&line).context("git gave a change LastLook cannot read")?;
            } else if let Some(name) = line.strip_prefix(b"diff --cc ") {
                file = file_name(name);
            } else if let Some(blobs) = line.strip_prefix(b"index ") {
                let blobs = String::from_utf8_lossy(blobs);
                let new = blobs.split_once("..").map_or("", |(_, new)| new);
                blob = new.split(' ').next().unwrap_or_default().to_string();
            } else if let Some(names) = line.strip_prefix(b"Binary files ") {
                // A merge says only "Binary files differ", after a "diff --cc" line with the name.
                let names = String::from_utf8_lossy(names);
                if let Some((_, name)) = names.trim_end_matches(" differ").rsplit_once(" and ") {
                    file = file_name(name.as_bytes());
                }
                if !blob.bytes().all(|b| b == b'0') {
                    each(Change::Opaque {
                        commit: &commit,
                        file: &file,
                        blob: &blob,
                    });
                }
            }
        }
        let status = child.wait()?;
        let _ = writer.join();
        if !status.success() {
            let message = errors.join().ok().and_then(Result::ok).unwrap_or_default();
            bail!("git log failed: {}", message.trim());
        }
        Ok(())
    }
}

fn subcommand<'a>(args: &'a [&'a str]) -> &'a str {
    let mut i = 0;
    while let Some(&arg) = args.get(i) {
        if matches!(arg, "-c" | "-C") {
            i += 2;
        } else if arg.starts_with('-') {
            i += 1;
        } else {
            return arg;
        }
    }
    args.first().copied().unwrap_or_default()
}

fn file_name(raw: &[u8]) -> String {
    let name = String::from_utf8_lossy(raw);
    let name = name.trim_end_matches('\t').trim_matches('"');
    name.strip_prefix("b/").unwrap_or(name).to_string()
}

/// Reads a line such as `:100644 100644 1a2b 3c4d R090<tab>old<tab>new`. A merge has a letter for
/// each parent, and the name is only new when none of them had it.
fn new_name(line: &[u8]) -> Option<String> {
    let mut parts = line.split(|b| *b == b'\t');
    let status = parts.next()?.rsplit(|b| *b == b' ').next()?;
    let mut letters = status.iter().filter(|b| b.is_ascii_alphabetic());
    letters
        .all(|b| b"ACR".contains(b))
        .then(|| parts.next_back().map(file_name))?
}

/// Counts down the lines of one hunk, so file content can never be mistaken for a header.
#[derive(Default)]
struct Hunk {
    old: Vec<u64>,
    new: u64,
    line: u64,
}

impl Hunk {
    fn parse(header: &[u8]) -> Option<Self> {
        let header = String::from_utf8_lossy(header);
        // Merges have one extra @ for each extra parent.
        let parents = header
            .bytes()
            .take_while(|b| *b == b'@')
            .count()
            .checked_sub(1)?;
        let mut ranges = header.split(' ').skip(1);
        let mut range = |sign: char| -> Option<(u64, u64)> {
            let text = ranges.next()?.strip_prefix(sign)?;
            let (start, count) = text.split_once(',').unwrap_or((text, "1"));
            Some((start.parse().ok()?, count.parse().ok()?))
        };
        let old = (0..parents)
            .map(|_| range('-').map(|r| r.1))
            .collect::<Option<_>>()?;
        let (line, new) = range('+')?;
        Some(Self { old, new, line })
    }

    fn open(&self) -> bool {
        self.new > 0 || self.old.iter().any(|n| *n > 0)
    }

    fn take<'a>(&mut self, line: &'a [u8]) -> Option<(u64, &'a [u8])> {
        if line.starts_with(b"\\") || line.len() < self.old.len() {
            return None;
        }
        let (marks, text) = line.split_at(self.old.len());
        let removed = marks.contains(&b'-');
        for (left, mark) in self.old.iter_mut().zip(marks) {
            if *mark == b'-' || (!removed && *mark == b' ') {
                *left = left.saturating_sub(1);
            }
        }
        if removed {
            return None;
        }
        self.new = self.new.saturating_sub(1);
        self.line += 1;
        marks.contains(&b'+').then_some((self.line - 1, text))
    }
}
