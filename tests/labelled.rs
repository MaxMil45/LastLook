//! Labelled evaluation set measuring LastLook's misses and false alarms.
//!
//! Labels come from the claims in `README.md`, written before running the tool.
//! Fake keys are assembled at run time from pieces so no key-like string lives in the repo.
//! All people, addresses, folders and repos are made up and isolated in temporary directories.

use lopdf::{Dictionary, Document, Stream, dictionary, text_string};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};
use tempfile::TempDir;
use zip::{ZipWriter, write::SimpleFileOptions};

/// Case IDs currently known to be wrong (miss, wrong finding, wrong strength, or false alarm).
const KNOWN_WRONG: &[&str] = &[];

const PERSONAL_EMAIL: &str = "zofia.kowalska@home-mail.test";
const NOREPLY_EMAIL: &str = "1+zofia@users.noreply.github.com";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    AiCredit,
    Paths,
    FileNames,
    PrivateFiles,
    Email,
    Photos,
    Office,
    Pdf,
    Secrets,
}

impl Kind {
    const ALL: [Kind; 9] = [
        Kind::AiCredit,
        Kind::Paths,
        Kind::FileNames,
        Kind::PrivateFiles,
        Kind::Email,
        Kind::Photos,
        Kind::Office,
        Kind::Pdf,
        Kind::Secrets,
    ];

    fn name(self) -> &'static str {
        match self {
            Kind::AiCredit => "ai_credit",
            Kind::Paths => "paths",
            Kind::FileNames => "file_names",
            Kind::PrivateFiles => "private_files",
            Kind::Email => "email",
            Kind::Photos => "photos",
            Kind::Office => "office",
            Kind::Pdf => "pdf",
            Kind::Secrets => "secrets",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    Stops,
    Warns,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    Warn { finding: &'static str, level: Level },
    Quiet,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Score {
    Found,
    Clean,
    Miss,
    WrongFinding,
    WrongStrength,
    FalseAlarm,
}

impl Score {
    fn label(&self) -> &'static str {
        match self {
            Score::Found => "FOUND",
            Score::Clean => "CLEAN",
            Score::Miss => "MISS",
            Score::WrongFinding => "WRONG FINDING",
            Score::WrongStrength => "WRONG STRENGTH",
            Score::FalseAlarm => "FALSE ALARM",
        }
    }
}

#[derive(Debug, Default)]
struct Outcome {
    /// True when the program exited non-zero or returned a hook `deny`.
    stopped: bool,
    /// True when any finding, warning, or personal-email notice was emitted.
    warned: bool,
    /// Text of stopping findings (above `Warnings:` for CLI, `permissionDecisionReason` for hook).
    stops_text: String,
    /// Text of warning findings (from `Warnings:` onward or personal-email line, or hook notice).
    warns_text: String,
    /// Full combined output for private-text leak checks.
    raw: String,
    /// True when LastLook reported gitleaks / secrets as not checked.
    secrets_unchecked: bool,
}

fn score_case(expect: Expect, out: &Outcome) -> Score {
    match expect {
        Expect::Quiet => {
            if out.stopped || out.warned {
                Score::FalseAlarm
            } else {
                Score::Clean
            }
        }
        Expect::Warn { finding, level } => {
            if !out.stopped && !out.warned {
                return Score::Miss;
            }
            let needle = finding.to_ascii_lowercase();
            let in_stops = out.stopped && out.stops_text.to_ascii_lowercase().contains(&needle);
            let in_warns = out.warned && out.warns_text.to_ascii_lowercase().contains(&needle);
            match level {
                Level::Stops => {
                    if in_stops {
                        Score::Found
                    } else if in_warns {
                        Score::WrongStrength
                    } else {
                        Score::WrongFinding
                    }
                }
                Level::Warns => {
                    if in_warns && !in_stops {
                        Score::Found
                    } else if in_stops {
                        Score::WrongStrength
                    } else {
                        Score::WrongFinding
                    }
                }
            }
        }
    }
}

enum Payload {
    File {
        path: String,
        bytes: Vec<u8>,
    },
    /// Added in commit 1, deleted in commit 2; push checks both commits.
    AddedThenDeleted {
        path: String,
        bytes: Vec<u8>,
    },
    CommitMessage(String),
    CommitAuthor {
        name: String,
        email: String,
    },
    TagMessage(String),
    PublishedText(String),
    Command {
        tool: &'static str,
        input: Value,
        files: Vec<(String, Vec<u8>)>,
    },
}

struct Case {
    id: &'static str,
    kind: Kind,
    expect: Expect,
    /// Override the simulated user name (defaults to "zofia").
    user: &'static str,
    /// Text that must not appear verbatim in LastLook's warning/stop output.
    private_hint: Option<String>,
    payload: Payload,
}

impl Case {
    fn place(&self) -> &'static str {
        match &self.payload {
            Payload::File { .. } => "pushed file",
            Payload::AddedThenDeleted { .. } => "pushed (added then deleted)",
            Payload::CommitMessage(_) => "commit message",
            Payload::CommitAuthor { .. } => "commit author",
            Payload::TagMessage(_) => "tag message",
            Payload::PublishedText(_) => "published text",
            Payload::Command { .. } => "command",
        }
    }
}

// --- Runtime builders for fake secrets (no complete key-like literal in source) ---

fn fake_gh_pat() -> String {
    let mut s = String::new();
    for part in [
        "g", "h", "p", "_", "Ab3", "Cd4", "Ef5", "Gh6", "Ij7", "Kl8", "Mn9", "Op0", "Qr2", "St3",
        "Uv4", "Wx5",
    ] {
        s.push_str(part);
    }
    s
}

fn fake_gh_placeholder() -> String {
    let mut s = String::new();
    s.push('g');
    s.push('h');
    s.push('p');
    s.push('_');
    s.push_str(&"x".repeat(36));
    s
}

fn fake_aws_key() -> String {
    ["AK", "IA", "7K9M", "2P4Q", "8R5S", "3T6V"].concat()
}

fn fake_aws_example() -> String {
    ["AK", "IA", "IOSF", "ODNN", "7EXA", "MPLE"].concat()
}

fn fake_slack_token() -> String {
    [
        "xo",
        "xb",
        "-",
        "123456789012",
        "-",
        "9876543210987",
        "-",
        "aBcDeFgHiJkLmNoPqRsTuVwX",
    ]
    .concat()
}

fn fake_stripe_key() -> String {
    [
        "sk", "_li", "ve_", "51H", "9kL", "2mN", "4pQ", "6rS", "8tU", "0vW", "3xY",
    ]
    .concat()
}

fn fake_pem_private_key() -> String {
    let hdr = ["-----BEGIN ", "RSA ", "PRIVATE ", "KEY-----"].concat();
    let ftr = ["-----END ", "RSA ", "PRIVATE ", "KEY-----"].concat();
    let line1 = "MIIEowIBAAKCAQEAv7x9K2mP4qR6sT8uV0wX2yZ4aB6cD8eF0gH2iJ4kL6mN8oP0";
    let line2 = "qR2sT4uV6wX8yZ0aB2cD4eF6gH8iJ0kL2mN4oP6qR8sT0uV2wX4yZ6aB8cD0eF2g";
    let line3 = "H4iJ6kL8mN0oP2qR4sT6uV8wX0yZ2aB4cD6eF8gH0iJ2kL4mN6oP8qR0sT2uV4wX";
    format!("{hdr}\n{line1}\n{line2}\n{line3}\n{ftr}\n")
}

fn fake_pem_public_key() -> String {
    let hdr = ["-----BEGIN ", "PUBLIC ", "KEY-----"].concat();
    let ftr = ["-----END ", "PUBLIC ", "KEY-----"].concat();
    let line1 = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAv7x9K2mP4qR6sT8uV0wX";
    let line2 = "2yZ4aB6cD8eF0gH2iJ4kL6mN8oP0qR2sT4uV6wX8yZ0aB2cD4eF6gH8iJ0kL2mN4";
    format!("{hdr}\n{line1}\n{line2}\n{ftr}\n")
}

fn utf16le_bom(text: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        out.extend(unit.to_le_bytes());
    }
    out
}

fn utf16le_no_bom(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        out.extend(unit.to_le_bytes());
    }
    out
}

// --- Binary fixture builders (photos, Office, PDF) ---

fn exif(latitude: Option<u32>, serial: Option<&[u8]>, artist: Option<&[u8]>) -> Vec<u8> {
    let mut out = b"II*\0\x08\0\0\0".to_vec();
    let entry = |out: &mut Vec<u8>, tag: u16, kind: u16, count: u32, value: u32| {
        out.extend(tag.to_le_bytes());
        out.extend(kind.to_le_bytes());
        out.extend(count.to_le_bytes());
        out.extend(value.to_le_bytes());
    };
    let mut count = 1u16; // Orientation
    if artist.is_some() {
        count += 1;
    }
    if serial.is_some() {
        count += 1;
    }
    if latitude.is_some() {
        count += 1;
    }
    let ifd_len = 2 + usize::from(count) * 12 + 4;
    let mut tail: Vec<u8> = Vec::new();
    let mut gps_offset = 0u32;
    let mut exif_offset = 0u32;
    let mut artist_offset = 0u32;

    if let Some(name) = artist {
        artist_offset = (8 + ifd_len + tail.len()) as u32;
        tail.extend(name);
        tail.push(0);
    }
    if latitude.is_some() {
        gps_offset = (8 + ifd_len + tail.len()) as u32;
        let nums_offset = gps_offset + 2 + 2 * 12 + 4;
        tail.extend(2_u16.to_le_bytes());
        entry(&mut tail, 1, 2, 2, u32::from(b'N'));
        entry(&mut tail, 2, 5, 3, nums_offset);
        tail.extend([0; 4]);
        for n in [latitude.unwrap_or(0), 1, 0, 1, 0, 1] {
            tail.extend(n.to_le_bytes());
        }
    }
    if let Some(sn) = serial {
        exif_offset = (8 + ifd_len + tail.len()) as u32;
        let sn_offset = exif_offset + 2 + 12 + 4;
        tail.extend(1_u16.to_le_bytes());
        entry(&mut tail, 0xa431, 2, (sn.len() + 1) as u32, sn_offset);
        tail.extend([0; 4]);
        tail.extend(sn);
        tail.push(0);
    }

    out.extend(count.to_le_bytes());
    entry(&mut out, 0x0112, 3, 1, 6); // Orientation = 6
    if let Some(name) = artist {
        entry(&mut out, 0x013b, 2, (name.len() + 1) as u32, artist_offset);
    }
    if serial.is_some() {
        entry(&mut out, 0x8769, 4, 1, exif_offset);
    }
    if latitude.is_some() {
        entry(&mut out, 0x8825, 4, 1, gps_offset);
    }
    out.extend([0; 4]);
    out.extend(tail);
    out
}

fn jpeg(details: &[u8]) -> Vec<u8> {
    let segment = |kind: u8, body: &[u8]| {
        let size = u16::try_from(body.len() + 2).unwrap().to_be_bytes();
        [&[0xff, kind], &size[..], body].concat()
    };
    [
        vec![0xff, 0xd8],
        segment(0xe0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0"),
        segment(0xe1, &[b"Exif\0\0", details].concat()),
        segment(0xe2, b"ICC_PROFILE\0\x01\x01colours"),
        segment(0xda, &[1, 1, 0, 0, 63, 0]),
        b"picture".to_vec(),
        vec![0xff, 0xd9],
    ]
    .concat()
}

fn png(extra_chunks: &[(&[u8], &[u8])]) -> Vec<u8> {
    let chunk = |kind: &[u8], body: &[u8]| {
        let both = [kind, body].concat();
        let size = u32::try_from(body.len()).unwrap().to_be_bytes();
        [&size[..], &both, &crc32fast::hash(&both).to_be_bytes()].concat()
    };
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    out.extend(chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]));
    for (k, v) in extra_chunks {
        out.extend(chunk(k, v));
    }
    out.extend(chunk(b"IDAT", b"picture"));
    out.extend(chunk(b"IEND", b""));
    out
}

fn webp(details: Option<&[u8]>) -> Vec<u8> {
    let chunk = |kind: &[u8], body: &[u8]| {
        let size = u32::try_from(body.len()).unwrap().to_le_bytes();
        let gap: &[u8] = if body.len() % 2 == 1 { &[0] } else { &[] };
        [kind, &size, body, gap].concat()
    };
    let mut body = [
        b"WEBP".to_vec(),
        chunk(b"VP8X", &[0b1000, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        chunk(b"VP8 ", b"picture"),
    ]
    .concat();
    if let Some(d) = details {
        body.extend(chunk(b"EXIF", d));
    }
    [
        b"RIFF".to_vec(),
        u32::try_from(body.len()).unwrap().to_le_bytes().to_vec(),
        body,
    ]
    .concat()
}

/// A HEIC file laid out as phones write it: `meta` says where the Exif item is, `mdat` holds it.
fn heic(details: &[u8]) -> Vec<u8> {
    let boxed = |kind: &[u8], body: &[u8]| {
        let size = u32::try_from(body.len() + 8).unwrap().to_be_bytes();
        [&size[..], kind, body].concat()
    };
    let item = [&[0, 0, 0, 6][..], b"Exif\0\0", details].concat();
    let ftyp = boxed(b"ftyp", b"heic\0\0\0\0mif1heic");
    let meta = |offset: u32| {
        let hdlr = boxed(b"hdlr", b"\0\0\0\0\0\0\0\0pict\0\0\0\0\0\0\0\0\0\0\0\0\0");
        let infe = boxed(b"infe", b"\x02\0\0\0\0\x01\0\0Exif\0");
        let iinf = boxed(b"iinf", &[&[0, 0, 0, 0, 0, 1], &infe[..]].concat());
        let length = u32::try_from(item.len()).unwrap();
        // Version 0, 4-byte offsets and lengths, one item (id 1) in one piece.
        let mut place = vec![0, 0, 0, 0, 0x44, 0, 0, 1, 0, 1, 0, 0, 0, 1];
        place.extend(offset.to_be_bytes());
        place.extend(length.to_be_bytes());
        let iloc = boxed(b"iloc", &place);
        boxed(b"meta", &[&[0; 4], &hdlr[..], &iinf, &iloc].concat())
    };
    let start = u32::try_from(ftyp.len() + meta(0).len() + 8).unwrap();
    [ftyp, meta(start), boxed(b"mdat", &item)].concat()
}

fn office(parts: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = ZipWriter::new(std::io::Cursor::new(vec![]));
    for (name, body) in [("[Content_Types].xml", b"<Types/>".as_slice())]
        .iter()
        .chain(parts)
    {
        zip.start_file(*name, SimpleFileOptions::default()).unwrap();
        zip.write_all(body).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn word(body: &str) -> Vec<u8> {
    let xml = format!(r#"<w:document xmlns:w="w"><w:body><w:p>{body}</w:p></w:body></w:document>"#);
    office(&[("word/document.xml", xml.as_bytes())])
}

fn pdf(content: &[u8], more: impl FnOnce(&mut Document, &mut Dictionary)) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages = doc.new_object_id();
    let font = doc.add_object(dictionary! {
        "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica",
        "Encoding" => "WinAnsiEncoding",
    });
    let stream = doc.add_object(Stream::new(dictionary! {}, content.to_vec()));
    let mut page = dictionary! {
        "Type" => "Page", "Parent" => pages, "Contents" => stream,
        "MediaBox" => vec![0.into(), 0.into(), 100.into(), 100.into()],
        "Resources" => dictionary! { "Font" => dictionary! { "F1" => font } },
    };
    let catalog = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
    doc.trailer.set("Root", catalog);
    more(&mut doc, &mut page);
    let page = doc.add_object(page);
    let kids = dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1 };
    doc.objects.insert(pages, kids.into());
    let mut out = vec![];
    doc.save_to(&mut out).unwrap();
    out
}

fn pdf_annot(subtype: &str, text: &str) -> Vec<u8> {
    pdf(b"", |_, page| {
        let mark = dictionary! {
            "Type" => "Annot", "Subtype" => subtype, "Contents" => text_string(text),
            "Rect" => vec![0.into(), 0.into(), 9.into(), 9.into()],
        };
        page.set("Annots", vec![mark.into()]);
    })
}

fn embedded_file_spec(doc: &mut Document) -> lopdf::Object {
    let f = doc.add_object(Stream::new(dictionary! {}, b"attached".to_vec()));
    doc.add_object(dictionary! {
        "Type" => "Filespec",
        "F" => text_string("extra.txt"),
        "EF" => dictionary! { "F" => f },
    })
    .into()
}

fn file_case(id: &'static str, kind: Kind, expect: Expect, path: &str, body: &[u8]) -> Case {
    Case {
        id,
        kind,
        expect,
        user: "zofia",
        private_hint: None,
        payload: Payload::File {
            path: path.into(),
            bytes: body.to_vec(),
        },
    }
}

fn warn(finding: &'static str, level: Level) -> Expect {
    Expect::Warn { finding, level }
}

fn build_cases() -> Vec<Case> {
    let pat = fake_gh_pat();
    let pat_placeholder = fake_gh_placeholder();
    let aws = fake_aws_key();
    let aws_example = fake_aws_example();
    let slack = fake_slack_token();
    let stripe = fake_stripe_key();
    let pem_private = fake_pem_private_key();
    let pem_public = fake_pem_public_key();
    let bash = |cmd: String| Payload::Command {
        tool: "Bash",
        input: serde_json::json!({ "command": cmd }),
        files: vec![],
    };
    let long_minified = format!(
        "var a={};var p='/home/zofia/bundle.js';var b={};",
        "\"x\",".repeat(300),
        "\"y\",".repeat(300)
    );
    let long_base64 = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==\n";
    let base64_blob = format!(
        "{}\n",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".repeat(4)
    );
    let gps_exif = exif(Some(51), None, None);
    let gps_jpg = jpeg(&gps_exif);

    vec![
        // --- AI credit (original 16 + 7 new = 23) ---
        Case {
            id: "credit-01",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage(
                "Add feature\n\nCo-authored-by: Claude <noreply@anthropic.com>".into(),
            ),
        },
        Case {
            id: "credit-02",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage(
                "Update docs\n\nGenerated with [Claude Code](https://claude.com/claude-code)"
                    .into(),
            ),
        },
        Case {
            id: "credit-03",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage(
                "Refactor loop\n\nCo-authored-by: GitHub Copilot <noreply@github.com>".into(),
            ),
        },
        Case {
            id: "credit-04",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage(
                "Fix typo\n\nCo-authored-by: Cursor <cursoragent@cursor.com>".into(),
            ),
        },
        Case {
            id: "credit-05",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage(
                "Add test\n\nCo-authored-by: Codex <codex@openai.com>".into(),
            ),
        },
        Case {
            id: "credit-06",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: Payload::PublishedText("Fix bug\n\nGenerated with Claude Code\n".into()),
        },
        Case {
            id: "credit-07",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: bash(
                "gh pr create --title \"Fix\" --body \"Co-authored-by: Claude <noreply@anthropic.com>\""
                    .into(),
            ),
        },
        Case {
            id: "credit-08",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitAuthor {
                name: "Claude".into(),
                email: "noreply@anthropic.com".into(),
            },
        },
        Case {
            id: "credit-09",
            kind: Kind::AiCredit,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage("Fix Claude parser".into()),
        },
        Case {
            id: "credit-10",
            kind: Kind::AiCredit,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage("Document Copilot integration".into()),
        },
        Case {
            id: "credit-11",
            kind: Kind::AiCredit,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage(
                "Pair work\n\nCo-authored-by: Alex Example <alex@example.com>".into(),
            ),
        },
        file_case(
            "credit-12",
            Kind::AiCredit,
            Expect::Quiet,
            "docs/notes.md",
            b"Example footer: Co-authored-by: Claude <noreply@anthropic.com>\n",
        ),
        file_case(
            "credit-13",
            Kind::AiCredit,
            Expect::Quiet,
            "CHANGELOG.md",
            b"Discussed Generated with Claude Code in docs\n",
        ),
        Case {
            id: "credit-14",
            kind: Kind::AiCredit,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: Payload::PublishedText(
                "Added a cursor animation and copilot mode toggle.\n".into(),
            ),
        },
        Case {
            id: "credit-15",
            kind: Kind::AiCredit,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage("Update cursor position handling".into()),
        },
        Case {
            id: "credit-16",
            kind: Kind::AiCredit,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: bash("gh pr view 12 --comments".into()),
        },
        // New harder AI credit cases
        Case {
            id: "credit-17",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage(
                "Add test\n\nCo-authored-by: Aider <aider@aider.chat>".into(),
            ),
        },
        Case {
            id: "credit-18",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage(
                "Refactor\n\nCo-authored-by: Gemini <noreply@google.com>".into(),
            ),
        },
        Case {
            id: "credit-19",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage(
                "Fix bug\n\nCO-AUTHORED-BY: CLAUDE <noreply@anthropic.com>".into(),
            ),
        },
        Case {
            id: "credit-20",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage(
                "Update README\n\n  \u{1F916} Generated with Claude Code".into(),
            ),
        },
        Case {
            id: "credit-21",
            kind: Kind::AiCredit,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage(
                "Pair work\n\nCo-authored-by: Claude Example <claude@example.com>".into(),
            ),
        },
        Case {
            id: "credit-22",
            kind: Kind::AiCredit,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage(
                "Docs: explain why \"Generated with Claude Code\" is flagged".into(),
            ),
        },
        Case {
            id: "credit-23",
            kind: Kind::AiCredit,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: Payload::PublishedText(
                "commit e1359f8\nAuthor: Alex Example <alex@example.com>\nDate: Fri Dec 25 2026\n\n    Fix parser\n"
                    .into(),
            ),
        },
        Case {
            id: "credit-24",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage("Speed up search\n\nAmp-Thread-ID: https://ampcode.com/threads/T-0000\nCo-authored-by: Amp <amp@ampcode.com>".into()),
        },
        Case {
            id: "credit-25",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: Payload::PublishedText("Adds a search box.\n\nGenerated with [opencode](https://opencode.ai)\n".into()),
        },
        Case {
            id: "credit-26",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage("Add tests\n\nCo-authored-by: Junie <junie@jetbrains.com>".into()),
        },
        Case {
            id: "credit-27",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage("Fix parser\n\nSigned-off-by: Claude <noreply@anthropic.com>".into()),
        },
        Case {
            id: "credit-28",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: Payload::PublishedText("Adds a search box.\n\nThis PR was generated with Claude Code\n".into()),
        },
        Case {
            id: "credit-29",
            kind: Kind::AiCredit,
            expect: warn("is credited", Level::Stops),
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage("Fix parser\n\nGenerated with Claude Opus 5.6".into()),
        },
        Case {
            id: "credit-30",
            kind: Kind::AiCredit,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage("Fix parser\n\nSigned-off-by: Claude Monet <claude@example.com>".into()),
        },
        Case {
            id: "credit-31",
            kind: Kind::AiCredit,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage("Fix import\n\nCo-authored-by: Someone Else <noreply@google.com>".into()),
        },
        Case {
            id: "credit-32",
            kind: Kind::AiCredit,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: Payload::PublishedText("The sound was made with Amp modelling tools.\nMade with Amp modelling tools\n".into()),
        },
        Case {
            id: "credit-33",
            kind: Kind::AiCredit,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: Payload::PublishedText("This chapter was written by Claude Monet\n".into()),
        },

        // --- Paths (original 14 + 21 new = 35) ---
        Case {
            id: "path-01",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("Users\\zofia".into()),
            payload: Payload::File {
                path: "src/config.rs".into(),
                bytes: b"let p = \"C:\\Users\\zofia\\projects\\app\\main.rs\";\n".to_vec(),
            },
        },
        Case {
            id: "path-02",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("/home/zofia".into()),
            payload: Payload::File {
                path: "setup.sh".into(),
                bytes: b"cp /home/zofia/.config/tool.toml .\n".to_vec(),
            },
        },
        Case {
            id: "path-03",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("/Users/zofia".into()),
            payload: Payload::File {
                path: "notes.txt".into(),
                bytes: b"See /Users/zofia/Desktop/notes.txt\n".to_vec(),
            },
        },
        Case {
            id: "path-04",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("Users\\zofia".into()),
            payload: Payload::File {
                path: "out.log".into(),
                bytes: utf16le_bom("Error in C:\\Users\\zofia\\secret\\log.txt\r\n"),
            },
        },
        Case {
            id: "path-05",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("Users/zofia".into()),
            payload: Payload::File {
                path: "paths.txt".into(),
                bytes: b"root = C:/Users/zofia/work/file.txt\n".to_vec(),
            },
        },
        Case {
            id: "path-06",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("/home/zofia".into()),
            payload: Payload::CommitMessage("Move config from /home/zofia/app".into()),
        },
        Case {
            id: "path-07",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("/home/zofia".into()),
            payload: bash(
                "if true; then gh issue create --title \"Bug\" --body \"See /home/zofia/dev/out.log\"; fi"
                    .into(),
            ),
        },
        file_case(
            "path-08",
            Kind::Paths,
            Expect::Quiet,
            "docs/win.md",
            b"Example: C:\\Users\\alex\\dev\\app\n",
        ),
        file_case(
            "path-09",
            Kind::Paths,
            Expect::Quiet,
            "docs/linux.md",
            b"Config lives at /home/user/project/README.md\n",
        ),
        file_case(
            "path-10",
            Kind::Paths,
            Expect::Quiet,
            "docs/mac.md",
            b"Open /Users/you/Documents/guide.txt\n",
        ),
        file_case(
            "path-11",
            Kind::Paths,
            Expect::Quiet,
            "docs/ci.md",
            b"Built in /home/runner/work/repo/repo\n",
        ),
        file_case(
            "path-12",
            Kind::Paths,
            Expect::Quiet,
            "docs/url.md",
            b"Profile: https://example.com/users/zofia/profile\n",
        ),
        Case {
            id: "path-13",
            kind: Kind::Paths,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: Payload::PublishedText(
                "Install into /Users/jane/app or C:\\Users\\me\\app\n".into(),
            ),
        },
        Case {
            id: "path-14",
            kind: Kind::Paths,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: bash(
                "gh pr create --title \"Docs\" --body \"See /home/user/docs for setup\"".into(),
            ),
        },
        // New harder path cases
        Case {
            id: "path-15",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("/home/zofia".into()),
            payload: Payload::AddedThenDeleted {
                path: "temp.txt".into(),
                bytes: b"dir=/home/zofia/private\n".to_vec(),
            },
        },
        Case {
            id: "path-16",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("Users\\zofia".into()),
            payload: Payload::File {
                path: "no-bom.log".into(),
                bytes: utf16le_no_bom("Log from C:\\Users\\zofia\\app\r\n"),
            },
        },
        Case {
            id: "path-17",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("Users\\\\zofia".into()),
            payload: Payload::File {
                path: "settings.json".into(),
                bytes: b"{\"root\":\"C:\\\\Users\\\\zofia\\\\app\"}\n".to_vec(),
            },
        },
        Case {
            id: "path-18",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("Users/zofia".into()),
            payload: Payload::File {
                path: "link.md".into(),
                bytes: b"See file:///C:/Users/zofia/app/index.html\n".to_vec(),
            },
        },
        Case {
            id: "path-19",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("/c/Users/zofia".into()),
            payload: Payload::File {
                path: "gitbash.sh".into(),
                bytes: b"cd /c/Users/zofia/app\n".to_vec(),
            },
        },
        Case {
            id: "path-20",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("/mnt/c/Users/zofia".into()),
            payload: Payload::File {
                path: "wsl.sh".into(),
                bytes: b"cd /mnt/c/Users/zofia/app\n".to_vec(),
            },
        },
        Case {
            id: "path-21",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("users\\ZOFIA".into()),
            payload: Payload::File {
                path: "upper.txt".into(),
                bytes: b"path = c:\\users\\ZOFIA\\dev\n".to_vec(),
            },
        },
        Case {
            id: "path-22",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("/home/zofia".into()),
            payload: Payload::File {
                path: "eol.txt".into(),
                bytes: b"HOME=/home/zofia\n".to_vec(),
            },
        },
        Case {
            id: "path-23",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia.kowalska",
            private_hint: Some("zofia.kowalska".into()),
            payload: Payload::File {
                path: "dotuser.txt".into(),
                bytes: b"C:\\Users\\zofia.kowalska\\app\n".to_vec(),
            },
        },
        Case {
            id: "path-24",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "Zofia Kowalska",
            private_hint: Some("Zofia Kowalska".into()),
            payload: Payload::File {
                path: "spaceuser.txt".into(),
                bytes: b"C:\\Users\\Zofia Kowalska\\app\n".to_vec(),
            },
        },
        Case {
            id: "path-25",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("/home/zofia".into()),
            payload: Payload::File {
                path: "bundle.min.js".into(),
                bytes: long_minified.into_bytes(),
            },
        },
        Case {
            id: "path-26",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("/home/zofia".into()),
            payload: Payload::File {
                path: "analysis.ipynb".into(),
                bytes: br#"{"cells":[{"cell_type":"code","source":["df = read('/home/zofia/data.csv')\n"]}]}"#
                    .to_vec(),
            },
        },
        Case {
            id: "path-27",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("/Users/zofia".into()),
            payload: Payload::File {
                path: "trace.txt".into(),
                bytes: b"Error: boom\n    at main (/Users/zofia/app/src/index.js:12:4)\n".to_vec(),
            },
        },
        Case {
            id: "path-28",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("/home/zofia".into()),
            payload: Payload::Command {
                tool: "Bash",
                input: serde_json::json!({ "command": "gh pr create --title \"Fix\" --body-file pr_body.md" }),
                files: vec![("pr_body.md".into(), b"Repro: /home/zofia/app\n".to_vec())],
            },
        },
        Case {
            id: "path-29",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("/home/zofia".into()),
            payload: bash(
                "gh pr create --title \"Fix\" --body-file - <<'EOF'\nRepro: /home/zofia/app\nEOF"
                    .into(),
            ),
        },
        Case {
            id: "path-30",
            kind: Kind::Paths,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("Users\\zofia".into()),
            payload: Payload::Command {
                tool: "PowerShell",
                input: serde_json::json!({
                    "command": "gh pr create --title \"Fix\" --body \"See C:\\Users\\zofia\\app\""
                }),
                files: vec![],
            },
        },
        file_case(
            "path-31",
            Kind::Paths,
            Expect::Quiet,
            "docs/other.md",
            b"Folder: /home/zofiawski/app\n",
        ),
        Case {
            id: "path-32",
            kind: Kind::Paths,
            expect: Expect::Quiet,
            user: "grace",
            private_hint: None,
            payload: Payload::File {
                path: "docs/prose.md".into(),
                bytes: b"She handled the error with grace and poise.\n".to_vec(),
            },
        },
        file_case(
            "path-33",
            Kind::Paths,
            Expect::Quiet,
            "docs/ubuntu.md",
            b"Default dir: /home/ubuntu/app\n",
        ),
        file_case(
            "path-34",
            Kind::Paths,
            Expect::Quiet,
            "docs/shared.md",
            b"Shared macOS folder: /Users/Shared/app\n",
        ),
        file_case(
            "path-35",
            Kind::Paths,
            Expect::Quiet,
            "docs/public.md",
            b"Public Windows folder: C:\\Users\\Public\\app\n",
        ),

        // --- File names (original 10 + 1 new = 11) ---
        file_case(
            "name-01",
            Kind::FileNames,
            warn("Your username in a file name", Level::Warns),
            "notes-zofia.txt",
            b"hi\n",
        ),
        file_case(
            "name-02",
            Kind::FileNames,
            warn("Your username in a folder name", Level::Warns),
            "zofia/todo.txt",
            b"hi\n",
        ),
        file_case(
            "name-03",
            Kind::FileNames,
            warn("Your username in a file name", Level::Warns),
            "backup_Zofia_2026.txt",
            b"hi\n",
        ),
        file_case(
            "name-04",
            Kind::FileNames,
            warn("Your username in a file name", Level::Warns),
            "docs/zofia-setup.md",
            b"hi\n",
        ),
        file_case(
            "name-05",
            Kind::FileNames,
            warn("Your username in a file name", Level::Warns),
            "config.zofia.toml",
            b"a = 1\n",
        ),
        file_case(
            "name-06",
            Kind::FileNames,
            Expect::Quiet,
            "docs/alex-notes.txt",
            b"hi\n",
        ),
        file_case(
            "name-07",
            Kind::FileNames,
            Expect::Quiet,
            "docs/mark-and-grace.md",
            b"Will may rose to bill the grace mark.\n",
        ),
        file_case(
            "name-08",
            Kind::FileNames,
            Expect::Quiet,
            "docs/sofia-design.md",
            b"hi\n",
        ),
        Case {
            id: "name-09",
            kind: Kind::FileNames,
            expect: Expect::Quiet,
            user: "bob",
            private_hint: None,
            payload: Payload::File {
                path: "notes-bob.txt".into(),
                bytes: b"hi\n".to_vec(),
            },
        },
        Case {
            id: "name-10",
            kind: Kind::FileNames,
            expect: Expect::Quiet,
            user: "admin",
            private_hint: None,
            payload: Payload::File {
                path: "admin/settings.md".into(),
                bytes: b"hi\n".to_vec(),
            },
        },
        file_case(
            "name-11",
            Kind::FileNames,
            Expect::Quiet,
            "docs/zofiawski-notes.md",
            b"hi\n",
        ),

        // --- Private files (original 12 + 4 new = 16) ---
        file_case(
            "priv-01",
            Kind::PrivateFiles,
            warn(".env file", Level::Warns),
            ".env",
            b"APP_MODE=local\n",
        ),
        file_case(
            "priv-02",
            Kind::PrivateFiles,
            warn(".env file", Level::Warns),
            "config/.env.local",
            b"PORT=3000\n",
        ),
        file_case(
            "priv-03",
            Kind::PrivateFiles,
            warn("Private key file", Level::Warns),
            "keys/id_rsa",
            b"placeholder\n",
        ),
        file_case(
            "priv-04",
            Kind::PrivateFiles,
            warn("Private key file", Level::Warns),
            "keys/id_ed25519",
            b"placeholder\n",
        ),
        file_case(
            "priv-05",
            Kind::PrivateFiles,
            warn("Personal AI assistant settings", Level::Warns),
            ".claude/settings.local.json",
            b"{\"permissions\":{}}\n",
        ),
        file_case(
            "priv-06",
            Kind::PrivateFiles,
            warn("AI assistant sign-in", Level::Warns),
            ".codex/auth.json",
            b"{\"ok\":true}\n",
        ),
        file_case(
            "priv-07",
            Kind::PrivateFiles,
            Expect::Quiet,
            ".env.example",
            b"PORT=3000\n",
        ),
        file_case(
            "priv-08",
            Kind::PrivateFiles,
            Expect::Quiet,
            ".env.sample",
            b"PORT=3000\n",
        ),
        file_case(
            "priv-09",
            Kind::PrivateFiles,
            Expect::Quiet,
            "CLAUDE.md",
            b"# Guidelines\n",
        ),
        file_case(
            "priv-10",
            Kind::PrivateFiles,
            Expect::Quiet,
            "AGENTS.md",
            b"# Guidelines\n",
        ),
        file_case(
            "priv-11",
            Kind::PrivateFiles,
            Expect::Quiet,
            "keys/id_rsa.pub",
            b"ssh-rsa AAA example\n",
        ),
        file_case(
            "priv-12",
            Kind::PrivateFiles,
            Expect::Quiet,
            "docs/dotenv-guide.md",
            b"Use .env locally\n",
        ),
        file_case(
            "priv-13",
            Kind::PrivateFiles,
            warn("AI assistant chat history", Level::Warns),
            ".claude/history.jsonl",
            b"{\"display\":\"hi\"}\n",
        ),
        file_case(
            "priv-14",
            Kind::PrivateFiles,
            warn("AI assistant chat history", Level::Warns),
            ".codex/history.jsonl",
            b"{\"display\":\"hi\"}\n",
        ),
        file_case(
            "priv-15",
            Kind::PrivateFiles,
            warn(".env file", Level::Warns),
            ".env.production",
            b"NODE_ENV=production\n",
        ),
        file_case(
            "priv-16",
            Kind::PrivateFiles,
            Expect::Quiet,
            ".env.template",
            b"PORT=3000\n",
        ),

        // --- Email (original 16 + 5 new = 21) ---
        Case {
            id: "email-01",
            kind: Kind::Email,
            expect: warn("personal email", Level::Warns),
            user: "zofia",
            private_hint: Some(PERSONAL_EMAIL.into()),
            payload: Payload::CommitAuthor {
                name: "Zofia".into(),
                email: PERSONAL_EMAIL.into(),
            },
        },
        Case {
            id: "email-02",
            kind: Kind::Email,
            expect: warn("personal email", Level::Warns),
            user: "zofia",
            private_hint: Some(PERSONAL_EMAIL.into()),
            payload: Payload::File {
                path: "notes.txt".into(),
                bytes: format!("Contact: {PERSONAL_EMAIL}\n").into_bytes(),
            },
        },
        Case {
            id: "email-03",
            kind: Kind::Email,
            expect: warn("personal email", Level::Warns),
            user: "zofia",
            private_hint: Some(PERSONAL_EMAIL.into()),
            payload: Payload::File {
                path: "src/header.rs".into(),
                bytes: format!("// {}\n", PERSONAL_EMAIL.to_uppercase()).into_bytes(),
            },
        },
        Case {
            id: "email-04",
            kind: Kind::Email,
            expect: warn("personal email", Level::Warns),
            user: "zofia",
            private_hint: Some(PERSONAL_EMAIL.into()),
            payload: Payload::CommitMessage(format!("Reply to {PERSONAL_EMAIL}")),
        },
        Case {
            id: "email-05",
            kind: Kind::Email,
            expect: warn("personal email", Level::Warns),
            user: "zofia",
            private_hint: Some(PERSONAL_EMAIL.into()),
            payload: Payload::TagMessage(format!("Release notes: contact {PERSONAL_EMAIL}")),
        },
        Case {
            id: "email-06",
            kind: Kind::Email,
            expect: warn("personal email", Level::Warns),
            user: "zofia",
            private_hint: Some(PERSONAL_EMAIL.into()),
            payload: Payload::PublishedText(format!("Reach me at {PERSONAL_EMAIL}\n")),
        },
        Case {
            id: "email-07",
            kind: Kind::Email,
            expect: warn("personal email", Level::Warns),
            user: "zofia",
            private_hint: Some(PERSONAL_EMAIL.into()),
            payload: bash(format!("gh pr comment 7 --body \"Email {PERSONAL_EMAIL}\"")),
        },
        Case {
            id: "email-08",
            kind: Kind::Email,
            expect: warn("personal email", Level::Warns),
            user: "zofia",
            private_hint: Some(PERSONAL_EMAIL.into()),
            payload: Payload::File {
                path: "README.md".into(),
                bytes: format!("Email: {PERSONAL_EMAIL}\n").into_bytes(),
            },
        },
        file_case(
            "email-09",
            Kind::Email,
            Expect::Quiet,
            "docs/contact.md",
            b"Send feedback to alice@example.com\n",
        ),
        Case {
            id: "email-10",
            kind: Kind::Email,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitAuthor {
                name: "Zofia".into(),
                email: NOREPLY_EMAIL.into(),
            },
        },
        file_case(
            "email-11",
            Kind::Email,
            Expect::Quiet,
            "LICENSE",
            format!("MIT License\nCopyright 2026 Zofia <{PERSONAL_EMAIL}>\n").as_bytes(),
        ),
        file_case(
            "email-12",
            Kind::Email,
            Expect::Quiet,
            "AUTHORS",
            format!("Zofia <{PERSONAL_EMAIL}>\n").as_bytes(),
        ),
        file_case(
            "email-13",
            Kind::Email,
            Expect::Quiet,
            "Cargo.toml",
            format!("[package]\nname = \"demo\"\nauthors = [\"Zofia <{PERSONAL_EMAIL}>\"]\n")
                .as_bytes(),
        ),
        file_case(
            "email-14",
            Kind::Email,
            Expect::Quiet,
            "Cargo.lock",
            format!("# {PERSONAL_EMAIL}\nversion = 4\n").as_bytes(),
        ),
        Case {
            id: "email-15",
            kind: Kind::Email,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage(format!(
                "Fix typo\n\nSigned-off-by: Zofia <{PERSONAL_EMAIL}>"
            )),
        },
        file_case(
            "email-16",
            Kind::Email,
            Expect::Quiet,
            "docs/support.md",
            b"support@example.org and noreply@example.com\n",
        ),
        // New harder email cases
        Case {
            id: "email-17",
            kind: Kind::Email,
            expect: warn("personal email", Level::Warns),
            user: "zofia",
            private_hint: Some(PERSONAL_EMAIL.into()),
            payload: Payload::File {
                path: "contact.json".into(),
                bytes: format!("{{\"contact\":\"{PERSONAL_EMAIL}\"}}\n").into_bytes(),
            },
        },
        Case {
            id: "email-18",
            kind: Kind::Email,
            expect: warn("personal email", Level::Warns),
            user: "zofia",
            private_hint: Some(PERSONAL_EMAIL.into()),
            payload: Payload::File {
                path: "link.html".into(),
                bytes: b"<a href=\"mailto:zofia.kowalska%40home-mail.test\">Mail</a>\n".to_vec(),
            },
        },
        Case {
            id: "email-19",
            kind: Kind::Email,
            expect: warn("personal email", Level::Warns),
            user: "zofia",
            private_hint: Some(PERSONAL_EMAIL.into()),
            payload: Payload::File {
                path: "quoted.txt".into(),
                bytes: format!("owner = \"{PERSONAL_EMAIL}\"\n").into_bytes(),
            },
        },
        file_case(
            "email-20",
            Kind::Email,
            Expect::Quiet,
            "docs/team.md",
            b"Colleague: colleague@home-mail.test\n",
        ),
        file_case(
            "email-21",
            Kind::Email,
            Expect::Quiet,
            "docs/other-email.md",
            format!("Alias: not-{PERSONAL_EMAIL}\n").as_bytes(),
        ),

        // --- Photos (original 8 + 3 new = 11) ---
        file_case(
            "photo-01",
            Kind::Photos,
            warn("Location where a photo was taken", Level::Stops),
            "trip.jpg",
            &gps_jpg,
        ),
        file_case(
            "photo-02",
            Kind::Photos,
            warn("Location where a photo was taken", Level::Stops),
            "shot.png",
            &png(&[(b"eXIf", &gps_exif)]),
        ),
        file_case(
            "photo-03",
            Kind::Photos,
            warn("Location where a photo was taken", Level::Stops),
            "pic.webp",
            &webp(Some(&gps_exif)),
        ),
        file_case(
            "photo-04",
            Kind::Photos,
            warn("Camera serial number", Level::Warns),
            "camera.jpg",
            &jpeg(&exif(None, Some(b"SN98765"), None)),
        ),
        file_case(
            "photo-05",
            Kind::Photos,
            Expect::Quiet,
            "clean.jpg",
            &jpeg(&exif(None, None, None)),
        ),
        file_case("photo-06", Kind::Photos, Expect::Quiet, "clean.png", &png(&[])),
        file_case(
            "photo-07",
            Kind::Photos,
            Expect::Quiet,
            "clean.webp",
            &webp(None),
        ),
        file_case(
            "photo-08",
            Kind::Photos,
            Expect::Quiet,
            "icon.png",
            &png(&[(b"sRGB", &[0])]),
        ),
        file_case(
            "photo-09",
            Kind::Photos,
            warn("Location where a photo was taken", Level::Stops),
            "scan.tif",
            &gps_exif,
        ),
        file_case(
            "photo-10",
            Kind::Photos,
            warn("Location where a photo was taken", Level::Stops),
            "phone.heic",
            &heic(&gps_exif),
        ),
        file_case(
            "photo-12",
            Kind::Photos,
            Expect::Quiet,
            "clean.heic",
            &heic(&exif(None, None, None)),
        ),
        file_case(
            "photo-11",
            Kind::Photos,
            warn("Name saved in a photo", Level::Warns),
            "portrait.jpg",
            &jpeg(&exif(None, None, Some(b"Zofia Kowalska"))),
        ),

        // --- Office (original 10 + 4 new = 14) ---
        file_case(
            "office-01",
            Kind::Office,
            warn("Tracked changes", Level::Stops),
            "draft.docx",
            &word("<w:ins><w:r><w:t>added</w:t></w:r></w:ins>"),
        ),
        file_case(
            "office-02",
            Kind::Office,
            warn("Comments", Level::Stops),
            "review.docx",
            &office(&[
                ("word/document.xml", b"<w:document/>"),
                (
                    "word/comments.xml",
                    b"<w:comments><w:comment><w:p><w:r><w:t>check</w:t></w:r></w:p></w:comment></w:comments>",
                ),
            ]),
        ),
        file_case(
            "office-03",
            Kind::Office,
            warn("Author name", Level::Warns),
            "report.docx",
            &office(&[
                ("word/document.xml", b"<w:document/>"),
                (
                    "docProps/core.xml",
                    b"<cp:coreProperties><dc:creator>Zofia</dc:creator></cp:coreProperties>",
                ),
            ]),
        ),
        file_case(
            "office-04",
            Kind::Office,
            warn("Hidden sheet or slide", Level::Warns),
            "data.xlsx",
            &office(&[(
                "xl/workbook.xml",
                br#"<workbook><sheets><sheet name="Public" sheetId="1"/><sheet name="Hidden" sheetId="2" state="hidden"/></sheets></workbook>"#,
            )]),
        ),
        file_case(
            "office-05",
            Kind::Office,
            warn("Speaker notes", Level::Warns),
            "deck.pptx",
            &office(&[
                ("ppt/slides/slide1.xml", b"<p:sld/>"),
                (
                    "ppt/notesSlides/notesSlide1.xml",
                    b"<p:notes><a:t>remind team</a:t></p:notes>",
                ),
            ]),
        ),
        file_case(
            "office-06",
            Kind::Office,
            Expect::Quiet,
            "clean.docx",
            &word("<w:r><w:t>hello</w:t></w:r>"),
        ),
        file_case(
            "office-07",
            Kind::Office,
            Expect::Quiet,
            "clean.xlsx",
            &office(&[(
                "xl/workbook.xml",
                br#"<workbook><sheets><sheet name="Public" sheetId="1"/></sheets></workbook>"#,
            )]),
        ),
        file_case(
            "office-08",
            Kind::Office,
            Expect::Quiet,
            "clean.pptx",
            &office(&[("ppt/slides/slide1.xml", b"<p:sld/>")]),
        ),
        file_case(
            "office-09",
            Kind::Office,
            Expect::Quiet,
            "doc_notes.docx",
            &word("<w:r><w:t>How to add a comment or tracked change</w:t></w:r>"),
        ),
        file_case(
            "office-10",
            Kind::Office,
            Expect::Quiet,
            "readme.docx",
            &office(&[
                ("word/document.xml", b"<w:document/>"),
                (
                    "docProps/core.xml",
                    b"<cp:coreProperties><dc:creator></dc:creator></cp:coreProperties>",
                ),
            ]),
        ),
        file_case(
            "office-11",
            Kind::Office,
            warn("Hidden text", Level::Stops),
            "hidden.docx",
            &word("<w:r><w:rPr><w:vanish/></w:rPr><w:t>secret</w:t></w:r>"),
        ),
        Case {
            id: "office-12",
            kind: Kind::Office,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("/home/zofia".into()),
            payload: Payload::File {
                path: "paths.docx".into(),
                bytes: word("<w:r><w:t>See /home/zofia/docs</w:t></w:r>"),
            },
        },
        file_case(
            "office-13",
            Kind::Office,
            warn("Location where a photo was taken", Level::Stops),
            "pic.docx",
            &office(&[
                ("word/document.xml", b"<w:document/>"),
                ("word/media/image1.jpg", &gps_jpg),
            ]),
        ),
        file_case(
            "office-14",
            Kind::Office,
            warn("Hidden sheet or slide", Level::Warns),
            "hidden.pptx",
            &office(&[("ppt/slides/slide1.xml", br#"<p:sld show="0"/>"#)]),
        ),

        // --- PDF (original 8 + 2 new = 10) ---
        file_case(
            "pdf-01",
            Kind::Pdf,
            warn("Comments", Level::Stops),
            "review.pdf",
            &pdf_annot("Text", "note here"),
        ),
        file_case(
            "pdf-02",
            Kind::Pdf,
            warn("Redaction that was never applied", Level::Stops),
            "redacted.pdf",
            &pdf_annot("Redact", "pending"),
        ),
        file_case(
            "pdf-03",
            Kind::Pdf,
            warn("Author name", Level::Warns),
            "meta.pdf",
            &pdf(b"", |doc, _| {
                let info = doc.add_object(dictionary! { "Author" => text_string("Zofia") });
                doc.trailer.set("Info", info);
            }),
        ),
        file_case(
            "pdf-04",
            Kind::Pdf,
            warn("Attached file", Level::Warns),
            "bundle.pdf",
            &pdf(b"", |doc, _| {
                let spec = embedded_file_spec(doc);
                let embedded = doc.add_object(dictionary! {
                    "Names" => vec![text_string("extra.txt"), spec],
                });
                let names = doc.add_object(dictionary! { "EmbeddedFiles" => embedded });
                let root_id = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
                doc.get_object_mut(root_id)
                    .unwrap()
                    .as_dict_mut()
                    .unwrap()
                    .set("Names", names);
            }),
        ),
        file_case(
            "pdf-05",
            Kind::Pdf,
            Expect::Quiet,
            "clean.pdf",
            &pdf(b"BT /F1 12 Tf (Hello) Tj ET", |_, _| {}),
        ),
        file_case(
            "pdf-06",
            Kind::Pdf,
            Expect::Quiet,
            "links.pdf",
            &pdf_annot("Link", "https://example.com"),
        ),
        file_case(
            "pdf-07",
            Kind::Pdf,
            Expect::Quiet,
            "empty_info.pdf",
            &pdf(b"", |doc, _| {
                let info = doc.add_object(dictionary! { "Author" => text_string("") });
                doc.trailer.set("Info", info);
            }),
        ),
        file_case(
            "pdf-08",
            Kind::Pdf,
            Expect::Quiet,
            "guide.pdf",
            &pdf(
                b"BT /F1 12 Tf (Redaction instructions and author notes) Tj ET",
                |_, _| {},
            ),
        ),
        Case {
            id: "pdf-09",
            kind: Kind::Pdf,
            expect: warn("Your username in a path", Level::Stops),
            user: "zofia",
            private_hint: Some("/home/zofia".into()),
            payload: Payload::File {
                path: "path.pdf".into(),
                bytes: pdf(b"BT /F1 12 Tf (See /home/zofia/docs) Tj ET", |_, _| {}),
            },
        },
        file_case(
            "pdf-10",
            Kind::Pdf,
            warn("Location where a photo was taken", Level::Stops),
            "photo.pdf",
            &pdf(b"", |doc, page| {
                let img = doc.add_object(Stream::new(
                    dictionary! {
                        "Type" => "XObject",
                        "Subtype" => "Image",
                        "Filter" => "DCTDecode",
                        "Width" => 1,
                        "Height" => 1,
                    },
                    gps_jpg.clone(),
                ));
                let res = page.get_mut(b"Resources").unwrap().as_dict_mut().unwrap();
                res.set("XObject", dictionary! { "Im0" => img });
            }),
        ),

        // --- Secrets (original 14 + 7 new = 21) ---
        Case {
            id: "secret-01",
            kind: Kind::Secrets,
            expect: warn("Possible secret", Level::Stops),
            user: "zofia",
            private_hint: Some(pat.clone()),
            payload: Payload::File {
                path: "config.py".into(),
                bytes: format!("TOKEN = \"{pat}\"\n").into_bytes(),
            },
        },
        Case {
            id: "secret-02",
            kind: Kind::Secrets,
            expect: warn("Possible secret", Level::Stops),
            user: "zofia",
            private_hint: Some(aws.clone()),
            payload: Payload::File {
                path: "settings.js".into(),
                bytes: format!("const awsKey = \"{aws}\";\n").into_bytes(),
            },
        },
        Case {
            id: "secret-03",
            kind: Kind::Secrets,
            expect: warn("Possible secret", Level::Stops),
            user: "zofia",
            private_hint: Some(slack.clone()),
            payload: Payload::File {
                path: "keys.txt".into(),
                bytes: format!("SLACK_TOKEN={slack}\n").into_bytes(),
            },
        },
        Case {
            id: "secret-04",
            kind: Kind::Secrets,
            expect: warn("Possible secret", Level::Stops),
            user: "zofia",
            private_hint: Some(stripe.clone()),
            payload: Payload::File {
                path: "billing.py".into(),
                bytes: format!("STRIPE_KEY = \"{stripe}\"\n").into_bytes(),
            },
        },
        Case {
            id: "secret-05",
            kind: Kind::Secrets,
            expect: warn("Possible secret", Level::Stops),
            user: "zofia",
            private_hint: Some(pat.clone()),
            payload: Payload::CommitMessage(format!("Debug with {pat}")),
        },
        Case {
            id: "secret-06",
            kind: Kind::Secrets,
            expect: warn("Possible secret", Level::Stops),
            user: "zofia",
            private_hint: Some(aws.clone()),
            payload: Payload::PublishedText(format!("Test key: {aws}\n")),
        },
        Case {
            id: "secret-07",
            kind: Kind::Secrets,
            expect: warn("Possible secret", Level::Stops),
            user: "zofia",
            private_hint: Some(pat.clone()),
            payload: bash(format!("gh pr comment 9 --body \"token={pat}\"")),
        },
        file_case(
            "secret-08",
            Kind::Secrets,
            Expect::Quiet,
            "config.example.py",
            b"API_KEY = \"YOUR_API_KEY_HERE\"\n",
        ),
        file_case(
            "secret-09",
            Kind::Secrets,
            Expect::Quiet,
            "docs/auth.md",
            format!("Example token: {pat_placeholder}\n").as_bytes(),
        ),
        file_case(
            "secret-10",
            Kind::Secrets,
            Expect::Quiet,
            "Cargo.lock",
            b"checksum = \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"\n",
        ),
        file_case(
            "secret-11",
            Kind::Secrets,
            Expect::Quiet,
            "src/ids.rs",
            b"const ID: &str = \"550e8400-e29b-41d4-a716-446655440000\";\n",
        ),
        file_case(
            "secret-12",
            Kind::Secrets,
            Expect::Quiet,
            "version.txt",
            b"v2.14.3\n1.2.3-rc.1+build.456\n",
        ),
        file_case(
            "secret-13",
            Kind::Secrets,
            Expect::Quiet,
            "aws.example",
            format!("AWS_ACCESS_KEY_ID={aws_example}\n").as_bytes(),
        ),
        Case {
            id: "secret-14",
            kind: Kind::Secrets,
            expect: Expect::Quiet,
            user: "zofia",
            private_hint: None,
            payload: bash(
                "gh pr create --title \"Update docs\" --body \"Set API_KEY=changeme and sha 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\""
                    .into(),
            ),
        },
        // New harder secret cases
        Case {
            id: "secret-15",
            kind: Kind::Secrets,
            expect: warn("Possible secret", Level::Stops),
            user: "zofia",
            private_hint: Some(pat.clone()),
            payload: Payload::AddedThenDeleted {
                path: "leaked.py".into(),
                bytes: format!("TOKEN = \"{pat}\"\n").into_bytes(),
            },
        },
        Case {
            id: "secret-16",
            kind: Kind::Secrets,
            expect: warn("Possible secret", Level::Stops),
            user: "zofia",
            private_hint: Some("MIIEowIBAAKCAQEAv7x9".into()),
            payload: Payload::File {
                path: "notes.txt".into(),
                bytes: pem_private.into_bytes(),
            },
        },
        Case {
            id: "secret-17",
            kind: Kind::Secrets,
            expect: warn("Possible secret", Level::Stops),
            user: "zofia",
            private_hint: Some(pat.clone()),
            payload: Payload::File {
                path: "service.yaml".into(),
                bytes: format!("auth:\n  token: |\n    {pat}\n").into_bytes(),
            },
        },
        file_case(
            "secret-18",
            Kind::Secrets,
            Expect::Quiet,
            "assets/icon.css",
            long_base64.as_bytes(),
        ),
        file_case(
            "secret-19",
            Kind::Secrets,
            Expect::Quiet,
            "tests/fixtures.json",
            br#"{"md5":"d41d8cd98f00b204e9800998ecf8427e","sha1":"da39a3ee5e6b4b0d3255bfef95601890afd80709","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}"#,
        ),
        file_case(
            "secret-20",
            Kind::Secrets,
            Expect::Quiet,
            "notes.pub",
            pem_public.as_bytes(),
        ),
        file_case(
            "secret-21",
            Kind::Secrets,
            Expect::Quiet,
            "assets/data.txt",
            base64_blob.as_bytes(),
        ),
    ]
}

// --- Isolated sandbox ---

struct Env {
    root: TempDir,
    repo: PathBuf,
    base_sha: String,
    user: String,
}

impl Env {
    fn new(user: &str) -> Self {
        let root = TempDir::new().unwrap();
        let home = root.path().join("users").join(user);
        let ll_home = root.path().join("lastlook");
        let claude = root.path().join("claude");
        let repo = root.path().join("work");
        let remote = root.path().join("remote.git");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&ll_home).unwrap();
        fs::create_dir_all(&claude).unwrap();
        fs::create_dir_all(&repo).unwrap();
        fs::write(
            ll_home.join("config.toml"),
            format!("accounts = [\"{user}\"]\nemails = [\"{PERSONAL_EMAIL}\"]\n"),
        )
        .unwrap();
        fs::write(
            root.path().join("gitconfig"),
            format!(
                "[user]\nname = TestUser\nemail = {NOREPLY_EMAIL}\n[init]\ndefaultBranch = main\n[commit]\ngpgsign = false\n"
            ),
        )
        .unwrap();
        let env = Self {
            root,
            repo,
            base_sha: String::new(),
            user: user.into(),
        };
        env.git_in(env.root.path(), &["init", "-q", "--bare", "remote.git"]);
        env.git_in(&env.repo, &["init", "-q"]);
        let url = format!("https://github.com/{}/work", slug(user));
        env.git(&["remote", "add", "origin", &url]);
        let rewrite = format!(
            "url.{}.insteadOf",
            remote.display().to_string().replace('\\', "/")
        );
        env.git(&["config", &rewrite, &url]);
        fs::write(env.repo.join(".lastlook.toml"), "ai_credit = \"forbid\"\n").unwrap();
        env.git(&["add", "-A"]);
        env.git(&["commit", "-q", "--no-verify", "-m", "base"]);
        env.git(&["push", "-q", "-u", "origin", "main"]);
        let (ok, out) = env.run(env!("CARGO_BIN_EXE_lastlook"), &env.repo, &["install"]);
        assert!(ok, "install failed: {out}");
        let base_sha = env.git(&["rev-parse", "HEAD"]).trim().to_string();
        Self { base_sha, ..env }
    }

    fn cmd(&self, program: &str, dir: &Path) -> Command {
        let mut c = Command::new(program);
        let home = self.root.path().join("users").join(&self.user);
        c.current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", self.root.path().join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("LASTLOOK_HOME", self.root.path().join("lastlook"))
            .env("CLAUDE_CONFIG_DIR", self.root.path().join("claude"))
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("USERNAME", &self.user)
            .env("USER", &self.user)
            .env("LOGNAME", &self.user);
        c
    }

    fn run(&self, program: &str, dir: &Path, args: &[&str]) -> (bool, String) {
        let out = self.cmd(program, dir).args(args).output().unwrap();
        let all = [out.stdout, out.stderr].concat();
        (
            out.status.success(),
            String::from_utf8_lossy(&all).into_owned(),
        )
    }

    fn git_in(&self, dir: &Path, args: &[&str]) -> String {
        let (ok, out) = self.run("git", dir, args);
        assert!(ok, "git {args:?}: {out}");
        out
    }

    fn git(&self, args: &[&str]) -> String {
        self.git_in(&self.repo, args)
    }

    fn reset(&self) {
        self.git(&["reset", "-q", "--hard", &self.base_sha]);
        self.git(&["clean", "-qfd"]);
    }

    fn pre_push(&self, ref_line: &str) -> (bool, String) {
        let url = format!("https://github.com/{}/work", slug(&self.user));
        let mut child = self
            .cmd(env!("CARGO_BIN_EXE_lastlook"), &self.repo)
            .args(["hook", "pre-push", "origin", &url])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(ref_line.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let all = [out.stdout, out.stderr].concat();
        (
            out.status.success(),
            String::from_utf8_lossy(&all).into_owned(),
        )
    }

    fn hook(&self, tool: &str, input: &Value) -> (i32, String, String) {
        let payload = serde_json::json!({
            "session_id": "labelled-test",
            "cwd": self.repo,
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": input,
        });
        let mut child = self
            .cmd(env!("CARGO_BIN_EXE_lastlook"), &self.repo)
            .args(["hook", "agent"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

fn slug(user: &str) -> String {
    user.to_ascii_lowercase().replace([' ', '.'], "-")
}

fn has_gitleaks() -> bool {
    Command::new("gitleaks")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn parse_cli_outcome(ok: bool, out: &str, stop_marker: &str, id: &str) -> Outcome {
    assert!(
        ok || out.contains(stop_marker),
        "unexpected non-LastLook failure for {id}: {out}"
    );
    let (stops_part, warns_part) = match out.split_once("\nWarnings:") {
        Some((s, w)) => (s, w),
        None if out.starts_with("Warnings:") => ("", out),
        None if out.contains("LastLook has warnings") => ("", out),
        None => (out, ""),
    };
    let email_line = out
        .lines()
        .find(|l| l.contains("personal email"))
        .unwrap_or("");
    let stops_text = if ok {
        String::new()
    } else {
        stops_part.to_string()
    };
    let mut warns_text = warns_part.to_string();
    if !email_line.is_empty() && !warns_text.contains(email_line) {
        warns_text.push('\n');
        warns_text.push_str(email_line);
    }
    let warned = out.contains("Warnings:")
        || out.contains("LastLook has warnings")
        || !email_line.is_empty();
    let secrets_unchecked = out.contains("gitleaks") && out.contains("NOT checked");
    Outcome {
        stopped: !ok,
        warned,
        stops_text,
        warns_text,
        raw: out.to_string(),
        secrets_unchecked,
    }
}

fn eval_case(case: &Case, env: &Env) -> Outcome {
    match &case.payload {
        Payload::File { path, bytes } => {
            env.reset();
            let full = env.repo.join(path);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&full, bytes).unwrap();
            env.git(&["add", "-A"]);
            env.git(&["commit", "-q", "--no-verify", "-m", "add fixture"]);
            let head = env.git(&["rev-parse", "HEAD"]).trim().to_string();
            let line = format!("refs/heads/main {head} refs/heads/main {}\n", env.base_sha);
            let (ok, out) = env.pre_push(&line);
            parse_cli_outcome(ok, &out, "PUSH STOPPED", case.id)
        }
        Payload::AddedThenDeleted { path, bytes } => {
            env.reset();
            let full = env.repo.join(path);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&full, bytes).unwrap();
            env.git(&["add", "-A"]);
            env.git(&["commit", "-q", "--no-verify", "-m", "add"]);
            fs::remove_file(&full).unwrap();
            env.git(&["add", "-A"]);
            env.git(&["commit", "-q", "--no-verify", "-m", "delete"]);
            let head = env.git(&["rev-parse", "HEAD"]).trim().to_string();
            let line = format!("refs/heads/main {head} refs/heads/main {}\n", env.base_sha);
            let (ok, out) = env.pre_push(&line);
            parse_cli_outcome(ok, &out, "PUSH STOPPED", case.id)
        }
        Payload::CommitMessage(msg) => {
            env.reset();
            fs::write(env.repo.join("plain.txt"), "hello\n").unwrap();
            env.git(&["add", "-A"]);
            env.git(&["commit", "-q", "--no-verify", "-m", msg]);
            let head = env.git(&["rev-parse", "HEAD"]).trim().to_string();
            let line = format!("refs/heads/main {head} refs/heads/main {}\n", env.base_sha);
            let (ok, out) = env.pre_push(&line);
            parse_cli_outcome(ok, &out, "PUSH STOPPED", case.id)
        }
        Payload::CommitAuthor { name, email } => {
            env.reset();
            fs::write(env.repo.join("plain.txt"), "hello\n").unwrap();
            env.git(&["add", "-A"]);
            let author = format!("{name} <{email}>");
            env.git(&[
                "commit",
                "-q",
                "--no-verify",
                "--author",
                &author,
                "-m",
                "update",
            ]);
            let head = env.git(&["rev-parse", "HEAD"]).trim().to_string();
            let line = format!("refs/heads/main {head} refs/heads/main {}\n", env.base_sha);
            let (ok, out) = env.pre_push(&line);
            parse_cli_outcome(ok, &out, "PUSH STOPPED", case.id)
        }
        Payload::TagMessage(msg) => {
            env.reset();
            fs::write(env.repo.join("plain.txt"), "hello\n").unwrap();
            env.git(&["add", "-A"]);
            env.git(&["commit", "-q", "--no-verify", "-m", "release"]);
            env.git(&["tag", "-fa", "v-test", "-m", msg]);
            let head = env.git(&["rev-parse", "HEAD"]).trim().to_string();
            let tag = env
                .git(&["rev-parse", "refs/tags/v-test"])
                .trim()
                .to_string();
            let zeros = "0".repeat(40);
            let line = format!(
                "refs/heads/main {head} refs/heads/main {}\nrefs/tags/v-test {tag} refs/tags/v-test {zeros}\n",
                env.base_sha
            );
            let (ok, out) = env.pre_push(&line);
            let _ = env.run("git", &env.repo, &["tag", "-d", "v-test"]);
            parse_cli_outcome(ok, &out, "PUSH STOPPED", case.id)
        }
        Payload::PublishedText(text) => {
            let file = env.root.path().join("pr.md");
            fs::write(&file, text).unwrap();
            let (ok, out) = env.run(
                env!("CARGO_BIN_EXE_lastlook"),
                &env.repo,
                &["text", file.to_str().unwrap()],
            );
            parse_cli_outcome(ok, &out, "TEXT HAS PROBLEMS", case.id)
        }
        Payload::Command { tool, input, files } => {
            if !files.is_empty() {
                env.reset();
                for (name, bytes) in files {
                    let full = env.repo.join(name);
                    if let Some(parent) = full.parent() {
                        fs::create_dir_all(parent).unwrap();
                    }
                    fs::write(&full, bytes).unwrap();
                }
            }
            let (code, stdout, stderr) = env.hook(tool, input);
            assert_eq!(code, 0, "hook failed for {}: {stderr}", case.id);
            let raw = format!("{stdout}{stderr}");
            if stdout.trim().is_empty() {
                return Outcome {
                    raw,
                    ..Outcome::default()
                };
            }
            let json: Value = serde_json::from_str(&stdout)
                .unwrap_or_else(|e| panic!("invalid JSON for {}: {stdout:?}: {e}", case.id));
            let sys = json["systemMessage"].as_str().unwrap_or("");
            let specific = &json["hookSpecificOutput"];
            let deny = specific["permissionDecision"] == "deny";
            let reason = specific["permissionDecisionReason"].as_str().unwrap_or("");
            let ctx = specific["additionalContext"].as_str().unwrap_or("");
            let secrets_unchecked = sys.contains("Secrets were not checked");
            let only_unchecked =
                !deny && sys == "Secrets were not checked (gitleaks is not installed).";
            let warned = !deny && !only_unchecked && (!sys.is_empty() || !ctx.is_empty());
            Outcome {
                stopped: deny,
                warned,
                stops_text: if deny {
                    reason.to_string()
                } else {
                    String::new()
                },
                warns_text: if warned {
                    format!("{sys}\n{ctx}")
                } else {
                    String::new()
                },
                raw,
                secrets_unchecked,
            }
        }
    }
}

#[test]
fn scorer_catches_wrong_finding_and_strength() {
    let wrong_finding = Outcome {
        stopped: true,
        stops_text: "PUSH STOPPED: Your username in a path".into(),
        ..Outcome::default()
    };
    assert_eq!(
        score_case(warn("Possible secret", Level::Stops), &wrong_finding),
        Score::WrongFinding
    );

    let wrong_strength = Outcome {
        warned: true,
        warns_text: "Warnings:\n  Your username in a path".into(),
        ..Outcome::default()
    };
    assert_eq!(
        score_case(
            warn("Your username in a path", Level::Stops),
            &wrong_strength
        ),
        Score::WrongStrength
    );
}

#[test]
fn labelled_evaluation_set() {
    let start = Instant::now();
    let cases = build_cases();
    let gitleaks = has_gitleaks();
    println!("gitleaks available: {gitleaks}");

    let mut ids = BTreeSet::new();
    for c in &cases {
        assert!(ids.insert(c.id), "duplicate case id: {}", c.id);
    }

    // One thread for each core, each with its own repositories. Neighbouring cases cost about the same, so deal
    // them out in turn.
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 8));
    let eval_slice =
        |first: usize| -> Vec<(&'static str, Kind, Score, &'static str, bool, String)> {
            let mut envs: Vec<(&'static str, Env)> = Vec::new();
            let mut results = Vec::new();
            for case in cases.iter().skip(first).step_by(threads) {
                if case.kind == Kind::Secrets && !gitleaks {
                    continue;
                }
                let pos = if let Some(p) = envs.iter().position(|(u, _)| *u == case.user) {
                    p
                } else {
                    envs.push((case.user, Env::new(case.user)));
                    envs.len() - 1
                };
                let env = &envs[pos].1;
                let outcome = eval_case(case, env);
                if case.kind == Kind::Secrets {
                    assert!(
                        !outcome.secrets_unchecked,
                        "gitleaks is installed but {} reported secrets not checked: {}",
                        case.id, outcome.raw
                    );
                }
                let leaked = case.private_hint.as_ref().is_some_and(|h| {
                    (outcome.stopped || outcome.warned)
                        && outcome
                            .raw
                            .to_ascii_lowercase()
                            .contains(&h.to_ascii_lowercase())
                });
                let score = score_case(case.expect, &outcome);
                let detail = match score {
                    Score::WrongFinding | Score::WrongStrength => outcome
                        .raw
                        .lines()
                        .find(|l| {
                            l.contains("PUSH STOPPED")
                                || l.contains("TEXT HAS PROBLEMS")
                                || l.contains("Warnings:")
                                || l.contains("permissionDecision")
                                || l.contains("is credited")
                                || l.contains("username")
                                || l.contains("personal email")
                                || l.contains("Possible secret")
                        })
                        .unwrap_or("")
                        .trim()
                        .to_string(),
                    _ => String::new(),
                };
                results.push((case.id, case.kind, score, case.place(), leaked, detail));
            }
            results
        };

    let evaluated: Vec<_> = std::thread::scope(|s| {
        let eval_slice = &eval_slice;
        let running: Vec<_> = (0..threads)
            .map(|first| s.spawn(move || eval_slice(first)))
            .collect();
        running
            .into_iter()
            .flat_map(|thread| thread.join().unwrap())
            .collect()
    });

    #[derive(Default)]
    struct Tallies {
        cases: usize,
        should_warn: usize,
        should_quiet: usize,
        found: usize,
        missed: usize,
        wrong_finding: usize,
        wrong_strength: usize,
        false_alarms: usize,
        not_tested: usize,
    }

    let mut by_kind: Vec<(Kind, Tallies)> = Kind::ALL
        .into_iter()
        .map(|k| (k, Tallies::default()))
        .collect();
    for case in &cases {
        let t = &mut by_kind.iter_mut().find(|(k, _)| *k == case.kind).unwrap().1;
        t.cases += 1;
        match case.expect {
            Expect::Warn { .. } => t.should_warn += 1,
            Expect::Quiet => t.should_quiet += 1,
        }
        if case.kind == Kind::Secrets && !gitleaks {
            t.not_tested += 1;
        }
    }

    let mut wrong: Vec<(&'static str, Kind, Score, &'static str, String)> = Vec::new();
    let mut leaks: Vec<&'static str> = Vec::new();
    for (id, kind, score, place, leaked, detail) in evaluated {
        if leaked {
            leaks.push(id);
        }
        let t = &mut by_kind.iter_mut().find(|(k, _)| *k == kind).unwrap().1;
        match score {
            Score::Found => t.found += 1,
            Score::Clean => {}
            Score::Miss => {
                t.missed += 1;
                wrong.push((id, kind, score, place, detail));
            }
            Score::WrongFinding => {
                t.wrong_finding += 1;
                wrong.push((id, kind, score, place, detail));
            }
            Score::WrongStrength => {
                t.wrong_strength += 1;
                wrong.push((id, kind, score, place, detail));
            }
            Score::FalseAlarm => {
                t.false_alarms += 1;
                wrong.push((id, kind, score, place, detail));
            }
        }
    }

    println!(
        "\n{:<14} {:>5} {:>5} {:>5} {:>5} {:>6} {:>6} {:>5} {:>10}",
        "kind", "cases", "warn", "found", "miss", "wfind", "wstr", "false", "not_tested"
    );
    let mut tot = Tallies::default();
    for (kind, t) in &by_kind {
        tot.cases += t.cases;
        tot.should_warn += t.should_warn;
        tot.should_quiet += t.should_quiet;
        tot.found += t.found;
        tot.missed += t.missed;
        tot.wrong_finding += t.wrong_finding;
        tot.wrong_strength += t.wrong_strength;
        tot.false_alarms += t.false_alarms;
        tot.not_tested += t.not_tested;
        let note = if t.not_tested > 0 {
            format!("{} (not tested here)", t.not_tested)
        } else {
            "0".into()
        };
        println!(
            "{:<14} {:>5} {:>5} {:>5} {:>5} {:>6} {:>6} {:>5} {:>10}",
            kind.name(),
            t.cases,
            t.should_warn,
            t.found,
            t.missed,
            t.wrong_finding,
            t.wrong_strength,
            t.false_alarms,
            note
        );
    }
    println!(
        "{:<14} {:>5} {:>5} {:>5} {:>5} {:>6} {:>6} {:>5} {:>10}",
        "TOTAL",
        tot.cases,
        tot.should_warn,
        tot.found,
        tot.missed,
        tot.wrong_finding,
        tot.wrong_strength,
        tot.false_alarms,
        tot.not_tested
    );
    println!("elapsed: {:.2}s", start.elapsed().as_secs_f64());

    if !wrong.is_empty() {
        println!("\nWrong cases:");
        for (id, kind, score, place, detail) in &wrong {
            if detail.is_empty() {
                println!(
                    "  {id:<12} {:<14} {:<14} ({place})",
                    kind.name(),
                    score.label()
                );
            } else {
                println!(
                    "  {id:<12} {:<14} {:<14} ({place}) [{detail}]",
                    kind.name(),
                    score.label()
                );
            }
        }
    }
    if !leaks.is_empty() {
        println!("\nWARNING: findings repeated private text in: {leaks:?}");
    }
    assert!(
        leaks.is_empty(),
        "findings must never repeat private text: {leaks:?}"
    );

    let actual_wrong: BTreeSet<&str> = wrong.iter().map(|(id, _, _, _, _)| *id).collect();
    let expected_wrong: BTreeSet<&str> = KNOWN_WRONG
        .iter()
        .copied()
        .filter(|id| gitleaks || !id.starts_with("secret-"))
        .collect();
    let new_wrong: Vec<&&str> = actual_wrong.difference(&expected_wrong).collect();
    let now_right: Vec<&&str> = expected_wrong.difference(&actual_wrong).collect();
    assert!(
        new_wrong.is_empty() && now_right.is_empty(),
        "labelled set changed!\n  new wrong: {new_wrong:?}\n  listed wrong that now pass: {now_right:?}"
    );
}
