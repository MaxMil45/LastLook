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

/// Case IDs currently known to be wrong (miss or false alarm).
/// Empty before the first run; populated after measuring so regressions and fixes are both caught.
const KNOWN_WRONG: &[&str] = &["email-06"];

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
enum Expect {
    Warn,
    Quiet,
}

enum Payload {
    File { path: String, bytes: Vec<u8> },
    CommitMessage(String),
    CommitAuthor { name: String, email: String },
    TagMessage(String),
    PublishedText(String),
    Command { tool: &'static str, input: Value },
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

fn utf16le(text: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        out.extend(unit.to_le_bytes());
    }
    out
}

// --- Binary fixture builders (photos, Office, PDF) ---

fn exif(latitude: Option<u32>, serial: Option<&[u8]>) -> Vec<u8> {
    let mut out = b"II*\0\x08\0\0\0".to_vec();
    let entry = |out: &mut Vec<u8>, tag: u16, kind: u16, count: u32, value: u32| {
        out.extend(tag.to_le_bytes());
        out.extend(kind.to_le_bytes());
        out.extend(count.to_le_bytes());
        out.extend(value.to_le_bytes());
    };
    let mut count = 1u16; // Orientation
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

fn build_cases() -> Vec<Case> {
    let pat = fake_gh_pat();
    let pat_placeholder = fake_gh_placeholder();
    let aws = fake_aws_key();
    let aws_example = fake_aws_example();
    let slack = fake_slack_token();
    let stripe = fake_stripe_key();
    let bash = |cmd: String| Payload::Command {
        tool: "Bash",
        input: serde_json::json!({ "command": cmd }),
    };

    vec![
        // --- AI credit (16: 8 warn, 8 quiet) ---
        Case {
            id: "credit-01",
            kind: Kind::AiCredit,
            expect: Expect::Warn,
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage(
                "Add feature\n\nCo-authored-by: Claude <noreply@anthropic.com>".into(),
            ),
        },
        Case {
            id: "credit-02",
            kind: Kind::AiCredit,
            expect: Expect::Warn,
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
            expect: Expect::Warn,
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage(
                "Refactor loop\n\nCo-authored-by: GitHub Copilot <noreply@github.com>".into(),
            ),
        },
        Case {
            id: "credit-04",
            kind: Kind::AiCredit,
            expect: Expect::Warn,
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage(
                "Fix typo\n\nCo-authored-by: Cursor <cursoragent@cursor.com>".into(),
            ),
        },
        Case {
            id: "credit-05",
            kind: Kind::AiCredit,
            expect: Expect::Warn,
            user: "zofia",
            private_hint: None,
            payload: Payload::CommitMessage(
                "Add test\n\nCo-authored-by: Codex <codex@openai.com>".into(),
            ),
        },
        Case {
            id: "credit-06",
            kind: Kind::AiCredit,
            expect: Expect::Warn,
            user: "zofia",
            private_hint: None,
            payload: Payload::PublishedText("Fix bug\n\nGenerated with Claude Code\n".into()),
        },
        Case {
            id: "credit-07",
            kind: Kind::AiCredit,
            expect: Expect::Warn,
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
            expect: Expect::Warn,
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

        // --- Paths (14: 7 warn, 7 quiet) ---
        Case {
            id: "path-01",
            kind: Kind::Paths,
            expect: Expect::Warn,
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
            expect: Expect::Warn,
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
            expect: Expect::Warn,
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
            expect: Expect::Warn,
            user: "zofia",
            private_hint: Some("Users\\zofia".into()),
            payload: Payload::File {
                path: "out.log".into(),
                bytes: utf16le("Error in C:\\Users\\zofia\\secret\\log.txt\r\n"),
            },
        },
        Case {
            id: "path-05",
            kind: Kind::Paths,
            expect: Expect::Warn,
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
            expect: Expect::Warn,
            user: "zofia",
            private_hint: Some("/home/zofia".into()),
            payload: Payload::CommitMessage("Move config from /home/zofia/app".into()),
        },
        Case {
            id: "path-07",
            kind: Kind::Paths,
            expect: Expect::Warn,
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

        // --- File names (10: 5 warn, 5 quiet) ---
        file_case("name-01", Kind::FileNames, Expect::Warn, "notes-zofia.txt", b"hi\n"),
        file_case("name-02", Kind::FileNames, Expect::Warn, "zofia/todo.txt", b"hi\n"),
        file_case("name-03", Kind::FileNames, Expect::Warn, "backup_Zofia_2026.txt", b"hi\n"),
        file_case("name-04", Kind::FileNames, Expect::Warn, "docs/zofia-setup.md", b"hi\n"),
        file_case("name-05", Kind::FileNames, Expect::Warn, "config.zofia.toml", b"a = 1\n"),
        file_case("name-06", Kind::FileNames, Expect::Quiet, "docs/alex-notes.txt", b"hi\n"),
        file_case(
            "name-07",
            Kind::FileNames,
            Expect::Quiet,
            "docs/mark-and-grace.md",
            b"Will may rose to bill the grace mark.\n",
        ),
        file_case("name-08", Kind::FileNames, Expect::Quiet, "docs/sofia-design.md", b"hi\n"),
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

        // --- Private files (12: 6 warn, 6 quiet) ---
        file_case("priv-01", Kind::PrivateFiles, Expect::Warn, ".env", b"APP_MODE=local\n"),
        file_case("priv-02", Kind::PrivateFiles, Expect::Warn, "config/.env.local", b"PORT=3000\n"),
        file_case("priv-03", Kind::PrivateFiles, Expect::Warn, "keys/id_rsa", b"placeholder\n"),
        file_case("priv-04", Kind::PrivateFiles, Expect::Warn, "keys/id_ed25519", b"placeholder\n"),
        file_case(
            "priv-05",
            Kind::PrivateFiles,
            Expect::Warn,
            ".claude/settings.local.json",
            b"{\"permissions\":{}}\n",
        ),
        file_case("priv-06", Kind::PrivateFiles, Expect::Warn, ".codex/auth.json", b"{\"ok\":true}\n"),
        file_case("priv-07", Kind::PrivateFiles, Expect::Quiet, ".env.example", b"PORT=3000\n"),
        file_case("priv-08", Kind::PrivateFiles, Expect::Quiet, ".env.sample", b"PORT=3000\n"),
        file_case("priv-09", Kind::PrivateFiles, Expect::Quiet, "CLAUDE.md", b"# Guidelines\n"),
        file_case("priv-10", Kind::PrivateFiles, Expect::Quiet, "AGENTS.md", b"# Guidelines\n"),
        file_case("priv-11", Kind::PrivateFiles, Expect::Quiet, "keys/id_rsa.pub", b"ssh-rsa AAA example\n"),
        file_case("priv-12", Kind::PrivateFiles, Expect::Quiet, "docs/dotenv-guide.md", b"Use .env locally\n"),

        // --- Email (16: 8 warn, 8 quiet) ---
        Case {
            id: "email-01",
            kind: Kind::Email,
            expect: Expect::Warn,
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
            expect: Expect::Warn,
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
            expect: Expect::Warn,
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
            expect: Expect::Warn,
            user: "zofia",
            private_hint: Some(PERSONAL_EMAIL.into()),
            payload: Payload::CommitMessage(format!("Reply to {PERSONAL_EMAIL}")),
        },
        Case {
            id: "email-05",
            kind: Kind::Email,
            expect: Expect::Warn,
            user: "zofia",
            private_hint: Some(PERSONAL_EMAIL.into()),
            payload: Payload::TagMessage(format!("Release notes: contact {PERSONAL_EMAIL}")),
        },
        Case {
            id: "email-06",
            kind: Kind::Email,
            expect: Expect::Warn,
            user: "zofia",
            private_hint: Some(PERSONAL_EMAIL.into()),
            payload: Payload::PublishedText(format!("Reach me at {PERSONAL_EMAIL}\n")),
        },
        Case {
            id: "email-07",
            kind: Kind::Email,
            expect: Expect::Warn,
            user: "zofia",
            private_hint: Some(PERSONAL_EMAIL.into()),
            payload: bash(format!("gh pr comment 7 --body \"Email {PERSONAL_EMAIL}\"")),
        },
        Case {
            id: "email-08",
            kind: Kind::Email,
            expect: Expect::Warn,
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
            payload: Payload::CommitMessage(format!("Fix typo\n\nSigned-off-by: Zofia <{PERSONAL_EMAIL}>")),
        },
        file_case(
            "email-16",
            Kind::Email,
            Expect::Quiet,
            "docs/support.md",
            b"support@example.org and noreply@example.com\n",
        ),

        // --- Photos (8: 4 warn, 4 quiet) ---
        file_case("photo-01", Kind::Photos, Expect::Warn, "trip.jpg", &jpeg(&exif(Some(51), None))),
        file_case("photo-02", Kind::Photos, Expect::Warn, "shot.png", &png(&[(b"eXIf", &exif(Some(51), None))])),
        file_case("photo-03", Kind::Photos, Expect::Warn, "pic.webp", &webp(Some(&exif(Some(51), None)))),
        file_case("photo-04", Kind::Photos, Expect::Warn, "camera.jpg", &jpeg(&exif(None, Some(b"SN98765")))),
        file_case("photo-05", Kind::Photos, Expect::Quiet, "clean.jpg", &jpeg(&exif(None, None))),
        file_case("photo-06", Kind::Photos, Expect::Quiet, "clean.png", &png(&[])),
        file_case("photo-07", Kind::Photos, Expect::Quiet, "clean.webp", &webp(None)),
        file_case("photo-08", Kind::Photos, Expect::Quiet, "icon.png", &png(&[(b"sRGB", &[0])])),

        // --- Office (10: 5 warn, 5 quiet) ---
        file_case("office-01", Kind::Office, Expect::Warn, "draft.docx", &word("<w:ins><w:r><w:t>added</w:t></w:r></w:ins>")),
        file_case(
            "office-02",
            Kind::Office,
            Expect::Warn,
            "review.docx",
            &office(&[
                ("word/document.xml", b"<w:document/>"),
                ("word/comments.xml", b"<w:comments><w:comment><w:p><w:r><w:t>check</w:t></w:r></w:p></w:comment></w:comments>"),
            ]),
        ),
        file_case(
            "office-03",
            Kind::Office,
            Expect::Warn,
            "report.docx",
            &office(&[
                ("word/document.xml", b"<w:document/>"),
                ("docProps/core.xml", b"<cp:coreProperties><dc:creator>Zofia</dc:creator></cp:coreProperties>"),
            ]),
        ),
        file_case(
            "office-04",
            Kind::Office,
            Expect::Warn,
            "data.xlsx",
            &office(&[(
                "xl/workbook.xml",
                br#"<workbook><sheets><sheet name="Public" sheetId="1"/><sheet name="Hidden" sheetId="2" state="hidden"/></sheets></workbook>"#,
            )]),
        ),
        file_case(
            "office-05",
            Kind::Office,
            Expect::Warn,
            "deck.pptx",
            &office(&[
                ("ppt/slides/slide1.xml", b"<p:sld/>"),
                ("ppt/notesSlides/notesSlide1.xml", b"<p:notes><a:t>remind team</a:t></p:notes>"),
            ]),
        ),
        file_case("office-06", Kind::Office, Expect::Quiet, "clean.docx", &word("<w:r><w:t>hello</w:t></w:r>")),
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
                ("docProps/core.xml", b"<cp:coreProperties><dc:creator></dc:creator></cp:coreProperties>"),
            ]),
        ),

        // --- PDF (8: 4 warn, 4 quiet) ---
        file_case("pdf-01", Kind::Pdf, Expect::Warn, "review.pdf", &pdf_annot("Text", "note here")),
        file_case("pdf-02", Kind::Pdf, Expect::Warn, "redacted.pdf", &pdf_annot("Redact", "pending")),
        file_case(
            "pdf-03",
            Kind::Pdf,
            Expect::Warn,
            "meta.pdf",
            &pdf(b"", |doc, _| {
                let info = doc.add_object(dictionary! { "Author" => text_string("Zofia") });
                doc.trailer.set("Info", info);
            }),
        ),
        file_case(
            "pdf-04",
            Kind::Pdf,
            Expect::Warn,
            "bundle.pdf",
            &pdf(b"", |doc, _| {
                let spec = Object_dummy_spec(doc);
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
        file_case("pdf-05", Kind::Pdf, Expect::Quiet, "clean.pdf", &pdf(b"BT /F1 12 Tf (Hello) Tj ET", |_, _| {})),
        file_case("pdf-06", Kind::Pdf, Expect::Quiet, "links.pdf", &pdf_annot("Link", "https://example.com")),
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
            &pdf(b"BT /F1 12 Tf (Redaction instructions and author notes) Tj ET", |_, _| {}),
        ),

        // --- Secrets (14: 7 warn, 7 quiet) ---
        Case {
            id: "secret-01",
            kind: Kind::Secrets,
            expect: Expect::Warn,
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
            expect: Expect::Warn,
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
            expect: Expect::Warn,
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
            expect: Expect::Warn,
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
            expect: Expect::Warn,
            user: "zofia",
            private_hint: Some(pat.clone()),
            payload: Payload::CommitMessage(format!("Debug with {pat}")),
        },
        Case {
            id: "secret-06",
            kind: Kind::Secrets,
            expect: Expect::Warn,
            user: "zofia",
            private_hint: Some(aws.clone()),
            payload: Payload::PublishedText(format!("Test key: {aws}\n")),
        },
        Case {
            id: "secret-07",
            kind: Kind::Secrets,
            expect: Expect::Warn,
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
    ]
}

#[allow(non_snake_case)]
fn Object_dummy_spec(doc: &mut Document) -> lopdf::Object {
    let f = doc.add_object(Stream::new(dictionary! {}, b"attached".to_vec()));
    doc.add_object(dictionary! {
        "Type" => "Filespec",
        "F" => text_string("extra.txt"),
        "EF" => dictionary! { "F" => f },
    })
    .into()
}

// --- Isolated sandbox ---

struct Env {
    root: TempDir,
    repo: PathBuf,
    remote: PathBuf,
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
            remote,
            base_sha: String::new(),
            user: user.into(),
        };
        env.git_in(env.root.path(), &["init", "-q", "--bare", "remote.git"]);
        env.git_in(&env.repo, &["init", "-q"]);
        let url = format!("https://github.com/{user}/work");
        env.git(&["remote", "add", "origin", &url]);
        let rewrite = format!(
            "url.{}.insteadOf",
            env.remote.display().to_string().replace('\\', "/")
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
        let url = format!("https://github.com/{}/work", self.user);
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

fn has_gitleaks() -> bool {
    Command::new("gitleaks")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Returns (warned, output_text, secrets_not_checked).
fn eval_case(case: &Case, env: &Env) -> (bool, String, bool) {
    let check_push = |ok: bool, out: &str| {
        assert!(
            ok || out.contains("PUSH STOPPED"),
            "unexpected non-LastLook failure for {}: {out}",
            case.id
        );
        let warned = !ok
            || out.contains("Warnings:")
            || out.contains("LastLook has warnings")
            || out.contains("personal email");
        let unchecked = out.contains("gitleaks") && out.contains("NOT checked");
        (warned, out.to_string(), unchecked)
    };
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
            check_push(ok, &out)
        }
        Payload::CommitMessage(msg) => {
            env.reset();
            fs::write(env.repo.join("plain.txt"), "hello\n").unwrap();
            env.git(&["add", "-A"]);
            env.git(&["commit", "-q", "--no-verify", "-m", msg]);
            let head = env.git(&["rev-parse", "HEAD"]).trim().to_string();
            let line = format!("refs/heads/main {head} refs/heads/main {}\n", env.base_sha);
            let (ok, out) = env.pre_push(&line);
            check_push(ok, &out)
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
            check_push(ok, &out)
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
            check_push(ok, &out)
        }
        Payload::PublishedText(text) => {
            let file = env.root.path().join("pr.md");
            fs::write(&file, text).unwrap();
            let (ok, out) = env.run(
                env!("CARGO_BIN_EXE_lastlook"),
                &env.repo,
                &["text", file.to_str().unwrap()],
            );
            assert!(
                ok || out.contains("TEXT HAS PROBLEMS"),
                "unexpected non-LastLook failure for {}: {out}",
                case.id
            );
            let warned = !ok
                || out.contains("Warnings:")
                || out.contains("LastLook has warnings")
                || out.contains("personal email");
            let unchecked = out.contains("gitleaks") && out.contains("NOT checked");
            (warned, out, unchecked)
        }
        Payload::Command { tool, input } => {
            let (code, stdout, stderr) = env.hook(tool, input);
            assert_eq!(code, 0, "hook failed for {}: {stderr}", case.id);
            let combined = format!("{stdout}{stderr}");
            if stdout.trim().is_empty() {
                return (false, combined, false);
            }
            let json: Value = serde_json::from_str(&stdout)
                .unwrap_or_else(|e| panic!("invalid JSON for {}: {stdout:?}: {e}", case.id));
            let sys = json["systemMessage"].as_str().unwrap_or("");
            let deny = json["hookSpecificOutput"]["permissionDecision"] == "deny";
            let unchecked = sys.contains("Secrets were not checked");
            let only_unchecked =
                !deny && sys == "Secrets were not checked (gitleaks is not installed).";
            let warned = deny || (!only_unchecked && !sys.is_empty());
            (warned, combined, unchecked)
        }
    }
}

#[test]
fn labelled_evaluation_set() {
    let start = Instant::now();
    let cases = build_cases();
    let gitleaks = has_gitleaks();
    println!("gitleaks available: {gitleaks}");

    // Ensure IDs are unique.
    let mut ids = BTreeSet::new();
    for c in &cases {
        assert!(ids.insert(c.id), "duplicate case id: {}", c.id);
    }

    let zofia = Env::new("zofia");
    let bob = Env::new("bob");
    let admin = Env::new("admin");

    #[derive(Default)]
    struct Tallies {
        cases: usize,
        should_warn: usize,
        should_quiet: usize,
        found: usize,
        missed: usize,
        false_alarms: usize,
        not_tested: usize,
    }

    let mut by_kind: Vec<(Kind, Tallies)> = Kind::ALL
        .into_iter()
        .map(|k| (k, Tallies::default()))
        .collect();
    let mut wrong: Vec<(&'static str, Kind, &'static str, &'static str)> = Vec::new();
    let mut leaks: Vec<&'static str> = Vec::new();

    for case in &cases {
        let entry = &mut by_kind.iter_mut().find(|(k, _)| *k == case.kind).unwrap().1;
        entry.cases += 1;
        match case.expect {
            Expect::Warn => entry.should_warn += 1,
            Expect::Quiet => entry.should_quiet += 1,
        }

        if case.kind == Kind::Secrets && !gitleaks {
            entry.not_tested += 1;
            continue;
        }

        let env = match case.user {
            "bob" => &bob,
            "admin" => &admin,
            _ => &zofia,
        };
        let (warned, out, unchecked) = eval_case(case, env);
        if case.kind == Kind::Secrets {
            assert!(
                !unchecked,
                "gitleaks is installed but {} reported secrets not checked: {out}",
                case.id
            );
        }
        if let Some(hint) = &case.private_hint
            && warned
            && out.to_lowercase().contains(&hint.to_lowercase())
        {
            leaks.push(case.id);
        }

        match (case.expect, warned) {
            (Expect::Warn, true) => entry.found += 1,
            (Expect::Warn, false) => {
                entry.missed += 1;
                wrong.push((case.id, case.kind, "MISS", case.place()));
            }
            (Expect::Quiet, false) => {}
            (Expect::Quiet, true) => {
                entry.false_alarms += 1;
                wrong.push((case.id, case.kind, "FALSE ALARM", case.place()));
            }
        }
    }

    println!(
        "\n{:<14} {:>5} {:>6} {:>6} {:>6} {:>6} {:>10}",
        "kind", "cases", "warn", "found", "miss", "false", "not_tested"
    );
    let mut tot = Tallies::default();
    for (kind, t) in &by_kind {
        tot.cases += t.cases;
        tot.should_warn += t.should_warn;
        tot.should_quiet += t.should_quiet;
        tot.found += t.found;
        tot.missed += t.missed;
        tot.false_alarms += t.false_alarms;
        tot.not_tested += t.not_tested;
        let note = if t.not_tested > 0 {
            format!("{} (not tested here)", t.not_tested)
        } else {
            "0".into()
        };
        println!(
            "{:<14} {:>5} {:>6} {:>6} {:>6} {:>6} {:>10}",
            kind.name(),
            t.cases,
            t.should_warn,
            t.found,
            t.missed,
            t.false_alarms,
            note
        );
    }
    println!(
        "{:<14} {:>5} {:>6} {:>6} {:>6} {:>6} {:>10}",
        "TOTAL",
        tot.cases,
        tot.should_warn,
        tot.found,
        tot.missed,
        tot.false_alarms,
        tot.not_tested
    );
    println!("elapsed: {:.2}s", start.elapsed().as_secs_f64());

    if !wrong.is_empty() {
        println!("\nWrong cases:");
        for (id, kind, status, place) in &wrong {
            println!("  {id:<12} {:<14} {status:<12} ({place})", kind.name());
        }
    }
    if !leaks.is_empty() {
        println!("\nWARNING: findings repeated private text in: {leaks:?}");
    }
    assert!(
        leaks.is_empty(),
        "findings must never repeat private text: {leaks:?}"
    );

    let actual_wrong: BTreeSet<&str> = wrong.iter().map(|(id, _, _, _)| *id).collect();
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
