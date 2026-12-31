//! Finds what is easy to miss in Word, PowerPoint and Excel files.

use crate::{
    email::{self, Listed},
    files::{Hidden, Weight},
    paths::{Hit, Matcher},
    photos,
};
use anyhow::{Context, Result, bail, ensure};
use quick_xml::{
    Reader,
    events::{BytesStart, Event},
};
use std::io::{Cursor, Read};
use zip::ZipArchive;

/// Stops a small file that unpacks into something enormous.
const MOST: u64 = 200 * 1024 * 1024;

pub fn is_document(content: &[u8]) -> bool {
    content.starts_with(b"PK\x03\x04")
        && ZipArchive::new(Cursor::new(content)).is_ok_and(|zip| {
            zip.file_names()
                .flatten()
                .any(|n| n == "[Content_Types].xml")
        })
}

pub fn inspect(
    content: &[u8],
    paths: &Matcher,
    emails: &Listed,
    capture: &mut dyn FnMut(&str),
) -> Result<Vec<Hidden>> {
    let mut zip = ZipArchive::new(Cursor::new(content)).context("it is damaged")?;
    let mut found: Vec<Hidden> = vec![];
    let mut add = |what, weight| {
        if !found.iter().any(|f| f.what == what) {
            found.push(Hidden { what, weight });
        }
    };
    let mut left = MOST;
    for index in 0..zip.len() {
        let entry = zip.by_index(index).context("it is damaged")?;
        let name = entry.name().context("it is damaged")?.into_owned();
        let mut part = vec![];
        entry
            .take(left + 1)
            .read_to_end(&mut part)
            .context("it is damaged")?;
        left = left
            .checked_sub(part.len() as u64)
            .context("it unpacks to more than 200 MB")?;

        if photos::is_photo(&part) {
            // A picture that cannot be read is no reason to give up on the whole document.
            photos::inspect(&part)
                .unwrap_or_default()
                .iter()
                .for_each(|h| add(h.what, h.weight));
        }
        if !name.ends_with(".xml") && !name.ends_with(".rels") {
            continue;
        }
        let xml = crate::scan::decode(&part).context("part of it could not be read")?;
        match paths.find(xml.as_bytes()) {
            Some(Hit::Sure) => add("Your username in a path", Weight::Stops),
            Some(Hit::Unsure) => add("Maybe your username in a path", Weight::Warns),
            None => {}
        }
        if emails.find(xml.as_bytes()) {
            add(email::FOUND, emails.weight);
        }
        let seen = read(&xml, &name, capture)?;
        for (present, what, weight) in [
            (seen.changes, "Tracked changes", Weight::Stops),
            (seen.comments, "Comments", Weight::Stops),
            (seen.hidden_text, "Hidden text", Weight::Stops),
            (seen.hidden_part, "Hidden sheet or slide", Weight::Warns),
            (seen.notes, "Speaker notes", Weight::Warns),
            (seen.author, "Author name", Weight::Warns),
        ] {
            if present {
                add(what, weight);
            }
        }
    }
    if left == MOST {
        bail!("it is empty");
    }
    Ok(found)
}

#[derive(Default)]
struct Seen {
    changes: bool,
    comments: bool,
    hidden_text: bool,
    hidden_part: bool,
    notes: bool,
    author: bool,
}

/// One stretch of text with the same formatting.
#[derive(Default)]
struct Run {
    hidden: bool,
    text: bool,
}

fn attribute(tag: &BytesStart, name: &str) -> Option<String> {
    tag.attributes()
        .flatten()
        .find(|a| a.key.local_name().as_ref() == name)
        .map(|a| a.value.into_owned())
}

fn read(xml: &str, name: &str, capture: &mut dyn FnMut(&str)) -> Result<Seen> {
    let mut seen = Seen::default();
    let word = name.starts_with("word/");
    let comments = name.to_lowercase().contains("comments");
    let notes = name.starts_with("ppt/notesSlides/notesSlide");
    let mut runs: Vec<Run> = vec![];
    let mut inside: Vec<String> = vec![];
    // PowerPoint puts the slide number on every notes page, as a field.
    let mut field: usize = 0;
    // A style change may split a single word across adjacent runs.
    let mut joined = String::new();
    let flush = |joined: &mut String, capture: &mut dyn FnMut(&str)| {
        if !joined.is_empty() {
            capture(joined);
            joined.clear();
        }
    };
    let mut reader = Reader::from_str(xml);
    loop {
        let event = reader
            .read_event()
            .context("part of it could not be read")?;
        let (tag, empty) = match &event {
            Event::Start(tag) => (tag, false),
            Event::Empty(tag) => (tag, true),
            Event::End(tag) => {
                match tag.local_name().as_ref() {
                    "r" if word => {
                        seen.hidden_text |= runs.pop().is_some_and(|r| r.hidden && r.text);
                    }
                    "fld" => field = field.saturating_sub(1),
                    "p" | "si" | "is" | "c" | "tc" => flush(&mut joined, capture),
                    _ => {}
                }
                inside.pop();
                continue;
            }
            Event::Text(text) => {
                let within = inside.last().map(String::as_str).unwrap_or_default();
                if within == "t" {
                    joined.push_str(text.as_ref());
                } else if !text.trim().is_empty() {
                    flush(&mut joined, capture);
                    capture(text.as_ref());
                }
                if !text.trim().is_empty() {
                    match within {
                        "t" if word => runs.last_mut().into_iter().for_each(|r| r.text = true),
                        "t" if notes && field == 0 => seen.notes = true,
                        "creator" | "lastModifiedBy" if name == "docProps/core.xml" => {
                            seen.author = true;
                        }
                        _ => {}
                    }
                }
                continue;
            }
            Event::Eof => {
                flush(&mut joined, capture);
                // The reader does not mind tags that never close, but part of the text is missing.
                ensure!(inside.is_empty(), "it is damaged");
                return Ok(seen);
            }
            _ => continue,
        };
        match tag.local_name().as_ref() {
            "ins" | "del" | "moveFrom" | "moveTo" | "rPrChange" | "pPrChange" | "sectPrChange"
            | "tblPrChange" | "tcPrChange" | "trPrChange" | "cellIns" | "cellDel"
                if word && !comments =>
            {
                seen.changes = true;
            }
            "comment" | "cm" | "threadedComment" if comments => seen.comments = true,
            "tab" | "br" | "cr" => flush(&mut joined, capture),
            "r" if word && !empty => runs.push(Run::default()),
            "vanish" if word => {
                let off =
                    attribute(tag, "val").is_some_and(|v| ["0", "false", "off"].contains(&&*v));
                runs.last_mut().into_iter().for_each(|r| r.hidden |= !off);
            }
            "sheet" if name == "xl/workbook.xml" => {
                seen.hidden_part |= attribute(tag, "state").is_some_and(|s| s != "visible");
            }
            "sld" if name.starts_with("ppt/slides/") => {
                seen.hidden_part |=
                    attribute(tag, "show").is_some_and(|s| s == "0" || s == "false");
            }
            "fld" if !empty => field += 1,
            _ => {}
        }
        if !empty {
            inside.push(tag.local_name().as_ref().to_string());
        }
    }
}
