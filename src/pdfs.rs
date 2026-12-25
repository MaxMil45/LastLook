//! Finds what is easy to miss in PDFs.

use crate::{
    email::{self, Listed},
    files::{Hidden, Weight},
    paths::{Hit, Matcher},
    photos,
};
use anyhow::{Context, Error, Result, anyhow, bail};
use lopdf::{
    Dictionary, Document, LoadOptions, Object, Stream, decode_text_string, xref::XrefEntry,
};

/// Stops a small file that unpacks into something enormous.
const MOST: usize = 200 * 1024 * 1024;

/// Marks people add while reading. Text typed onto the page itself (FreeText) is not here, because
/// everyone can see it, and links and form fields are not remarks.
const REMARKS: &[&[u8]] = &[
    b"Text",
    b"Highlight",
    b"Underline",
    b"Squiggly",
    b"StrikeOut",
    b"Caret",
    b"Ink",
    b"Line",
    b"Square",
    b"Circle",
    b"Polygon",
    b"PolyLine",
];

/// The picture formats a PDF can hold. They are not unpacked.
const PICTURES: &[&[u8]] = &[
    b"DCTDecode",
    b"DCT",
    b"JPXDecode",
    b"CCITTFaxDecode",
    b"CCF",
    b"JBIG2Decode",
];

pub fn is_pdf(content: &[u8]) -> bool {
    content.starts_with(b"%PDF-")
}

/// Everything found, and what went wrong when part of the file could not be read.
pub fn inspect(content: &[u8], paths: &Matcher, emails: &Listed) -> (Vec<Hidden>, Option<Error>) {
    let mut look = Look {
        paths,
        emails,
        found: vec![],
        left: MOST,
    };
    // Also covers damaged files, and older versions of a page that are still inside.
    look.path(content);
    let problem = look.document(content).err();
    (look.found, problem)
}

struct Look<'a> {
    paths: &'a Matcher,
    emails: &'a Listed,
    found: Vec<Hidden>,
    /// How much more may be unpacked.
    left: usize,
}

impl Look<'_> {
    fn add(&mut self, what: &'static str, weight: Weight) {
        if !self.found.iter().any(|f| f.what == what) {
            self.found.push(Hidden { what, weight });
        }
    }

    fn path(&mut self, text: &[u8]) {
        match self.paths.find(text) {
            Some(Hit::Sure) => self.add("Your username in a path", Weight::Stops),
            Some(Hit::Unsure) => self.add("Maybe your username in a path", Weight::Warns),
            None => {}
        }
        if self.emails.find(text) {
            self.add(email::FOUND, self.emails.weight);
        }
    }

    fn document(&mut self, content: &[u8]) -> Result<()> {
        let pdf =
            Document::load_mem_with_options(content, LoadOptions::with_max_decompressed_size(MOST))
                .map_err(|error| match error {
                    lopdf::Error::Decompress(lopdf::DecompressError::MemoryLimitExceeded {
                        ..
                    }) => {
                        anyhow!("it unpacks to more than 200 MB")
                    }
                    _ => anyhow!("it is damaged"),
                })?;
        if pdf.trailer.has(b"Encrypt") && !pdf.was_encrypted() {
            bail!("it has a password");
        }
        // One bad part must not hide what is in the others, so the first problem is kept for later.
        let mut problem = None;
        if let Ok(info) = pdf.trailer.get(b"Info")
            && let Ok((_, Object::Dictionary(info))) = pdf.dereference(info)
            && filled(&pdf, info, b"Author")
        {
            self.add("Author name", Weight::Warns);
        }
        for object in pdf.objects.values() {
            if let Err(error) = self.object(&pdf, object) {
                problem.get_or_insert(error);
            }
        }
        let pages = pdf.get_pages();
        // Many pages can share one enormous part, so what they unpack is added up again here.
        let mut left = MOST;
        for (number, page) in &pages {
            let Some(rest) = pdf
                .get_page_content_with_limit(*page, left)
                .ok()
                .and_then(|content| left.checked_sub(content.len()))
            else {
                problem.get_or_insert_with(|| anyhow!("its pages unpack to more than 200 MB"));
                break;
            };
            left = rest;
            // Letters can be stored in any order or encoding, so the pages are also read as text.
            for text in pdf
                .extract_text_chunks_with_limit(&[*number], MOST)
                .into_iter()
                .flatten()
            {
                self.path(text.as_bytes());
            }
        }
        // The library leaves out anything it cannot read, without saying so.
        let missing = pdf.reference_table.entries.iter().any(|(id, entry)| {
            matches!(
                entry,
                XrefEntry::Normal { .. } | XrefEntry::Compressed { .. }
            ) && pdf
                .objects
                .range((*id, 0)..=(*id, u16::MAX))
                .next()
                .is_none()
        });
        if pages.is_empty() || missing {
            problem.get_or_insert_with(|| anyhow!("part of it could not be read"));
        }
        problem.map_or(Ok(()), Err)
    }

    fn object(&mut self, pdf: &Document, object: &Object) -> Result<()> {
        match object {
            Object::String(raw, _) => {
                match decode_text_string(object) {
                    Ok(text) => self.path(text.as_bytes()),
                    Err(_) => self.path(raw),
                }
                Ok(())
            }
            Object::Array(items) => self.all(pdf, items.iter()),
            Object::Dictionary(entries) => {
                self.entries(pdf, entries);
                self.all(pdf, entries.iter().map(|(_, value)| value))
            }
            Object::Stream(stream) => {
                self.all(pdf, stream.dict.iter().map(|(_, value)| value))?;
                self.stream(stream)
            }
            _ => Ok(()),
        }
    }

    fn all<'o>(&mut self, pdf: &Document, objects: impl Iterator<Item = &'o Object>) -> Result<()> {
        let mut result = Ok(());
        for object in objects {
            result = result.and(self.object(pdf, object));
        }
        result
    }

    fn entries(&mut self, pdf: &Document, entries: &Dictionary) {
        let kind = entries.get(b"Subtype").and_then(Object::as_name);
        // Fonts and pictures have a Subtype too, but only remarks have a place on the page.
        if let Ok(kind) = kind
            && entries.has(b"Rect")
        {
            if REMARKS.contains(&kind) && filled(pdf, entries, b"Contents") {
                self.add("Comments", Weight::Stops);
            }
            if kind == b"Redact" {
                self.add("Redaction that was never applied", Weight::Stops);
            }
        }
        if entries.has(b"EF") {
            self.add("Attached file", Weight::Warns);
        }
    }

    fn stream(&mut self, stream: &Stream) -> Result<()> {
        let filters = stream.filters().unwrap_or_default();
        let picture = filters.iter().position(|f| PICTURES.contains(f));
        let content = match picture {
            Some(0) => stream.content.clone(),
            Some(at) => {
                // A picture can be packed once more. Unpack only as far as the picture itself.
                let outer = filters[..at].iter().map(|f| Object::Name(f.to_vec()));
                let mut packed = stream.clone();
                packed.dict.set("Filter", Object::Array(outer.collect()));
                packed.dict.remove(b"DecodeParms");
                self.unpack(&packed)?
            }
            None => self.unpack(stream)?,
        };
        if photos::is_photo(&content) {
            // A picture that cannot be read is no reason to give up on the whole PDF.
            for hidden in photos::inspect(&content).unwrap_or_default() {
                self.add(hidden.what, hidden.weight);
            }
        }
        let is = |key: &[u8], name: &[u8]| {
            stream
                .dict
                .get(key)
                .and_then(Object::as_name)
                .is_ok_and(|n| n == name)
        };
        if is(b"Type", b"Metadata") {
            let xml = crate::scan::decode(&content).unwrap_or_default();
            if photos::filled(xml.as_bytes(), "exif:GPSLatitude") {
                self.add(photos::LOCATION, Weight::Stops);
            }
            if has_creator(&xml) {
                self.add("Author name", Weight::Warns);
            }
        }
        // The dots of a picture are not text, and there can be a great many of them.
        if picture.is_none() && !is(b"Subtype", b"Image") {
            self.path(&content);
        }
        Ok(())
    }

    fn unpack(&mut self, stream: &Stream) -> Result<Vec<u8>> {
        let content =
            stream
                .decompressed_content_with_limit(self.left)
                .map_err(|error| match error {
                    lopdf::Error::Decompress(lopdf::DecompressError::MemoryLimitExceeded {
                        ..
                    }) => {
                        anyhow!("it unpacks to more than 200 MB")
                    }
                    _ => anyhow!("part of it could not be read"),
                })?;
        self.left = self
            .left
            .checked_sub(content.len())
            .context("it unpacks to more than 200 MB")?;
        Ok(content)
    }
}

/// True when this entry holds text, either directly or somewhere else in the file.
fn filled(pdf: &Document, entries: &Dictionary, key: &[u8]) -> bool {
    entries
        .get(key)
        .and_then(|value| pdf.dereference(value))
        .is_ok_and(|(_, value)| {
            decode_text_string(value).map_or_else(
                |_| value.as_str().is_ok_and(|raw| !raw.is_empty()),
                |text| !text.trim().is_empty(),
            )
        })
}

/// True when XMP, which is XML inside the PDF, names an author.
fn has_creator(xml: &str) -> bool {
    let Some((_, rest)) = xml.split_once("<dc:creator") else {
        return false;
    };
    let names = rest.split("</dc:creator").next().unwrap_or_default();
    names
        .split('>')
        .skip(1)
        .filter_map(|part| part.split('<').next())
        .any(|text| !text.trim().is_empty())
}
