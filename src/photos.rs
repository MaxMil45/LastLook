//! Finds and removes private details inside photos.

use crate::files::{Hidden, Weight};
use anyhow::{Context, Result, bail};
use exif::{In, Reader, Tag, Value};
use std::io::Cursor;

pub const LOCATION: &str = "Location where a photo was taken";

pub fn is_photo(content: &[u8]) -> bool {
    matches!(content, [0xff, 0xd8, 0xff, ..])
        || content.starts_with(PNG)
        || is_webp(content)
        || content.starts_with(b"II*\0")
        || content.starts_with(b"MM\0*")
        || content.get(4..8) == Some(b"ftyp")
            && content.get(8..12).is_some_and(|brand| {
                [b"heic", b"heix", b"mif1", b"msf1", b"avif"]
                    .iter()
                    .any(|b| *b == brand)
            })
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

fn is_webp(content: &[u8]) -> bool {
    content.starts_with(b"RIFF") && content.get(8..12) == Some(b"WEBP")
}

pub fn inspect(content: &[u8]) -> Result<Vec<Hidden>> {
    let mut found = vec![];
    let data = match Reader::new().read_from_container(&mut Cursor::new(content)) {
        Ok(data) => Some(data),
        Err(exif::Error::NotFound(_)) => None,
        Err(error) => bail!("its details could not be read: {error}"),
    };
    let field = |tag| {
        data.as_ref()
            .and_then(|d| d.get_field(tag, In::PRIMARY))
            .map(|f| &f.value)
    };
    // Phones with location turned off can leave the fields there, but empty or zero.
    let real = |value: Option<&Value>| match value {
        Some(Value::Rational(parts)) => parts.iter().any(|p| p.num != 0 && p.denom != 0),
        _ => false,
    };
    let xmp = |name: &str| filled(content, name);
    if real(field(Tag::GPSLatitude))
        || real(field(Tag::GPSLongitude))
        || xmp("exif:GPSLatitude")
        || xmp("exif:GPSLongitude")
    {
        found.push(Hidden {
            what: LOCATION,
            weight: Weight::Stops,
        });
    }
    let text = |tag| match field(tag) {
        Some(Value::Ascii(parts)) => parts.iter().any(|p| p.iter().any(|b| !b" \0".contains(b))),
        _ => false,
    };
    if text(Tag::CameraOwnerName)
        || text(Tag::Artist)
        || xmp("aux:OwnerName")
        || has_xmp_creator(content)
    {
        found.push(Hidden {
            what: "Name saved in a photo",
            weight: Weight::Warns,
        });
    }
    if text(Tag::BodySerialNumber) || xmp("aux:SerialNumber") {
        found.push(Hidden {
            what: "Camera serial number",
            weight: Weight::Warns,
        });
    }
    Ok(found)
}

/// True when XMP, which is plain text inside a photo or PDF, names an author via `dc:creator`.
pub fn has_xmp_creator(content: &[u8]) -> bool {
    // Handles attribute form such as dc:creator="Name".
    if filled(content, "dc:creator") {
        return true;
    }
    let tag = b"<dc:creator";
    let mut rest = content;
    while let Some(pos) = rest.windows(tag.len()).position(|w| w == tag) {
        let start = &rest[pos..];
        let after = &start[tag.len()..];
        if after
            .first()
            .is_some_and(|b| matches!(b, b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/'))
            && has_creator_element(&String::from_utf8_lossy(start))
        {
            return true;
        }
        rest = after;
    }
    false
}

fn has_creator_element(xml: &str) -> bool {
    use quick_xml::{Reader, events::Event};
    let mut reader = Reader::from_str(xml);
    let mut depth: usize = 0;
    loop {
        match reader.read_event() {
            Ok(Event::Start(tag)) => {
                if tag.name().as_ref() == "dc:creator" {
                    depth += 1;
                }
            }
            Ok(Event::End(tag)) => {
                if tag.name().as_ref() == "dc:creator" {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return false;
                    }
                }
            }
            Ok(Event::Text(text)) if depth > 0 => {
                if !text.trim().is_empty() {
                    return true;
                }
            }
            Ok(Event::CData(text)) if depth > 0 => {
                if !text.trim().is_empty() {
                    return true;
                }
            }
            Ok(Event::Eof) | Err(_) => return false,
            _ => {}
        }
    }
}

/// True when XMP, which is plain text inside the photo, has this property with a value.
pub fn filled(content: &[u8], name: &str) -> bool {
    let name = name.as_bytes();
    content.windows(name.len()).enumerate().any(|(at, part)| {
        part == name
            && match &content[at + name.len()..] {
                [b'=', quote @ (b'"' | b'\''), next, ..] => next != quote,
                [b'>', next, ..] => *next != b'<',
                _ => false,
            }
    })
}

/// A copy without private details. The picture itself is not touched, so no quality is lost.
pub fn clean(content: &[u8]) -> Result<Vec<u8>> {
    let turned = Reader::new()
        .read_from_container(&mut Cursor::new(content))
        .ok()
        .and_then(|d| {
            d.get_field(Tag::Orientation, In::PRIMARY)?
                .value
                .get_uint(0)
        })
        .and_then(|way| u8::try_from(way).ok())
        .filter(|way| (2..=8).contains(way));
    let cleaned = if content.starts_with(&[0xff, 0xd8]) {
        clean_jpeg(content, turned)?
    } else if content.starts_with(PNG) {
        clean_png(content, turned)?
    } else if is_webp(content) {
        clean_webp(content, turned)?
    } else {
        bail!("only JPEG, PNG and WebP photos can be cleaned. Save it as a JPEG first");
    };
    if !inspect(&cleaned)?.is_empty() {
        bail!("some private details could not be removed");
    }
    Ok(cleaned)
}

/// The smallest EXIF block that keeps a photo the right way up.
fn upright(way: u8) -> [u8; 26] {
    let mut block = *b"MM\0*\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0\0\0\0\0\0\0\0";
    block[19] = way;
    block
}

fn clean_jpeg(content: &[u8], turned: Option<u8>) -> Result<Vec<u8>> {
    let broken = "this JPEG is damaged";
    let mut out = vec![0xff, 0xd8];
    if let Some(way) = turned {
        out.extend([0xff, 0xe1, 0, 34]);
        out.extend(b"Exif\0\0");
        out.extend(upright(way));
    }
    let mut at = 2;
    loop {
        if *content.get(at).context(broken)? != 0xff {
            bail!(broken);
        }
        let kind = *content.get(at + 1).context(broken)?;
        match kind {
            0xff => {
                at += 1; // Padding.
                continue;
            }
            // The end. Phones can add more pictures after it, each with its own location.
            0xd9 => {
                out.extend([0xff, 0xd9]);
                return Ok(out);
            }
            _ => {}
        }
        let size = content.get(at + 2..at + 4).context(broken)?;
        let end = at + 2 + usize::from(u16::from_be_bytes([size[0], size[1]]));
        let segment = content.get(at..end).context(broken)?;
        let body = segment.get(4..).context(broken)?;
        // Keep what is needed to show the picture: basic format, colour profile and Adobe colour.
        let private = match kind {
            0xe0 | 0xee => false,
            0xe2 => !body.starts_with(b"ICC_PROFILE\0"),
            0xe1..=0xef | 0xfe => true,
            _ => false,
        };
        if !private {
            out.extend(segment);
        }
        at = end;
        if kind == 0xda {
            // Picture data runs until a marker that is not part of it.
            let data = content.get(at..).context(broken)?;
            let length = data
                .windows(2)
                .position(|w| w[0] == 0xff && !matches!(w[1], 0 | 0xd0..=0xd7 | 0xff))
                .context(broken)?;
            out.extend(&data[..length]);
            at += length;
        }
    }
}

fn clean_png(content: &[u8], turned: Option<u8>) -> Result<Vec<u8>> {
    let broken = "this PNG is damaged";
    let mut out = PNG.to_vec();
    let mut at = PNG.len();
    loop {
        let size = content.get(at..at + 4).context(broken)?;
        let size = u32::from_be_bytes(size.try_into()?) as usize;
        let end = at
            .checked_add(size)
            .and_then(|n| n.checked_add(12))
            .context(broken)?;
        let chunk = content.get(at..end).context(broken)?;
        let kind = &chunk[4..8];
        if ![b"eXIf", b"tEXt", b"zTXt", b"iTXt", b"tIME"]
            .iter()
            .any(|k| *k == kind)
        {
            out.extend(chunk);
        }
        if let (b"IHDR", Some(way)) = (kind, turned) {
            let mut block = b"eXIf".to_vec();
            block.extend(upright(way));
            out.extend(26_u32.to_be_bytes());
            out.extend(&block);
            out.extend(crc32fast::hash(&block).to_be_bytes());
        }
        if kind == b"IEND" {
            return Ok(out);
        }
        at = end;
    }
}

fn clean_webp(content: &[u8], turned: Option<u8>) -> Result<Vec<u8>> {
    let broken = "this WebP is damaged";
    let mut out = b"RIFF\0\0\0\0WEBP".to_vec();
    let mut at = 12;
    let mut has_vp8x = false;
    let mut has_alph = false;
    let mut has_iccp = false;
    let mut dimensions: Option<(u32, u32)> = None;
    while at < content.len() {
        let head = content.get(at..at + 8).context(broken)?;
        let size = u32::from_le_bytes(head[4..].try_into()?) as usize;
        let end = at
            .checked_add(8 + size + size % 2)
            .context(broken)?
            .min(content.len());
        let chunk = content
            .get(at..end)
            .filter(|c| c.len() >= 8 + size)
            .context(broken)?;
        let body = &chunk[8..8 + size];
        match &head[..4] {
            b"EXIF" | b"XMP " => {}
            b"VP8X" if size >= 10 => {
                has_vp8x = true;
                let start = out.len();
                out.extend(chunk);
                out[start + 8] &= !0b1100;
                out[start + 8] |= if turned.is_some() { 0b1000 } else { 0 };
            }
            b"VP8 " => {
                if dimensions.is_none() && body.len() >= 10 && body[3..6] == [0x9d, 0x01, 0x2a] {
                    let w = u32::from(u16::from_le_bytes([body[6], body[7]]) & 0x3fff);
                    let h = u32::from(u16::from_le_bytes([body[8], body[9]]) & 0x3fff);
                    if w > 0 && h > 0 {
                        dimensions = Some((w, h));
                    }
                }
                out.extend(chunk);
            }
            b"VP8L" => {
                if body.len() >= 5 && body[0] == 0x2f {
                    let bits = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                    if dimensions.is_none() {
                        dimensions = Some(((bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1));
                    }
                    has_alph |= (bits >> 28) & 1 != 0;
                }
                out.extend(chunk);
            }
            b"ALPH" => {
                has_alph = true;
                out.extend(chunk);
            }
            b"ICCP" => {
                has_iccp = true;
                out.extend(chunk);
            }
            _ => out.extend(chunk),
        }
        at = end;
    }
    if let Some(way) = turned {
        let mut add_exif = true;
        if !has_vp8x {
            if let Some((w, h)) = dimensions {
                let mut flags = 0b1000_u8;
                if has_alph {
                    flags |= 0x10;
                }
                if has_iccp {
                    flags |= 0x20;
                }
                let wm = (w - 1).to_le_bytes();
                let hm = (h - 1).to_le_bytes();
                let mut vp8x = Vec::with_capacity(18);
                vp8x.extend(b"VP8X");
                vp8x.extend(10_u32.to_le_bytes());
                vp8x.extend([flags, 0, 0, 0, wm[0], wm[1], wm[2], hm[0], hm[1], hm[2]]);
                out.splice(12..12, vp8x);
            } else {
                add_exif = false;
            }
        }
        if add_exif {
            out.extend(b"EXIF");
            out.extend(26_u32.to_le_bytes());
            out.extend(upright(way));
        }
    }
    let size = u32::try_from(out.len() - 8)?;
    out[4..8].copy_from_slice(&size.to_le_bytes());
    Ok(out)
}
