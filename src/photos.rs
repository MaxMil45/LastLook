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
    if real(field(Tag::GPSLatitude)) || real(field(Tag::GPSLongitude)) || xmp("exif:GPSLatitude") {
        found.push(Hidden {
            what: LOCATION,
            weight: Weight::Stops,
        });
    }
    let text = |tag| match field(tag) {
        Some(Value::Ascii(parts)) => parts.iter().any(|p| p.iter().any(|b| !b" \0".contains(b))),
        _ => false,
    };
    if text(Tag::CameraOwnerName) || text(Tag::Artist) || xmp("aux:OwnerName") {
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
        match &head[..4] {
            b"EXIF" | b"XMP " => {}
            b"VP8X" if size >= 10 => {
                let start = out.len();
                out.extend(chunk);
                out[start + 8] &= !0b1100;
                out[start + 8] |= if turned.is_some() { 0b1000 } else { 0 };
            }
            _ => out.extend(chunk),
        }
        at = end;
    }
    if let Some(way) = turned {
        out.extend(b"EXIF");
        out.extend(26_u32.to_le_bytes());
        out.extend(upright(way));
    }
    let size = u32::try_from(out.len() - 8)?;
    out[4..8].copy_from_slice(&size.to_le_bytes());
    Ok(out)
}
