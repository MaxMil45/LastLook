//! Photos and Office files, made here so that every byte is known.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};
use tempfile::TempDir;
use zip::{ZipWriter, write::SimpleFileOptions};

/// EXIF with a rotation, a camera serial number and, if wanted, a location.
fn exif(latitude: Option<u32>) -> Vec<u8> {
    let mut out = b"II*\0\x08\0\0\0".to_vec();
    let entry = |out: &mut Vec<u8>, tag: u16, kind: u16, count: u32, value: u32| {
        out.extend(tag.to_le_bytes());
        out.extend(kind.to_le_bytes());
        out.extend(count.to_le_bytes());
        out.extend(value.to_le_bytes());
    };
    // Main list at 8 (3 entries, 42 bytes), location list at 50 (2 entries, 30 bytes), numbers at 80,
    // EXIF list at 104 (1 entry, 18 bytes), serial number at 122.
    out.extend(3_u16.to_le_bytes());
    entry(&mut out, 0x0112, 3, 1, 6);
    entry(&mut out, 0x8769, 4, 1, 104);
    entry(&mut out, 0x8825, 4, 1, 50);
    out.extend([0; 4]);
    out.extend(2_u16.to_le_bytes());
    entry(&mut out, 1, 2, 2, u32::from(b'N'));
    entry(&mut out, 2, 5, 3, 80);
    out.extend([0; 4]);
    for number in [latitude.unwrap_or(0), 1, 0, 1, 0, 1] {
        out.extend(number.to_le_bytes());
    }
    out.extend(1_u16.to_le_bytes());
    entry(&mut out, 0xa431, 2, 8, 122);
    out.extend([0; 4]);
    out.extend(b"SN12345\0");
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
        segment(0xfe, b"a comment"),
        segment(0xda, &[1, 1, 0, 0, 63, 0]),
        b"picture\xff\0data\xff\xd0more".to_vec(),
        vec![0xff, 0xd9],
        // Phones put a second picture after the end.
        b"\xff\xd8second".to_vec(),
    ]
    .concat()
}

fn png(details: &[u8]) -> Vec<u8> {
    let chunk = |kind: &[u8], body: &[u8]| {
        let both = [kind, body].concat();
        let size = u32::try_from(body.len()).unwrap().to_be_bytes();
        [&size[..], &both, &crc32fast::hash(&both).to_be_bytes()].concat()
    };
    [
        b"\x89PNG\r\n\x1a\n".to_vec(),
        chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]),
        chunk(b"eXIf", details),
        chunk(b"tEXt", b"Comment\0private"),
        chunk(b"IDAT", b"picture"),
        chunk(b"IEND", b""),
    ]
    .concat()
}

fn webp(details: &[u8]) -> Vec<u8> {
    let chunk = |kind: &[u8], body: &[u8]| {
        let size = u32::try_from(body.len()).unwrap().to_le_bytes();
        let gap: &[u8] = if body.len() % 2 == 1 { &[0] } else { &[] };
        [kind, &size, body, gap].concat()
    };
    let body = [
        b"WEBP".to_vec(),
        chunk(b"VP8X", &[0b1000, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        chunk(b"VP8 ", b"picture"),
        chunk(b"EXIF", details),
    ]
    .concat();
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

struct Desk(TempDir);

impl Desk {
    fn new() -> Self {
        Self(TempDir::new().unwrap())
    }

    fn put(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.0.path().join(name);
        fs::write(&path, content).unwrap();
        path
    }

    fn run(&self, task: &str, file: &Path) -> (bool, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_lastlook"))
            .arg(task)
            .arg(file)
            .env("LASTLOOK_HOME", self.0.path())
            .env("USERNAME", "zofia")
            .output()
            .unwrap();
        let text = [out.stdout, out.stderr].concat();
        (
            out.status.success(),
            String::from_utf8_lossy(&text).into_owned(),
        )
    }

    fn stops(&self, name: &str, content: &[u8], expected: &str) {
        let (ok, text) = self.run("file", &self.put(name, content));
        assert!(!ok && text.contains(expected), "{name}: {text}");
    }

    fn passes(&self, name: &str, content: &[u8]) -> String {
        let (ok, text) = self.run("file", &self.put(name, content));
        assert!(ok, "{name}: {text}");
        text
    }
}

#[test]
fn a_photo_location_is_found_and_cleaned() {
    let desk = Desk::new();
    let details = exif(Some(51));
    for (kind, photo) in [
        ("jpg", jpeg(&details)),
        ("png", png(&details)),
        ("webp", webp(&details)),
    ] {
        let name = format!("holiday.{kind}");
        desk.stops(&name, &photo, "Location where a photo was taken");
        let file = desk.0.path().join(&name);
        let (ok, text) = desk.run("clean", &file);
        assert!(ok, "{kind}: {text}");
        assert_eq!(
            fs::read(&file).unwrap(),
            photo,
            "the original must not change"
        );
        let copy = fs::read(desk.0.path().join(format!("holiday (clean).{kind}"))).unwrap();
        let has = |part: &[u8]| copy.windows(part.len()).any(|w| w == part);
        assert!(has(b"picture"), "{kind}: the picture must stay");
        assert!(
            !has(b"SN12345") && !has(b"private") && !has(b"comment") && !has(b"second"),
            "{kind}"
        );
        let details = exif::Reader::new()
            .read_from_container(&mut std::io::Cursor::new(&copy))
            .unwrap();
        let turned = details
            .get_field(exif::Tag::Orientation, exif::In::PRIMARY)
            .unwrap();
        assert_eq!(
            turned.value.get_uint(0),
            Some(6),
            "{kind}: must stay the right way up"
        );
        assert!(
            desk.passes(&format!("copy.{kind}"), &copy)
                .contains("found nothing in 1 file.")
        );
        assert!(
            !desk.run("clean", &file).0,
            "must not overwrite an earlier copy"
        );
    }
    let jpeg = fs::read(desk.0.path().join("holiday (clean).jpg")).unwrap();
    assert!(
        jpeg.windows(11).any(|w| w == b"ICC_PROFILE"),
        "colours must stay"
    );
}

#[test]
fn an_empty_location_is_not_a_location() {
    let text = Desk::new().passes("a.jpg", &jpeg(&exif(None)));
    assert!(
        text.contains("Camera serial number") && !text.contains("Location"),
        "{text}"
    );
}

#[test]
fn a_location_in_xmp_is_found() {
    let mut photo = jpeg(&exif(None));
    let xmp = br#"http://ns.adobe.com/xap/1.0/ <x exif:GPSLatitude="51,30N"/>"#;
    let size = u16::try_from(xmp.len() + 2).unwrap().to_be_bytes();
    photo.splice(2..2, [&[0xff, 0xe1], &size[..], xmp].concat());
    Desk::new().stops("a.jpg", &photo, "Location");
}

#[test]
fn hidden_parts_of_word_files_are_found() {
    let desk = Desk::new();
    let run = |format: &str| {
        word(&format!(
            "<w:r><w:rPr>{format}</w:rPr><w:t>words</w:t></w:r>"
        ))
    };
    desk.stops(
        "a.docx",
        &word("<w:del><w:r><w:delText>old</w:delText></w:r></w:del>"),
        "Tracked changes",
    );
    desk.stops("a.docx", &run("<w:vanish/>"), "Hidden text");
    desk.passes("a.docx", &run(r#"<w:vanish w:val="0"/>"#));
    desk.passes("a.docx", &run("<w:b/>"));
    // Word marks some empty field parts as hidden, and nobody can read those.
    desk.passes("a.docx", &word("<w:r><w:rPr><w:vanish/></w:rPr></w:r>"));
    let notes = br#"<w:comments xmlns:w="w"><w:comment><w:p/></w:comment></w:comments>"#;
    desk.stops(
        "a.docx",
        &office(&[("word/comments.xml", notes)]),
        "Comments",
    );
    desk.passes(
        "a.docx",
        &office(&[("word/comments.xml", br#"<w:comments xmlns:w="w"/>"#)]),
    );
    let rels = br#"<Relationships><Relationship Target="file:///C:\Users\zofia\my.dotx"/></Relationships>"#;
    desk.stops(
        "a.docx",
        &office(&[("word/_rels/settings.xml.rels", rels)]),
        "Your username in a path",
    );
    desk.stops(
        "a.docx",
        &office(&[("word/media/1.jpg", &jpeg(&exif(Some(51))))]),
        "Location",
    );
    let author = b"<p><dc:creator xmlns:dc='d'>Zofia</dc:creator></p>";
    assert!(
        desk.passes("a.docx", &office(&[("docProps/core.xml", author)]))
            .contains("Author name")
    );
}

#[test]
fn hidden_sheets_and_speaker_notes_give_a_warning() {
    let desk = Desk::new();
    let book = br#"<workbook><sheets><sheet name="a" state="hidden"/></sheets></workbook>"#;
    assert!(
        desk.passes("a.xlsx", &office(&[("xl/workbook.xml", book)]))
            .contains("Hidden sheet")
    );
    let notes = |text: &str| {
        let xml =
            format!("<p:notes xmlns:p='p' xmlns:a='a'><a:fld><a:t>3</a:t></a:fld>{text}</p:notes>");
        office(&[("ppt/notesSlides/notesSlide1.xml", xml.as_bytes())])
    };
    assert!(
        desk.passes("a.pptx", &notes("<a:r><a:t>remember</a:t></a:r>"))
            .contains("Speaker notes")
    );
    assert!(!desk.passes("a.pptx", &notes("")).contains("Speaker notes"));
}

#[test]
fn files_that_cannot_be_read_are_never_reported_as_fine() {
    let desk = Desk::new();
    let whole = word("<w:r/>");
    let photo = jpeg(&exif(Some(51)));
    for (name, content) in [
        ("cut.docx", &whole[..whole.len() / 2]),
        (
            "locked.docx",
            b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1\0\0".as_slice(),
        ),
        ("scan.pdf", b"%PDF-1.7\n".as_slice()),
        ("cut.jpg", &photo[..40]),
    ] {
        desk.stops(name, content, "COULD NOT CHECK EVERYTHING");
    }
    assert!(!desk.run("clean", &desk.put("cut2.jpg", &photo[..200])).0);
    let (_, text) = desk.run("file", &desk.0.path().join("missing.jpg"));
    assert!(text.contains("COULD NOT CHECK EVERYTHING"), "{text}");
}

#[test]
fn a_file_that_unpacks_to_something_enormous_is_refused() {
    let bomb = office(&[("word/document.xml", &vec![b' '; 201 * 1024 * 1024])]);
    Desk::new().stops("bomb.docx", &bomb, "more than 200 MB");
}

#[test]
fn a_folder_is_checked_all_the_way_down() {
    let desk = Desk::new();
    fs::create_dir_all(desk.0.path().join("photos/deep")).unwrap();
    desk.put("photos/deep/a.jpg", &jpeg(&exif(Some(51))));
    let (ok, text) = desk.run("file", &desk.0.path().join("photos"));
    assert!(!ok && text.contains("a.jpg"), "{text}");
}
