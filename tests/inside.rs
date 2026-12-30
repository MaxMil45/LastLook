//! Photos, PDFs and Office files, made here so that every byte is known.

use lopdf::{Dictionary, Document, Object, SaveOptions, Stream, dictionary, text_string};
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

/// A PDF with one page that shows `content`, and whatever `more` adds to it.
fn pdf(content: &[u8], more: impl FnOnce(&mut Document, &mut Dictionary)) -> Document {
    let mut pdf = Document::with_version("1.5");
    let pages = pdf.new_object_id();
    let font = pdf.add_object(dictionary! {
        "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica",
        "Encoding" => "WinAnsiEncoding",
    });
    let content = pdf.add_object(Stream::new(dictionary! {}, content.to_vec()));
    let mut page = dictionary! {
        "Type" => "Page", "Parent" => pages, "Contents" => content,
        "MediaBox" => vec![0.into(), 0.into(), 100.into(), 100.into()],
        "Resources" => dictionary! { "Font" => dictionary! { "F1" => font } },
    };
    more(&mut pdf, &mut page);
    let page = pdf.add_object(page);
    let kids = dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1 };
    pdf.objects.insert(pages, kids.into());
    let catalog = pdf.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
    pdf.trailer.set("Root", catalog);
    pdf
}

fn saved(mut pdf: Document) -> Vec<u8> {
    let mut out = vec![];
    pdf.save_to(&mut out).unwrap();
    out
}

/// A PDF with a mark on the page, such as a comment.
fn marked(kind: &str, words: &str) -> Vec<u8> {
    saved(pdf(b"", |_, page| {
        let mark = dictionary! {
            "Type" => "Annot", "Subtype" => kind, "Contents" => text_string(words),
            "Rect" => vec![0.into(), 0.into(), 9.into(), 9.into()],
        };
        page.set("Annots", vec![mark.into()]);
    }))
}

#[test]
fn file_scan_maps_utf16_secrets_to_the_right_line_without_echoing_them() {
    let desk = Desk::new();
    desk.put("plain.txt", b"ordinary text");
    let marker = format!("ghp_{}", "abcdefghij12345678".repeat(2));
    let text = format!("\u{feff}heading\nkey = {marker}\n");
    let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    desk.put("wide.txt", &bytes);
    let (_, output) = desk.run("file", desk.0.path());
    assert!(!output.contains(&marker));
    if !output.contains("gitleaks is not installed") {
        assert!(output.contains("wide.txt line 2"), "{output}");
        assert!(output.contains("Possible secret"), "{output}");
    }
}

#[test]
fn decoded_page_and_office_text_are_checked_without_echoing_matches() {
    let desk = Desk::new();
    let marker = format!("ghp_{}", "abcdefghij12345678".repeat(2));
    let doc = word(&format!("<w:r><w:t>key = {marker}</w:t></w:r>"));
    let page = format!("BT /F1 9 Tf (key = {marker}) Tj ET");
    let pdf_bytes = saved(pdf(page.as_bytes(), |_, _| {}));
    for (name, bytes) in [("demo.docx", doc), ("demo.pdf", pdf_bytes)] {
        let (_, output) = desk.run("file", &desk.put(name, &bytes));
        assert!(!output.contains(&marker));
        if !output.contains("gitleaks is not installed") {
            assert!(output.contains("Possible secret"), "{name}: {output}");
            assert!(output.contains("extracted text"));
        }
    }
}

#[test]
fn formatting_does_not_split_secrets_but_paragraphs_do() {
    let desk = Desk::new();
    let marker = format!("ghp_{}", "abcdefghij12345678".repeat(2));
    let (left, right) = marker.split_at(15);
    for (index, separator) in ["", "<w:tab/>", "</w:p><w:p>"].iter().enumerate() {
        let doc = word(&format!(
            "<w:r><w:t>{left}</w:t></w:r>{separator}<w:r><w:rPr><w:b/></w:rPr><w:t>{right}</w:t></w:r>"
        ));
        let (_, result) = desk.run("file", &desk.put("runs.docx", &doc));
        assert!(!result.contains(&marker));
        if !result.contains("gitleaks is not installed") {
            assert_eq!(result.contains("Possible secret"), index == 0, "{result}");
        }
    }
}

#[test]
fn empty_and_malformed_office_containers_report_explicit_errors_without_echoing_markers() {
    let desk = Desk::new();
    let marker = format!("ghp_{}", "abcdefghij12345678".repeat(2));

    let empty_doc = office(&[]);
    let (_, empty_out) = desk.run("file", &desk.put("empty.docx", &empty_doc));
    assert!(!empty_out.contains("Possible secret"), "{empty_out}");
    assert!(!empty_out.contains(&marker), "{empty_out}");

    let corrupt = [b"PK\x03\x04not-a-valid-zip-".as_slice(), marker.as_bytes()].concat();
    let (_, corrupt_out) = desk.run("file", &desk.put("corrupt.docx", &corrupt));
    assert!(!corrupt_out.contains(&marker), "{corrupt_out}");

    let broken_xml = office(&[(
        "word/document.xml",
        format!("<w:document><w:body><w:t>{marker}").as_bytes(),
    )]);
    let (ok, broken_out) = desk.run("file", &desk.put("broken.docx", &broken_xml));
    assert!(!ok, "{broken_out}");
    assert!(!broken_out.contains(&marker), "{broken_out}");
    assert!(
        broken_out.contains("Possible secret")
            || broken_out.to_lowercase().contains("could not be read")
            || broken_out.to_lowercase().contains("damaged")
            || broken_out.to_lowercase().contains("couldn't")
            || broken_out.to_lowercase().contains("not checked"),
        "{broken_out}"
    );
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

    let mut lon = jpeg(&exif(None));
    let xmp = br#"http://ns.adobe.com/xap/1.0/ <x exif:GPSLongitude="0,7W"/>"#;
    let size = u16::try_from(xmp.len() + 2).unwrap().to_be_bytes();
    lon.splice(2..2, [&[0xff, 0xe1], &size[..], xmp].concat());
    Desk::new().stops("lon.jpg", &lon, "Location");

    let mut creator = jpeg(&exif(None));
    let xmp = br#"http://ns.adobe.com/xap/1.0/ <x><dc:creator><rdf:Seq><rdf:li>Zofia</rdf:li></rdf:Seq></dc:creator></x>"#;
    let size = u16::try_from(xmp.len() + 2).unwrap().to_be_bytes();
    creator.splice(2..2, [&[0xff, 0xe1], &size[..], xmp].concat());
    let text = Desk::new().passes("creator.jpg", &creator);
    assert!(text.contains("Name saved in a photo"), "{text}");
}

#[test]
fn cleaning_simple_webp_without_vp8x_emits_vp8x_for_orientation() {
    let chunk = |kind: &[u8], body: &[u8]| {
        let size = u32::try_from(body.len()).unwrap().to_le_bytes();
        let gap: &[u8] = if body.len() % 2 == 1 { &[0] } else { &[] };
        [kind, &size, body, gap].concat()
    };
    let details = exif(Some(51));
    // Valid VP8 lossy frame header: 3-byte frame tag, start code 9d 01 2a, width=4, height=3.
    let vp8 = [0x00, 0x00, 0x00, 0x9d, 0x01, 0x2a, 0x04, 0x00, 0x03, 0x00];
    let body = [
        b"WEBP".to_vec(),
        chunk(b"VP8 ", &vp8),
        chunk(b"EXIF", &details),
    ]
    .concat();
    let simple = [
        b"RIFF".to_vec(),
        u32::try_from(body.len()).unwrap().to_le_bytes().to_vec(),
        body,
    ]
    .concat();
    let desk = Desk::new();
    desk.stops("simple.webp", &simple, "Location");
    let file = desk.0.path().join("simple.webp");
    let (ok, text) = desk.run("clean", &file);
    assert!(ok, "{text}");
    let copy = fs::read(desk.0.path().join("simple (clean).webp")).unwrap();
    assert_eq!(&copy[12..16], b"VP8X", "VP8X must be inserted first");
    assert_eq!(copy[20] & 0b1000, 0b1000, "EXIF flag must be set");
    assert_eq!(u16::from_le_bytes([copy[24], copy[25]]), 3, "width - 1");
    assert_eq!(u16::from_le_bytes([copy[27], copy[28]]), 2, "height - 1");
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
    let self_closing_fld = office(&[(
        "ppt/notesSlides/notesSlide1.xml",
        b"<p:notes xmlns:p='p' xmlns:a='a'><a:fld/><a:r><a:t>remember</a:t></a:r></p:notes>",
    )]);
    assert!(
        desk.passes("b.pptx", &self_closing_fld)
            .contains("Speaker notes")
    );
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
        ("cut.pdf", b"%PDF-1.7\n".as_slice()),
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

#[test]
fn remarks_in_a_pdf_are_found() {
    let desk = Desk::new();
    let plain = saved(pdf(b"BT /F1 9 Tf (Hello) Tj ET", |_, _| {}));
    assert!(
        desk.passes("a.pdf", &plain)
            .contains("found nothing in 1 file.")
    );
    desk.stops("a.pdf", &marked("Text", "Is this true?"), "Comments");
    desk.stops("a.pdf", &marked("Highlight", "Zoë: no"), "Comments");
    desk.stops("a.pdf", &marked("Redact", ""), "Redaction that was never");
    // A highlight without words, text typed on the page and a link say nothing hidden.
    desk.passes("a.pdf", &marked("Highlight", ""));
    desk.passes("a.pdf", &marked("FreeText", "Signed"));
    desk.passes("a.pdf", &marked("Link", "Go to page 2"));
}

#[test]
fn a_username_in_a_pdf_is_found_however_it_is_stored() {
    let desk = Desk::new();
    let expected = "Your username in a path";
    // Split into pieces to adjust the gaps between letters, as most programs do.
    let split = br"BT /F1 9 Tf [(C:\\Us) 20 (ers\\zo) -10 (fia\\dev)] TJ ET";
    desk.stops("a.pdf", &saved(pdf(split, |_, _| {})), expected);
    // Packed, and in UTF-16.
    let mut packed = pdf(b"", |pdf, _| {
        let words = text_string("Zoë: C:\\Users\\zofia\\report.docx");
        pdf.add_object(dictionary! { "Title" => words });
        let long = [b"/Users/zofia/dev ".as_slice(), &[b' '; 500]].concat();
        pdf.add_object(Stream::new(dictionary! {}, long));
    });
    packed.compress();
    let mut out = vec![];
    let options = SaveOptions::builder()
        .use_object_streams(true)
        .use_xref_streams(true)
        .build();
    packed.save_with_options(&mut out, options).unwrap();
    assert!(!out.windows(5).any(|w| w == b"zofia"));
    desk.stops("a.pdf", &out, expected);
}

#[test]
fn details_and_pictures_in_a_pdf_are_found() {
    let desk = Desk::new();
    let named = |name: &str| {
        let mut pdf = pdf(b"", |_, _| {});
        let info = pdf.add_object(dictionary! { "Author" => text_string(name) });
        pdf.trailer.set("Info", info);
        saved(pdf)
    };
    assert!(
        desk.passes("a.pdf", &named("Zofia"))
            .contains("Author name")
    );
    assert!(!desk.passes("a.pdf", &named(" ")).contains("Author name"));
    let with = |entries: Dictionary, content: Vec<u8>| {
        saved(pdf(b"", |pdf, _| {
            pdf.add_object(Stream::new(entries, content));
        }))
    };
    let xmp = |names: &str| {
        let xml = format!("<x><dc:creator><rdf:Seq>{names}</rdf:Seq></dc:creator></x>");
        with(dictionary! { "Type" => "Metadata" }, xml.into())
    };
    let text = desk.passes("a.pdf", &xmp("<rdf:li>Zofia</rdf:li>"));
    assert!(text.contains("Author name"), "{text}");
    assert!(!desk.passes("a.pdf", &xmp("<rdf:li/>")).contains("Author"));
    let gt_attr = with(
        dictionary! { "Type" => "Metadata" },
        br#"<x><dc:creator note="a>b"><rdf:Seq><rdf:li>Zofia</rdf:li></rdf:Seq></dc:creator></x>"#
            .to_vec(),
    );
    assert!(
        desk.passes("gt.pdf", &gt_attr).contains("Author name"),
        "attribute containing '>' must not hide creator"
    );
    let lon_only = with(
        dictionary! { "Type" => "Metadata" },
        br#"<x exif:GPSLongitude="0,7W"/>"#.to_vec(),
    );
    desk.stops("lon.pdf", &lon_only, "Location");
    let photo = jpeg(&exif(Some(51)));
    let picture = |filter: Object| dictionary! { "Subtype" => "Image", "Filter" => filter };
    let once = with(picture("DCTDecode".into()), photo.clone());
    desk.stops("a.pdf", &once, "Location");
    let hex: String = photo.iter().map(|b| format!("{b:02x}")).collect();
    let both = vec!["ASCIIHexDecode".into(), "DCTDecode".into()];
    let twice = with(picture(both.into()), hex.into());
    desk.stops("a.pdf", &twice, "Location");
    let attached = saved(pdf(b"", |pdf, _| {
        pdf.add_object(dictionary! { "Type" => "Filespec", "EF" => dictionary! {} });
    }));
    assert!(desk.passes("a.pdf", &attached).contains("Attached file"));
}

#[test]
fn a_pdf_that_can_only_be_read_in_part_says_so() {
    let desk = Desk::new();
    let unsure = "COULD NOT CHECK EVERYTHING";
    let whole = marked("Text", "Is this true?");
    desk.stops("a.pdf", &whole[..whole.len() / 3], unsure);
    let odd = saved(pdf(b"", |pdf, _| {
        pdf.add_object(Stream::new(dictionary! { "Filter" => "Unknown" }, vec![1]));
    }));
    desk.stops("a.pdf", &odd, unsure);
    // What was found in the rest still counts.
    let both = saved(pdf(b"", |pdf, _| {
        pdf.add_object(Stream::new(dictionary! { "Filter" => "Unknown" }, vec![1]));
        pdf.add_object(dictionary! { "Title" => text_string("C:\\Users\\zofia\\a") });
    }));
    desk.stops("a.pdf", &both, "Your username in a path");
    desk.stops("a.pdf", &both, "NOT checked: ");
}

#[test]
fn a_pdf_with_a_password_is_not_reported_as_fine() {
    let locked = |password: &str| {
        let mut pdf = pdf(b"", |pdf, page| {
            pdf.trailer
                .set("ID", vec![text_string("a"), text_string("b")]);
            let mark = dictionary! {
                "Subtype" => "Text", "Contents" => text_string("Is this true?"),
                "Rect" => vec![0.into(), 0.into(), 9.into(), 9.into()],
            };
            page.set("Annots", vec![mark.into()]);
        });
        let version = lopdf::EncryptionVersion::V2 {
            document: &pdf,
            owner_password: "owner",
            user_password: password,
            key_length: 128,
            permissions: lopdf::Permissions::all(),
        };
        let state = lopdf::EncryptionState::try_from(version).unwrap();
        pdf.encrypt(&state).unwrap();
        saved(pdf)
    };
    let desk = Desk::new();
    desk.stops("a.pdf", &locked("secret"), "it has a password");
    // Anyone can open this one. It only asks for a password before changes.
    desk.stops("a.pdf", &locked(""), "Comments");
}

/// A PDF with one part of this size, shown on the page this many times.
fn bomb(size: usize, shown: usize) -> Vec<u8> {
    let mut pdf = pdf(b"", |pdf, page| {
        let part = pdf.add_object(Stream::new(dictionary! {}, vec![b' '; size]));
        page.set("Contents", vec![part.into(); shown]);
    });
    pdf.compress();
    saved(pdf)
}

#[test]
fn a_pdf_that_unpacks_to_something_enormous_is_refused() {
    Desk::new().stops("a.pdf", &bomb(201 << 20, 1), "more than 200 MB");
}

#[test]
fn a_pdf_that_shows_one_large_part_again_and_again_is_refused() {
    Desk::new().stops("a.pdf", &bomb(30 << 20, 9), "more than 200 MB");
}

#[test]
fn a_personal_email_in_a_document_is_found() {
    let desk = Desk::new();
    desk.put("config.toml", b"emails = [\"zofia@example.com\"]");
    let words = |text: &str| word(&format!("<w:r><w:t>{text}</w:t></w:r>"));
    let text = desk.passes("a.docx", &words("Ask zofia@example.com"));
    assert!(text.contains("Your personal email"), "{text}");
    let text = desk.passes("a.docx", &words("Ask anna.zofia@example.com"));
    assert!(text.contains("found nothing"), "{text}");
    let page = saved(pdf(b"BT /F1 9 Tf (zofia@example.com) Tj ET", |_, _| {}));
    let text = desk.passes("a.pdf", &page);
    assert!(text.contains("Your personal email"), "{text}");
    let text = desk.passes("a.txt", b"zofia@example.com");
    assert!(text.contains("Your personal email"), "{text}");
}

#[test]
fn the_name_of_a_file_is_checked_but_not_where_it_is_kept() {
    let desk = Desk::new();
    fs::create_dir_all(desk.0.path().join("zofia/photos")).unwrap();
    let text = desk.passes("zofia/plan.txt", b"words");
    assert!(text.contains("found nothing"), "{text}");
    let text = desk.passes("zofia/plan-zofia.txt", b"words");
    assert!(text.contains("username in a file name"), "{text}");
    let (ok, text) = desk.run("file", &desk.0.path().join("zofia"));
    assert!(ok, "{text}");
    assert_eq!(text.matches("username in a folder name").count(), 1);
    assert!(!text.contains("username in a file name"), "{text}");
}

#[test]
fn a_private_file_is_known_by_the_folder_it_is_in() {
    let desk = Desk::new();
    fs::create_dir_all(desk.0.path().join(".codex")).unwrap();
    let text = desk.passes(".codex/auth.json", b"{}");
    assert!(text.contains("AI assistant sign-in"), "{text}");
    assert!(desk.passes("auth.json", b"{}").contains("found nothing"));
    assert!(desk.passes(".env", b"A=1").contains("Warnings:"));
}
