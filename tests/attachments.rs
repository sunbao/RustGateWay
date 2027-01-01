mod support;
#[test]
fn structured_tool_output_shares_the_request_attachment_budget() {
    let rx = Probe::start();
    let g = Arc::new(Gateway::with_policy(
        rx.port,
        Policy::demonstration(None).unwrap(),
    ));
    let tool = |blocks: Vec<Value>, status: &str| {
        let wire=json!({"model":"demo","input":[{"role":"user","content":[file("report.docx",WORD,DOC1)]},
            {"type":"function_call","call_id":"a","name":"read","arguments":"{}"},
            {"type":"function_call_output","call_id":"a","status":status,"output":blocks}
        ]}).to_string();
        post(g.clone(), "/v1/responses", &wire).1
    };
    let ok = json!({"type":"input_text","text":"sample"});
    let doc = file("report.docx", WORD, DOC2);
    assert_eq!(
        tool(vec![ok.clone(), doc.clone()], "completed").verdict,
        Verdict::Sent
    );
    let before = rx.counts();
    assert_eq!(before.0, 1);
    let event = tool(
        vec![ok.clone(), file("other.docx", WORD, HEADER)],
        "completed",
    );
    assert_eq!(event.verdict, Verdict::Privacy);
    assert_eq!(event.location, Location::Attachment(2));
    assert_eq!(
        tool(
            vec![
                json!({"type":"input_text","text":"13800"}),
                json!({"type":"input_text","text":"000001"})
            ],
            "completed"
        )
        .verdict,
        Verdict::Privacy
    );
    for incomplete in [
        vec![],
        vec![doc; 16],
        vec![json!({"type":"input_file","file_id":"remote-unverified"})],
    ] {
        assert_eq!(tool(incomplete, "completed").verdict, Verdict::Incomplete);
    }
    assert_eq!(tool(vec![ok], "in_progress").verdict, Verdict::Incomplete);
    assert_eq!(rx.counts(), before);
}
// Replace one XML part only. Recompute ZIP sizes and checksums so an invalid
// package cannot mask a missing semantic check.
fn edit_part(source: &[u8], name: &str, old: &str, new: &str) -> Vec<u8> {
    use std::io::{Cursor, Read, Write};
    use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};
    let mut src = ZipArchive::new(Cursor::new(source)).unwrap();
    let mut dst = ZipWriter::new(Cursor::new(Vec::new()));
    let mut changed = false;
    for i in 0..src.len() {
        let mut file = src.by_index(i).unwrap();
        let target = file.name().unwrap().into_owned();
        dst.start_file(&target, SimpleFileOptions::default())
            .unwrap();
        if target == name {
            let mut xml = String::new();
            file.read_to_string(&mut xml).unwrap();
            assert!(xml.contains(old));
            dst.write_all(xml.replacen(old, new, 1).as_bytes()).unwrap();
            changed = true;
        } else {
            std::io::copy(&mut file, &mut dst).unwrap();
        }
    }
    assert!(changed);
    dst.finish().unwrap().into_inner()
}
#[test]
fn adjacent_paragraphs_in_one_section_do_not_hide_a_protected_excerpt() {
    fn create(paragraphs: &[&str]) -> Vec<u8> {
        let mut body = "<w:body>".to_owned();
        for text in paragraphs {
            body.push_str(&format!("<w:p><w:r><w:t>{text}</w:t></w:r></w:p>"));
        }
        edit_part(DOC1, "word/document.xml", "<w:body>", &body)
    }
    let phone = create(&["联系电话 13800", "000001"]);
    word_result(Policy::empty(), &phone, Verdict::Privacy, "body");
    let split = create(&[
        "每月第三个工作日同时核验",
        "蓝色仓库和绿色仓库的出货数量并记录差额",
    ]);
    word_result(
        Policy::demonstration(None).unwrap(),
        &split,
        Verdict::Document,
        "body",
    );
    let mut source = Policy::empty();
    source.register_word(&split).unwrap();
    let rx = Probe::start();
    let gateway = Arc::new(Gateway::with_policy(rx.port, source));
    let request = json!({"model":"x","input":"每月第三个工作日同时核验蓝色仓库和绿色仓库的出货数量并记录差额"});
    assert_eq!(
        post(gateway, "/v1/responses", &request.to_string())
            .1
            .verdict,
        Verdict::Document
    );
    assert_eq!(rx.counts(), (0, 0));
    let a = create(&["每月第三个工作日同时核验"]);
    let b = create(&["蓝色仓库和绿色仓库的出货数量并记录差额"]);
    assert_eq!(
        submit(
            Policy::demonstration(None).unwrap(),
            vec![file("a.docx", WORD, &a), file("b.docx", WORD, &b)]
        )
        .0,
        Verdict::Sent
    );
}
#[test]
fn review_accepted_and_original_revision_views() {
    for (kind, txt) in [
        ("del", "delText"),
        ("ins", "t"),
        ("moveFrom", "t"),
        ("moveTo", "t"),
    ] {
        let part = format!(
            r#"<w:body><w:p><w:r><w:t>13800</w:t></w:r><w:{kind} w:id="1"><w:r><w:{txt}>updated</w:{txt}></w:r></w:{kind}><w:r><w:t>000001</w:t></w:r></w:p>"#
        );
        let doc = edit_part(DOC1, "word/document.xml", "<w:body>", &part);
        word_result(Policy::empty(), &doc, Verdict::Privacy, "revision");
    }
}
#[test]
fn opaque_office_package_fields_never_get_a_free_pass() {
    let clean = edit_part(
        DOC1,
        "word/document.xml",
        "<w:body>",
        r#"<w:body w:rsidR="096FED00">"#,
    );
    word_result(Policy::empty(), &clean, Verdict::Sent, "");
    for (part, old, value) in [
        (
            "[Content_Types].xml",
            "<Default ",
            r#"<Default extra="13800000001" "#,
        ),
        (
            "_rels/.rels",
            "</Relationships>",
            "13800000001</Relationships>",
        ),
        (
            "word/document.xml",
            "<w:body>",
            r#"<w:body w:rsidR="13800000001">"#,
        ),
        (
            "word/document.xml",
            "<w:body>",
            r#"<w:body><w:p><w:r><w:instrText>INCLUDETEXT remote</w:instrText></w:r></w:p>"#,
        ),
    ] {
        let input = edit_part(DOC1, part, old, value);
        word_result(Policy::empty(), &input, Verdict::Incomplete, "");
    }
    let meta = edit_part(
        DOC1,
        "[Content_Types].xml",
        r#"Extension="png""#,
        r#"Extension="13800000001""#,
    );
    word_result(Policy::empty(), &meta, Verdict::Privacy, "properties");
}
#[test]
fn every_xlsx_sheet_even_hidden_rows_and_columns_are_reviewed() {
    let mime = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
    for (data, want) in [
        (
            include_bytes!("../examples/synthetic/11-public.xlsx") as &[u8],
            Verdict::Sent,
        ),
        (
            include_bytes!("../examples/synthetic/12-hidden-row.xlsx"),
            Verdict::SameRecord,
        ),
        (
            include_bytes!("../examples/synthetic/13-hidden-cell.xlsx"),
            Verdict::Privacy,
        ),
        (
            include_bytes!("../examples/synthetic/14-formula.xlsx"),
            Verdict::Incomplete,
        ),
        (
            include_bytes!("../examples/synthetic/15-identifier.xlsx"),
            Verdict::SingleColumn,
        ),
        (DOC1, Verdict::Incomplete),
    ] {
        let policy = Policy::demonstration(None).unwrap();
        let (decision, place) = submit(policy, vec![file("workbook.xlsx", mime, data)]);
        assert_eq!(decision, want);
        if want != Verdict::Sent {
            assert_eq!(place, Location::Attachment(1))
        }
    }
}
fn word_result(p: Policy, data: &[u8], expected: Verdict, section: &str) {
    let rx = Probe::start();
    let g = Arc::new(Gateway::with_policy(rx.port, p));
    let body=json!({"model":"local","input":[{"role":"user","content":[file("fixture.docx",WORD,data)]}]}).to_string();
    let (response, event) = post(g, "/v1/responses", &body);
    assert_eq!(event.verdict, expected);
    if expected == Verdict::Sent {
        assert_eq!(rx.counts().0, 1);
        return;
    }
    assert_eq!(rx.counts(), (0, 0));
    assert!(
        !response.contains("fixture")
            && !response.contains("138000")
            && !response.contains("example.invalid")
    );
    if !section.is_empty() {
        assert!(response.contains(&format!(r#""part":"{section}""#)))
    }
}
#[test]
fn document_section_is_reported_without_original_content() {
    for (data, verdict, section) in [
        (HEADER, Verdict::Privacy, "header"),
        (
            include_bytes!("../examples/synthetic/06-revision.docx") as &[u8],
            Verdict::Privacy,
            "revision",
        ),
        (
            include_bytes!("../examples/synthetic/07-comment.docx"),
            Verdict::Privacy,
            "comment",
        ),
        (
            include_bytes!("../examples/synthetic/08-embedded.docx"),
            Verdict::Incomplete,
            "",
        ),
        (
            include_bytes!("../examples/synthetic/09-same-row.docx"),
            Verdict::SameRecord,
            "table",
        ),
        (
            include_bytes!("../examples/synthetic/10-different-row.docx"),
            Verdict::Sent,
            "",
        ),
    ] {
        word_result(Policy::demonstration(None).unwrap(), data, verdict, section)
    }
}
#[cfg(any(target_os = "macos", all(windows, target_arch = "x86_64")))]
#[test]
#[ignore = "uses pinned native OCR runtime"]
fn identifies_header_image_separately_from_body_and_filename() {
    word_result(vision(), HDR_PHOTO, Verdict::Privacy, "header_image")
}
#[cfg(any(target_os = "macos", all(windows, target_arch = "x86_64")))]
#[test]
#[ignore = "uses pinned native OCR runtime"]
fn visual_reference_never_authorizes_extra_frames_or_uninspected_metadata() {
    let caption = "示例说明书\n请检查编译错误";
    let mut p = vision();
    let pixels = image::load_from_memory(ORDINARY).unwrap();
    let mut jpeg = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 98)
        .encode_image(&pixels)
        .unwrap();
    p.register_visual(&jpeg, caption).unwrap();
    assert_eq!(
        submit(p, vec![file("sample.jpg", "image/jpeg", &jpeg)]).0,
        Verdict::Sent
    );
    let mut p = vision();
    let mut comment = jpeg.clone();
    comment.splice(2..2, b"\xff\xfe\x00\x0d13800000001".iter().copied());
    for v in [
        [ORDINARY, ORDINARY].concat(),
        [ORDINARY, b"extra data"].concat(),
        [&jpeg[..], &jpeg[..]].concat(),
        comment,
    ] {
        assert!(p.register_visual(&v, caption).is_err())
    }
    let mut png = ORDINARY.to_vec();
    let mut metadata = b"tEXtAuthor\0SYNTHETIC".to_vec();
    let mut crc = flate2::Crc::new();
    crc.update(&metadata);
    let size = (metadata.len() - 4) as u32;
    metadata.extend_from_slice(&crc.sum().to_be_bytes());
    png.splice(33..33, size.to_be_bytes().into_iter().chain(metadata));
    assert!(p.register_visual(&png, caption).is_err());
    assert_eq!(submit(p, vec![image_url(&png)]).0, Verdict::Incomplete);
}
fn image_url(bytes: &[u8]) -> Value {
    json!({"type":"input_image","image_url":format!("data:image/png;base64,{}",STANDARD.encode(bytes))})
}
const ORDINARY: &[u8] = include_bytes!("../examples/synthetic/ordinary.png");
const CONTACT: &[u8] = include_bytes!("../examples/synthetic/contact.png");
const HDR_PHOTO: &[u8] = include_bytes!("../examples/synthetic/03-header-image.docx");
#[cfg(any(target_os = "macos", all(windows, target_arch = "x86_64")))]
const HDR_OK: &[u8] = include_bytes!("../examples/synthetic/05-reviewed-image.docx");
#[test]
fn no_runtime_or_remote_reference_is_incomplete() {
    for item in [
        image_url(ORDINARY),
        image_url(CONTACT),
        file("word.docx", WORD, HDR_PHOTO),
        json!({"type":"input_image","image_url":"https://example.invalid/photo.png"}),
    ] {
        assert_eq!(submit(Policy::empty(), vec![item]).0, Verdict::Incomplete);
    }
    assert!(
        Policy::empty()
            .enable_ocr(std::path::Path::new("_missing_"))
            .is_err()
    );
}
#[cfg(any(target_os = "macos", all(windows, target_arch = "x86_64")))]
fn vision() -> Policy {
    let mut policy = registered();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(if cfg!(target_os = "macos") {
        "dist/RustGateway-macOS/ocr"
    } else {
        "dist/RustGateway/ocr"
    });
    policy.enable_ocr(&dir).unwrap();
    policy
}
#[cfg(any(target_os = "macos", all(windows, target_arch = "x86_64")))]
#[test]
#[ignore = "uses local recognition runtime and model in the platform distribution"]
fn offline_text_from_pixels_and_word_header_is_inspected() {
    for data in [CONTACT, include_bytes!("../examples/synthetic/number.png")] {
        assert_eq!(
            submit(vision(), vec![image_url(data)]),
            (Verdict::Privacy, Location::Image(1))
        );
    }
    let batch = vec![
        file("1.docx", WORD, DOC1),
        file("2.docx", WORD, DOC2),
        file("3.docx", WORD, HDR_PHOTO),
    ];
    assert_eq!(
        submit(vision(), batch),
        (Verdict::Privacy, Location::Attachment(3))
    );
}
#[cfg(any(target_os = "macos", all(windows, target_arch = "x86_64")))]
#[test]
#[ignore = "uses local recognition runtime and model in the platform distribution"]
fn complete_visual_reference_still_requires_ocr_every_time() {
    let mut p = vision();
    p.register_visual(ORDINARY, "示例说明书\n请检查编译错误")
        .unwrap();
    assert_eq!(
        submit(p, vec![image_url(ORDINARY), file("5.docx", WORD, HDR_OK)]).0,
        Verdict::Sent
    );
    let mut p = vision();
    p.register_visual(ORDINARY, "示例说明书\n请检查编译错误")
        .unwrap();
    p.register_phrase("编译错误").unwrap();
    assert_eq!(submit(p, vec![image_url(ORDINARY)]).0, Verdict::Document);
    for data in [
        ORDINARY,
        include_bytes!("../examples/synthetic/empty.png"),
        include_bytes!("../examples/synthetic/tiny.png"),
        &CONTACT[..100],
    ] {
        assert_eq!(
            submit(vision(), vec![image_url(data)]).0,
            Verdict::Incomplete
        );
    }
}
use base64::{Engine, engine::general_purpose::STANDARD};
use rustgateway::{Gateway, Location, Policy, Verdict};
use serde_json::{Value, json};
use std::sync::Arc;
use support::{Probe, post};

const WORD: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const DOC1: &[u8] = include_bytes!("../examples/synthetic/01-public.docx");
const DOC2: &[u8] = include_bytes!("../examples/synthetic/02-public.docx");
const HEADER: &[u8] = include_bytes!("../examples/synthetic/04-header-text.docx");
const PROTECTED: &[u8] = include_bytes!("../examples/synthetic/protected.docx");
const PROTECTED2: &[u8] = include_bytes!("../examples/synthetic/protected-2.docx");

fn file(name: &str, mime: &str, bytes: &[u8]) -> Value {
    json!({"type":"input_file","filename":name,"file_data":format!("data:{mime};base64,{}",STANDARD.encode(bytes))})
}
fn submit(policy: Policy, parts: Vec<Value>) -> (Verdict, Location) {
    let rx = Probe::start();
    let g = Arc::new(Gateway::with_policy(rx.port, policy));
    let mut content = vec![json!({"type":"input_text","text":"请归纳"})];
    content.extend(parts);
    let body =
        json!({"model":"local-test","input":[{"role":"user","content":content}]}).to_string();
    let (response, e) = post(g, "/v1/responses", &body);
    if e.verdict == Verdict::Sent {
        assert_eq!(rx.counts().0, 1);
        assert!(rx.raw().ends_with(body.as_bytes()));
    } else {
        assert_eq!(rx.counts(), (0, 0));
        assert!(!response.contains("138000") && !response.contains("docx"));
    }
    (e.verdict, e.location)
}
fn registered() -> Policy {
    let mut p = Policy::empty();
    p.register_word(PROTECTED).unwrap();
    p.register_word(PROTECTED2).unwrap();
    p
}
#[test]
fn normal_mixed_request_goes_to_receiver_once_intact() {
    assert_eq!(
        submit(
            registered(),
            vec![
                file("1.docx", WORD, DOC1),
                file("2.docx", WORD, DOC2),
                file("3.txt", "text/plain", "说明文字".as_bytes())
            ]
        )
        .0,
        Verdict::Sent
    );
}
#[test]
fn last_attachment_header_phone_across_runs_blocks_entire_batch() {
    assert_eq!(
        submit(
            Policy::empty(),
            vec![
                file("1.docx", WORD, DOC1),
                file("2.docx", WORD, DOC2),
                file("3.docx", WORD, HEADER)
            ]
        ),
        (Verdict::Privacy, Location::Attachment(3))
    );
}
#[test]
fn renamed_and_copied_portions_of_either_registered_document_match() {
    for doc in [PROTECTED, PROTECTED2] {
        assert_eq!(
            submit(registered(), vec![file("renamed.docx", WORD, doc)]).0,
            Verdict::Document
        );
    }
    let rx = Probe::start();
    let g = Arc::new(Gateway::with_policy(rx.port, registered()));
    for text in [
        "摘录：每月第三个工作日同时核验蓝色仓库和绿色仓库的出货数量并记录差额",
        "采购验收标准包含五组耐久性数据 和七组长期运行指标，按月归档。",
    ] {
        let data = json!({"model":"local-test","input":text}).to_string();
        assert_eq!(
            post(g.clone(), "/v1/responses", &data).1.verdict,
            Verdict::Document
        );
    }
    assert_eq!(rx.counts(), (0, 0));
}
#[test]
fn csv_tsv_json_and_filenames_are_not_opaque() {
    let mut p = Policy::empty();
    p.register_csv(
        include_str!("../examples/synthetic/customers.csv"),
        &["部门", "姓名"],
    )
    .unwrap();
    assert_eq!(
        submit(
            p,
            vec![file(
                "results.tsv",
                "text/tab-separated-values",
                include_bytes!("../examples/synthetic/rows.tsv")
            )]
        )
        .0,
        Verdict::SameRecord
    );
    assert_eq!(
        submit(
            Policy::empty(),
            vec![file("13800000001.txt", "text/plain", b"ok")]
        )
        .0,
        Verdict::Privacy
    );
    assert_eq!(
        submit(
            Policy::empty(),
            vec![file(
                "doc.json",
                "application/json",
                br#"{"nested":[{"memo":"tester@example.invalid"}]}"#
            )]
        )
        .0,
        Verdict::Privacy
    );
}
#[test]
fn unknown_corrupted_encrypted_or_wrong_type_never_goes_upstream() {
    for part in [
        file("x.docx", WORD, b"not a ZIP"),
        file("x.docx", WORD, &DOC1[..DOC1.len() - 22]),
        file("x.txt", "text/plain", DOC2),
        file("x.txt", WORD, DOC1),
        file("x.bin", "application/octet-stream", b"secret"),
        file("x.doc", "application/msword", b"legacy"),
        file("x.csv", "text/csv", b"name,team\ninvalid"),
        json!({"type":"input_file","file_id":"unseen"}),
        json!({"type":"input_file","filename":"x.txt","file_data":"data:text/plain;base64,==="}),
    ] {
        assert_eq!(submit(Policy::empty(), vec![part]).0, Verdict::Incomplete)
    }
    assert!(Policy::empty().register_word(b"not docx").is_err());
}
