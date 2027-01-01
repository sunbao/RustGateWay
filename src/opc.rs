//! Bounded package and XML reader shared by Word and spreadsheet review.
use crate::Verdict;
use roxmltree::{Document, ParsingOptions};
use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read};
use zip::ZipArchive;
const BAD: Verdict = Verdict::Incomplete;
type Result<T> = std::result::Result<T, Verdict>;
pub(crate) const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
pub(crate) const WREL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
pub(crate) const CT: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
pub(crate) const MAX_EXPANDED: usize = 16 * 1024 * 1024;
const MAX_PARTS: usize = 256;
fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(BAD) }
}
fn valid_name(s: &str) -> bool {
    s.len() <= 192
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-[]/".contains(&b))
        && s.split('/').all(|v| !matches!(v, "" | "." | ".."))
}
fn u16at(data: &[u8], offset: usize) -> Result<usize> {
    let bytes = data.get(offset..offset + 2).ok_or(BAD)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]) as usize)
}

pub(crate) fn unpack(bytes: &[u8], budget: &mut usize) -> Result<HashMap<String, Vec<u8>>> {
    check(bytes.len() <= crate::http::MAX_BODY && bytes.ends_with(&[0, 0]))?;
    let end = bytes.len().checked_sub(22).ok_or(BAD)?;
    check(bytes[end..].starts_with(b"PK\x05\x06"))?;
    let mut zip = ZipArchive::new(Cursor::new(bytes)).map_err(|_| BAD)?;
    check(
        zip.len() <= MAX_PARTS
            && zip.offset() == 0
            && zip.comment().is_empty()
            && u16at(bytes, end + 10)? == zip.len()
            && !zip.has_overlapping_files().map_err(|_| BAD)?,
    )?;
    let central = zip.central_directory_start() as usize;
    let mut cursor = 0;
    let mut at = central;
    let mut entries = HashMap::new();
    let mut names = HashSet::new();
    for idx in 0..zip.len() {
        let mut file = zip.by_index(idx).map_err(|_| BAD)?;
        let name = file.name().map_err(|_| BAD)?.into_owned();
        let size = usize::try_from(file.size()).map_err(|_| BAD)?;
        check(
            valid_name(&name)
                && names.insert(name.to_ascii_lowercase())
                && file.is_file()
                && !file.encrypted()
                && file.comment().is_empty()
                && size <= 4 * 1024 * 1024
                && file.name_raw() == name.as_bytes(),
        )?;
        *budget = budget.checked_sub(size).ok_or(BAD)?;
        // Accept only contiguous entries with matching local/central names,
        // sizes and flags. No uninspected trailers, extras or data descriptors.
        check(
            file.header_start() == cursor as u64
                && cursor < central
                && at < end
                && bytes.get(cursor..cursor + 4) == Some(b"PK\x03\x04")
                && bytes.get(at..at + 4) == Some(b"PK\x01\x02")
                && u16at(bytes, cursor + 6)? & !0x0806 == 0
                && bytes.get(cursor + 6..cursor + 26) == bytes.get(at + 8..at + 28)
                && u16at(bytes, cursor + 26)? == name.len()
                && u16at(bytes, cursor + 28)? == 0
                && u16at(bytes, at + 28)? == name.len()
                && u16at(bytes, at + 30)? == 0
                && u16at(bytes, at + 32)? == 0
                && bytes.get(cursor + 30..cursor + 30 + name.len()) == Some(name.as_bytes())
                && bytes.get(at + 46..at + 46 + name.len()) == Some(name.as_bytes()),
        )?;
        at += 46 + name.len();
        cursor = (cursor + 30 + name.len())
            .checked_add(usize::try_from(file.compressed_size()).map_err(|_| BAD)?)
            .ok_or(BAD)?;
        check(cursor <= central)?;
        let mut data = Vec::with_capacity(size);
        (&mut file)
            .take(size as u64 + 1)
            .read_to_end(&mut data)
            .map_err(|_| BAD)?;
        check(data.len() == size)?;
        entries.insert(name, data);
    }
    check(at == end && cursor == central)?;
    Ok(entries)
}

pub(crate) fn xml(data: &[u8]) -> Result<Document<'_>> {
    let text = std::str::from_utf8(data).map_err(|_| BAD)?;
    let doc = Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 120_000,
            ..Default::default()
        },
    )
    .map_err(|_| BAD)?;
    check(
        !doc.descendants()
            .any(|n| n.is_pi() || n.is_comment() || n.ancestors().take(81).count() > 80),
    )?;
    Ok(doc)
}

/// Only the flat package grammar is supported. A parser that merely walks
/// the known links could otherwise skip arbitrary text or nested objects.
pub(crate) fn manifest(doc: &Document<'_>, links: bool) -> Result<()> {
    let root = doc.root_element();
    let tag = if links {
        (REL, "Relationships")
    } else {
        (CT, "Types")
    };
    check(root.has_tag_name(tag) && root.attributes().len() == 0)?;
    let mut ids = HashSet::new();
    for n in root.descendants().skip(1) {
        if n.is_text() {
            check(n.text().is_some_and(|s| s.trim().is_empty()))?;
            continue;
        }
        check(n.is_element() && n.parent() == Some(root))?;
        let (key, allowed): (&str, &[&str]) = if links {
            check(n.has_tag_name((REL, "Relationship")))?;
            check(
                n.attribute("Type").is_some_and(|s| !s.is_empty())
                    && n.attribute("Target").is_some_and(|s| !s.is_empty())
                    && n.attribute("TargetMode").is_none_or(|s| s == "Internal"),
            )?;
            ("Id", &["Id", "Type", "Target", "TargetMode"])
        } else {
            check(
                n.attribute("ContentType")
                    .is_some_and(|s| !s.is_empty() && !s.to_ascii_lowercase().contains("macro")),
            )?;
            if n.has_tag_name((CT, "Override")) {
                ("PartName", &["ContentType", "PartName"])
            } else {
                check(n.has_tag_name((CT, "Default")))?;
                ("Extension", &["ContentType", "Extension"])
            }
        };
        check(
            n.attributes()
                .all(|a| a.namespace().is_none() && allowed.contains(&a.name())),
        )?;
        let id = n.attribute(key).ok_or(BAD)?;
        check(!id.trim().is_empty() && ids.insert((key, id)))?;
    }
    check(!ids.is_empty())
}
