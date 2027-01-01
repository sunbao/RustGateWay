//! Read a bounded, self-contained DOCX package in memory. No extraction to
//! disk, no external relationship traversal and no execution of Office code.
use crate::opc::{CT, WREL, manifest, unpack, xml};
use crate::policy::{Tag, fingerprint, fresh};
use crate::{Part, Verdict, review};
use roxmltree::Document;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
const BAD: Verdict = Verdict::Incomplete;
type Result<T> = std::result::Result<T, Verdict>;
const WORD: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const MAIN: &str =
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml";
const MAX_INDEX: usize = 250_000;
const WIDTH: usize = 24;

#[derive(Default)]
pub(crate) struct Word {
    pub lines: Vec<(Part, String)>,
    pub metadata: Vec<String>,
    pub images: Vec<(Part, String, Vec<u8>)>,
    pub tables: Vec<String>,
}
fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(BAD) }
}
// Only explicitly classified document parts may contribute to a decision.
fn part_kind(name: &str) -> Option<&str> {
    let leaf = name.strip_prefix("word/")?.strip_suffix(".xml")?;
    match leaf.trim_end_matches(|c: char| c.is_ascii_digit()) {
        "document" if leaf == "document" => Some("document"),
        "header" => Some("hdr"),
        "footer" => Some("ftr"),
        "footnotes" => Some("footnotes"),
        "endnotes" => Some("endnotes"),
        "comments" => Some("comments"),
        "styles" | "settings" | "numbering" | "fontTable" | "webSettings" | "theme/theme" => {
            Some("aux")
        }
        _ => None,
    }
}
#[derive(Default)]
struct Paragraph {
    all: String,
    original: String,
    accepted: String,
    revised: bool,
}
impl Paragraph {
    fn push(&mut self, n: roxmltree::Node<'_, '_>, text: &str) -> Result<()> {
        let mut removed = false;
        let mut inserted = false;
        for a in n
            .ancestors()
            .filter(|a| a.tag_name().namespace() == Some(WORD))
        {
            match a.tag_name().name() {
                "del" | "delText" | "delInstrText" | "moveFrom" => removed = true,
                "ins" | "moveTo" => inserted = true,
                _ => (),
            }
        }
        check(!(inserted && removed))?;
        self.revised |= removed || inserted;
        self.all.push_str(text);
        if !inserted {
            self.original.push_str(text)
        }
        if !removed {
            self.accepted.push_str(text)
        }
        Ok(())
    }
    fn finish(&mut self, out: &mut Word, source: Part) {
        let p = std::mem::take(self);
        if p.all.is_empty() {
            return;
        }
        if p.revised {
            for v in [p.original, p.accepted] {
                if !v.is_empty() && v != p.all {
                    out.lines.push((Part::Revision, v))
                }
            }
            out.lines.push((Part::Revision, p.all))
        } else {
            out.lines.push((source, p.all))
        }
    }
}
// Treat consecutive plain paragraphs of the same body, header or footer as
// one passage. Preserve line endings for record checks. Never cross a table,
// revision view, unrelated story, part or package boundary.
fn finish_passage(out: &mut Word, start: Option<usize>, source: Part) {
    let Some(start) = start else { return };
    let lines = &out.lines[start..];
    if lines.len() < 2 || lines.iter().any(|(part, _)| *part != source) {
        return;
    }
    let passage = lines
        .iter()
        .map(|(_, text)| text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    out.lines.truncate(start);
    out.lines.push((source, passage));
}
fn extract(doc: &Document<'_>, out: &mut Word, source: Part) -> Result<()> {
    let mut paragraph = Paragraph::default();
    let mut passage = None;
    let mut last = None;
    for n in doc.descendants() {
        if n.is_element() {
            check(!matches!(
                n.tag_name().name(),
                "altChunk"
                    | "oleObject"
                    | "OLEObject"
                    | "binData"
                    | "object"
                    | "control"
                    | "subDoc"
                    | "instrText"
                    | "fldSimple"
                    | "fldChar"
                    | "altChunkPr"
                    | "dataBinding"
                    | "vanish"
                    | "webHidden"
                    | "specVanish"
                    | "vMerge"
                    | "hMerge"
                    | "gridSpan"
                    | "attachedTemplate"
            ))?;
            for attr in n.attributes() {
                let s = attr.value();
                if matches!(
                    attr.name(),
                    "rsidR" | "rsidRDefault" | "rsidSect" | "rsidP" | "rsidRPr" | "rsidDel"
                ) {
                    check(
                        attr.namespace() == Some(WORD)
                            && s.len() == 8
                            && s.bytes().all(|c| c.is_ascii_hexdigit()),
                    )?;
                } else if !s.is_empty() {
                    out.metadata.push(s.to_owned());
                }
            }
        }
        if n.has_tag_name((WORD, "p")) {
            paragraph.finish(out, source);
            let direct = n.parent().is_some_and(|p| {
                p.has_tag_name((WORD, "body"))
                    || p.has_tag_name((WORD, "hdr"))
                    || p.has_tag_name((WORD, "ftr"))
            });
            if !direct
                || n.prev_sibling_element() != last
                || out.lines.last().is_some_and(|(p, _)| *p == Part::Revision)
            {
                finish_passage(out, passage.take(), source);
            }
            if direct {
                passage.get_or_insert(out.lines.len());
            }
            last = Some(n);
        }
        if n.is_text() {
            let value = n.text().ok_or(BAD)?;
            if !value.trim().is_empty() || n.parent().is_some_and(|p| p.has_tag_name((WORD, "t"))) {
                if source == Part::Properties {
                    out.metadata.push(value.to_owned())
                }
                paragraph.push(n, value)?;
            }
        }
        if n.has_tag_name((WORD, "tbl")) {
            let mut table = Vec::new();
            check(!n.ancestors().skip(1).any(|v| v.has_tag_name((WORD, "tbl"))))?;
            // Changes to a table may change which row a value belongs to.
            check(!n.descendants().any(|t| {
                matches!(
                    t.tag_name().name(),
                    "del"
                        | "ins"
                        | "moveFrom"
                        | "moveTo"
                        | "delText"
                        | "cellDel"
                        | "cellIns"
                        | "cellMerge"
                        | "gridBefore"
                        | "gridAfter"
                )
            }))?;
            check(n.descendants().all(|t| {
                (!t.has_tag_name((WORD, "tr")) || t.parent() == Some(n))
                    && (!t.has_tag_name((WORD, "tc"))
                        || t.parent().is_some_and(|p| p.has_tag_name((WORD, "tr"))))
            }))?;
            for row in n.children().filter(|r| r.has_tag_name((WORD, "tr"))) {
                let cells: Vec<String> = row
                    .children()
                    .filter(|c| c.has_tag_name((WORD, "tc")))
                    .map(|c| {
                        c.descendants()
                            .filter(|d| d.is_text())
                            .filter_map(|d| d.text())
                            .collect()
                    })
                    .collect();
                check(!cells.is_empty() && cells.iter().all(|c| !c.contains(['\t', '\n', '\r'])))?;
                table.push(cells.join("\t"));
            }
            check(!table.is_empty())?;
            out.tables.push(table.join("\n"));
        }
    }
    paragraph.finish(out, source);
    finish_passage(out, passage, source);
    check(out.metadata.len() <= 100_000 && out.lines.len() <= 50_000)?;
    Ok(())
}

pub(crate) fn parse(bytes: &[u8], budget: &mut usize) -> Result<Word> {
    let files = unpack(bytes, budget)?;
    let types = xml(files.get("[Content_Types].xml").ok_or(BAD)?)?;
    manifest(&types, false)?;
    let mut out = Word::default();
    let mut main = false;
    for node in types.root_element().children().filter(|n| n.is_element()) {
        out.metadata
            .extend(node.attributes().map(|a| a.value().to_owned()));
        let ty = node.attribute("ContentType").ok_or(BAD)?;
        if node.has_tag_name((CT, "Override")) {
            let name = node
                .attribute("PartName")
                .and_then(|v| v.strip_prefix('/'))
                .ok_or(BAD)?;
            check(files.contains_key(name))?;
            if name == "word/document.xml" {
                check(!main && ty == MAIN)?;
                main = true;
            }
        }
    }
    check(main && files.contains_key("_rels/.rels"))?;
    let mut reach = HashSet::new();
    let mut header_pictures = HashSet::new();
    let mut refs = HashSet::new();
    let mut main_rel = false;
    for (name, data) in &files {
        if !name.ends_with(".rels") {
            continue;
        }
        let (source, base) = if name == "_rels/.rels" {
            (String::new(), "")
        } else {
            let leaf = name
                .strip_prefix("word/_rels/")
                .and_then(|v| v.strip_suffix(".rels"))
                .ok_or(BAD)?;
            let s = format!("word/{leaf}");
            check(files.contains_key(&s))?;
            (s, "word/")
        };
        let rels = xml(data)?;
        manifest(&rels, true)?;
        for link in rels.root_element().children().filter(|n| n.is_element()) {
            let id = link.attribute("Id").ok_or(BAD)?;
            let target = link.attribute("Target").ok_or(BAD)?;
            let ty = link.attribute("Type").ok_or(BAD)?;
            let resolved = if let Some(path) = target.strip_prefix('/') {
                path.to_owned()
            } else {
                format!("{base}{target}")
            };
            check(files.contains_key(&resolved) && refs.insert((source.clone(), id.to_owned())))?;
            if name == "_rels/.rels" && ty == format!("{WREL}/officeDocument") {
                check(!main_rel && resolved == "word/document.xml")?;
                main_rel = true;
            }
            if part_kind(&source) == Some("hdr") && ty == format!("{WREL}/image") {
                header_pictures.insert(resolved.clone());
            }
            reach.insert(resolved);
            out.metadata
                .extend([target.to_owned(), id.to_owned(), ty.to_owned()]);
        }
    }
    check(main_rel)?;
    for (name, data) in &files {
        if name == "[Content_Types].xml" || name.ends_with(".rels") {
            continue;
        }
        check(reach.contains(name))?;
        out.metadata.push(name.to_owned());
        if name.starts_with("word/media/")
            && [".png", ".jpeg", ".jpg"].iter().any(|e| name.ends_with(*e))
        {
            check(out.images.len() < 16)?;
            let place = if header_pictures.contains(name) {
                Part::HeaderImage
            } else {
                Part::EmbeddedImage
            };
            out.images.push((place, name.clone(), data.clone()));
            continue;
        }
        let doc = xml(data)?;
        if let Some(k) = part_kind(name) {
            check(k == "aux" || doc.root_element().has_tag_name((WORD, k)))?;
        } else {
            check(matches!(
                name.as_str(),
                "docProps/core.xml" | "docProps/app.xml" | "docProps/custom.xml"
            ))?;
        }
        for a in doc
            .descendants()
            .flat_map(|n| n.attributes())
            .filter(|a| a.namespace() == Some(WREL))
        {
            check(refs.contains(&(name.clone(), a.value().to_owned())))?;
        }
        let source = match part_kind(name) {
            Some("document") => Part::Body,
            Some("hdr") => Part::Header,
            Some("ftr") => Part::Footer,
            Some("footnotes" | "endnotes") => Part::Note,
            Some("comments") => Part::Comment,
            _ => Part::Properties,
        };
        extract(&doc, &mut out, source)?;
    }
    check(!out.lines.is_empty() || !out.images.is_empty())?;
    Ok(out)
}

fn compact(text: &str) -> String {
    let mut value = review::normalize(text);
    value.retain(|c| !c.is_whitespace());
    value
}
fn windows(value: &str, width: usize) -> impl Iterator<Item = &str> {
    value
        .char_indices()
        .zip(value.char_indices().skip(width - 1))
        .map(move |((start, _), (end, c))| &value[start..end + c.len_utf8()])
}
struct Matches {
    seed: RandomState,
    tags: HashMap<u64, HashSet<Tag>>,
    lengths: u128,
}
impl Matches {
    fn push(&mut self, key: &Tag, s: &str) {
        self.lengths |= 1u128 << s.len();
        self.tags
            .entry(self.seed.hash_one(s))
            .or_default()
            .insert(fingerprint(key, b"text-v1", [s]));
    }
    fn contains(&self, key: &Tag, s: &str) -> bool {
        if self.lengths & (1u128 << s.len()) == 0 {
            return false;
        }
        self.tags
            .get(&self.seed.hash_one(s))
            .is_some_and(|tags| tags.contains(&fingerprint(key, b"text-v1", [s])))
    }
}

pub(crate) struct Documents {
    key: Tag,
    groups: HashMap<usize, Matches>,
    files: HashSet<Tag>,
    count: usize,
}
impl Documents {
    pub fn new() -> Result<Self> {
        Ok(Self {
            key: fresh()?,
            groups: HashMap::new(),
            files: HashSet::new(),
            count: 0,
        })
    }
    pub fn register(&mut self, bytes: &[u8], word: Word) -> Result<()> {
        check(self.files.len() < 32 && word.images.is_empty())?;
        let lines = word
            .lines
            .iter()
            .map(|(_, l)| compact(l))
            .collect::<Vec<_>>();
        let size = lines
            .iter()
            .map(|l| l.chars().count().saturating_sub(WIDTH - 1))
            .sum::<usize>();
        check(self.count + size <= MAX_INDEX)?;
        let digest = sha2_digest(bytes);
        self.files
            .insert(fingerprint(&self.key, b"file-v1", [digest.as_str()]));
        for line in &lines {
            for window in windows(line, WIDTH) {
                self.add(window, WIDTH);
            }
        }
        Ok(())
    }
    fn add(&mut self, s: &str, len: usize) {
        let group = self.groups.entry(len).or_insert_with(|| Matches {
            seed: RandomState::new(),
            tags: HashMap::new(),
            lengths: 0,
        });
        group.push(&self.key, s);
        self.count += 1;
    }
    pub fn phrase(&mut self, text: &str) -> Result<()> {
        let s = compact(text);
        let len = s.chars().count();
        check((1..=WIDTH).contains(&len) && self.count < MAX_INDEX)?;
        self.add(&s, len);
        Ok(())
    }
    pub fn original(&self, bytes: &[u8]) -> bool {
        let digest = sha2_digest(bytes);
        self.files
            .contains(&fingerprint(&self.key, b"file-v1", [digest.as_str()]))
    }
    pub fn contains_normalized(&self, text: &str) -> bool {
        if self.groups.is_empty() {
            return false;
        }
        // No ASCII window can match a group consisting entirely of wider
        // UTF-8 strings. Avoid materializing a second full buffer in this case.
        if text.is_ascii()
            && self
                .groups
                .iter()
                .all(|(width, group)| group.lengths & (1u128 << *width) == 0)
        {
            return false;
        }
        let data = text
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>();
        let ascii = data.is_ascii();
        self.groups.iter().any(|(width, group)| {
            // Every candidate still spans exactly width Unicode scalars.
            // An ASCII window cannot equal a longer UTF-8 representation.
            if ascii && group.lengths & (1u128 << *width) == 0 {
                return false;
            }
            windows(&data, *width).any(|part| group.contains(&self.key, part))
        })
    }
}
fn sha2_digest(data: &[u8]) -> String {
    use sha2::Digest;
    format!("{:x}", sha2::Sha256::digest(data))
}
