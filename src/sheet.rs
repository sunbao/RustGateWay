//! XLSX subset for plain query exports. No formulas, external data,
//! macros, custom formatting of numeric fields, drawings or hidden objects.
//! Visibility flags never determine which sheets/columns/rows are examined.
use crate::{
    Location, Policy, Verdict,
    opc::{self, CT, WREL},
};
use roxmltree::{Document, Node};
use std::collections::{HashMap, HashSet};
pub(crate) const MIME: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
const NS: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const BAD: Verdict = Verdict::Incomplete;
type Result<T> = std::result::Result<T, Verdict>;
fn require(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(BAD) }
}
fn sheet_name(s: &str) -> bool {
    s.strip_prefix("xl/worksheets/sheet")
        .and_then(|v| v.strip_suffix(".xml"))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}
fn audit(policy: &Policy, loc: Location, text: &str) -> Result<()> {
    // Escaped XML data is already decoded. Do not silently interpret Excel's
    // additional escape language as literal visible characters.
    if text.contains("_x")
        && text.as_bytes().windows(7).any(|w| {
            w.starts_with(b"_x") && w[6] == b'_' && w[2..6].iter().all(u8::is_ascii_hexdigit)
        })
    {
        return Err(BAD);
    }
    policy.inspect(text, loc).map_err(|f| f.verdict)
}
fn index(reference: &str, row: usize) -> Result<usize> {
    let cut = reference.bytes().take_while(u8::is_ascii_uppercase).count();
    require((1..=2).contains(&cut) && reference[cut..] == row.to_string())?;
    let col = reference.as_bytes()[..cut]
        .iter()
        .fold(0usize, |v, &b| v * 26 + (b - b'A' + 1) as usize);
    require((1..=128).contains(&col))?;
    Ok(col - 1)
}
fn literal(node: Node<'_, '_>) -> Result<String> {
    let mut result = String::new();
    for child in node.descendants().skip(1) {
        if child.is_element() {
            require(child.has_tag_name((NS, "t")) || child.has_tag_name((NS, "r")))?
        }
        if child.is_text() && child.parent().is_some_and(|p| p.has_tag_name((NS, "t"))) {
            result.push_str(child.text().ok_or(BAD)?);
        }
    }
    require(result.len() <= 65_536)?;
    Ok(result)
}
fn cell(c: Node<'_, '_>, strings: &[String]) -> Result<String> {
    let mut nodes = c.children().filter(|n| n.is_element());
    let Some(first) = nodes.next() else {
        return Ok(String::new());
    };
    require(nodes.next().is_none())?;
    match c.attribute("t").unwrap_or("n") {
        "inlineStr" => {
            require(first.has_tag_name((NS, "is")))?;
            literal(first)
        }
        "s" => {
            require(first.has_tag_name((NS, "v")))?;
            let idx = first.text().ok_or(BAD)?.parse::<usize>().map_err(|_| BAD)?;
            strings.get(idx).cloned().ok_or(BAD)
        }
        "n" | "b" => {
            require(first.has_tag_name((NS, "v")) && c.attribute("s").is_none_or(|v| v == "0"))?;
            let value = first.text().ok_or(BAD)?;
            require(value.len() <= 32 && value.parse::<i64>().is_ok())?;
            Ok(value.to_owned())
        }
        _ => Err(BAD),
    }
}
fn table(
    policy: &Policy,
    loc: Location,
    doc: &Document<'_>,
    strings: &[String],
    budget: &mut usize,
) -> Result<()> {
    let root = doc.root_element();
    require(root.has_tag_name((NS, "worksheet")))?;
    let mut sets = root
        .children()
        .filter(|n| n.has_tag_name((NS, "sheetData")));
    let rows = sets.next().ok_or(BAD)?;
    require(sets.next().is_none())?;
    let mut previous = 0;
    let mut writer = csv::WriterBuilder::new()
        .delimiter(b'\t')
        .from_writer(Vec::new());
    let mut columns = None;
    let mut inspected = 0;
    for row in rows.children().filter(|n| n.is_element()) {
        require(row.has_tag_name((NS, "row")))?;
        let r = row
            .attribute("r")
            .ok_or(BAD)?
            .parse::<usize>()
            .map_err(|_| BAD)?;
        require(r > previous && r <= 50_000)?;
        previous = r;
        let mut values = Vec::new();
        for c in row.children().filter(|n| n.is_element()) {
            require(c.has_tag_name((NS, "c")))?;
            let col = index(c.attribute("r").ok_or(BAD)?, r)?;
            require(col >= values.len())?;
            values.resize(col, String::new());
            let value = cell(c, strings)?;
            *budget = budget.checked_sub(value.len() + 1).ok_or(BAD)?;
            audit(policy, loc, &value)?;
            values.push(value);
            inspected += 1;
        }
        if values.is_empty() {
            continue;
        }
        let width = *columns.get_or_insert(values.len());
        require(values.len() <= width)?;
        values.resize(width, String::new());
        writer.write_record(values).map_err(|_| BAD)?;
    }
    require(
        inspected
            == doc
                .descendants()
                .filter(|n| n.has_tag_name((NS, "c")))
                .count()
            && columns.is_some(),
    )?;
    let bytes = writer.into_inner().map_err(|_| BAD)?;
    policy.table(std::str::from_utf8(&bytes).map_err(|_| BAD)?, b'\t')
}
pub(crate) fn inspect(
    policy: &Policy,
    data: &[u8],
    loc: Location,
    budget: &mut usize,
) -> Result<()> {
    let files = opc::unpack(data, budget)?;
    let part = |name: &str| files.get(name).ok_or(BAD).and_then(|d| opc::xml(d));
    let types = part("[Content_Types].xml")?;
    opc::manifest(&types, false)?;
    const MAIN: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml";
    require(types.descendants().any(|n| {
        n.has_tag_name((CT, "Override"))
            && n.attribute("PartName") == Some("/xl/workbook.xml")
            && n.attribute("ContentType") == Some(MAIN)
    }))?;
    let mut sheets = HashMap::new();
    let mut targets = HashSet::new();
    for (name, base) in [("_rels/.rels", ""), ("xl/_rels/workbook.xml.rels", "xl/")] {
        let rel = part(name)?;
        opc::manifest(&rel, true)?;
        for link in rel.root_element().children().filter(|n| n.is_element()) {
            let target = link.attribute("Target").ok_or(BAD)?;
            let path = target
                .strip_prefix('/')
                .map(str::to_string)
                .unwrap_or_else(|| format!("{base}{target}"));
            require(files.contains_key(&path) && targets.insert(path.clone()))?;
            let ty = link.attribute("Type").ok_or(BAD)?;
            if sheet_name(&path) {
                require(!base.is_empty() && ty == format!("{WREL}/worksheet"))?;
                let id = link.attribute("Id").ok_or(BAD)?.to_owned();
                require(sheets.insert(id, path).is_none())?;
            } else if path == "xl/workbook.xml" {
                require(base.is_empty() && ty == format!("{WREL}/officeDocument"))?
            }
        }
    }
    require(!sheets.is_empty() && sheets.len() <= 32)?;
    let workbook = part("xl/workbook.xml")?;
    require(workbook.root_element().has_tag_name((NS, "workbook")))?;
    let mut ordered = Vec::new();
    for node in workbook
        .descendants()
        .filter(|n| n.has_tag_name((NS, "sheet")))
    {
        let id = node.attribute((WREL, "id")).ok_or(BAD)?;
        ordered.push(sheets.remove(id).ok_or(BAD)?)
    }
    require(sheets.is_empty())?;
    for (name, raw) in &files {
        let package = matches!(
            name.as_str(),
            "[Content_Types].xml" | "_rels/.rels" | "xl/_rels/workbook.xml.rels"
        );
        require(
            package
                || (targets.contains(name)
                    && (sheet_name(name)
                        || matches!(
                            name.as_str(),
                            "xl/workbook.xml"
                                | "xl/sharedStrings.xml"
                                | "xl/styles.xml"
                                | "xl/theme/theme1.xml"
                                | "docProps/app.xml"
                                | "docProps/core.xml"
                        ))),
        )?;
        audit(policy, loc, name)?;
        let doc = opc::xml(raw)?;
        for node in doc.descendants() {
            if node.is_text() {
                let text = node.text().ok_or(BAD)?;
                if !text.trim().is_empty() {
                    audit(policy, loc, text)?
                }
            }
            if node.is_element() {
                require(!matches!(
                    node.tag_name().name(),
                    "f" | "formula"
                        | "formula1"
                        | "formula2"
                        | "mergeCell"
                        | "drawing"
                        | "oleObjects"
                        | "hyperlink"
                        | "externalReference"
                        | "definedName"
                        | "dataValidation"
                        | "sheetProtection"
                        | "pivotTable"
                        | "extLst"
                ))?;
                for a in node.attributes() {
                    require(!a.value().to_ascii_lowercase().contains("macroenabled"))?;
                    audit(policy, loc, a.value())?
                }
            }
        }
    }
    let mut strings = Vec::new();
    if files.contains_key("xl/sharedStrings.xml") {
        let doc = part("xl/sharedStrings.xml")?;
        require(doc.root_element().has_tag_name((NS, "sst")))?;
        for item in doc.root_element().children().filter(|n| n.is_element()) {
            require(item.has_tag_name((NS, "si")) && strings.len() < 50_000)?;
            let full = literal(item)?;
            audit(policy, loc, &full)?;
            strings.push(full);
        }
    }
    for path in ordered {
        table(policy, loc, &part(&path)?, &strings, budget)?
    }
    Ok(())
}
