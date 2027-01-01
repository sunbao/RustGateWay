//! In-memory, per-snapshot indices. No plaintext source records are retained.
use crate::{Finding, Location, Verdict, review};
use csv::{ReaderBuilder, StringRecord};
use hmac::{Hmac, Mac};
use serde_json::{Map, Value};
use sha2::Sha256;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};

pub(crate) type Tag = [u8; 32];
type Result<T> = std::result::Result<T, Verdict>;
const BAD: Verdict = Verdict::Incomplete;
const MAX_FIELDS: usize = 128;
const MAX_ROWS: usize = 50_000;

pub(crate) fn fresh() -> Result<Tag> {
    let mut key = [0; 32];
    getrandom::fill(&mut key).map_err(|_| Verdict::Unavailable)?;
    Ok(key)
}

pub(crate) fn fingerprint<'a>(
    key: &Tag,
    domain: &[u8],
    parts: impl IntoIterator<Item = &'a str>,
) -> Tag {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("fixed HMAC key");
    mac.update(domain);
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part.as_bytes());
    }
    mac.finalize().into_bytes().into()
}
fn clean(s: &str) -> String {
    if s.is_ascii() {
        return s.trim().to_owned();
    }
    review::normalized(s).trim().to_owned()
}
fn canonical<'a>(name: &str, text: &'a str) -> Cow<'a, str> {
    let value = if text.is_ascii() {
        Cow::Borrowed(text.trim())
    } else {
        Cow::Owned(clean(text))
    };
    canonical_value(name, value)
}
fn canonical_value<'a>(name: &str, mut value: Cow<'a, str>) -> Cow<'a, str> {
    if matches!(name, "手机号" | "手机" | "电话" | "手机号码" | "phone") {
        if value
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '-' | '(' | ')'))
        {
            value
                .to_mut()
                .retain(|c| !c.is_whitespace() && !matches!(c, '-' | '(' | ')'));
        }
        if let Some(local) = value.strip_prefix("+86") {
            value = Cow::Owned(local.to_owned());
        }
    }
    value
}

fn header(names: impl IntoIterator<Item = impl AsRef<str>>) -> Result<Vec<String>> {
    let out: Vec<_> = names
        .into_iter()
        .take(MAX_FIELDS + 1)
        .map(|s| clean(s.as_ref()))
        .collect();
    if out.is_empty()
        || out.len() > MAX_FIELDS
        || out.iter().any(|s| s.is_empty() || s.len() > 128)
        || out.iter().collect::<HashSet<_>>().len() != out.len()
    {
        return Err(BAD);
    }
    Ok(out)
}

// csv deliberately accepts some malformed inputs. The approval boundary does
// not: closing quotes, escaped quotes and embedded newlines must be explicit.
fn lexical(csv: &str, sep: u8) -> Result<()> {
    let mut quotes = false;
    let mut field_start = true;
    let mut bytes = csv.bytes().peekable();
    let mut columns = 1;
    while let Some(b) = bytes.next() {
        if quotes {
            if b == b'"' {
                if bytes.peek() == Some(&b'"') {
                    bytes.next();
                } else {
                    quotes = false;
                    if bytes
                        .peek()
                        .is_some_and(|&ch| ch != sep && ch != b'\r' && ch != b'\n')
                    {
                        return Err(BAD);
                    }
                }
            }
        } else if b == b'"' {
            if !field_start {
                return Err(BAD);
            }
            quotes = true;
            field_start = false;
        } else {
            if b == sep {
                columns += 1;
            } else if b == b'\r' || b == b'\n' {
                columns = 1;
            }
            if columns > MAX_FIELDS {
                return Err(BAD);
            }
            field_start = b == sep || b == b'\r' || b == b'\n';
        }
    }
    if quotes { Err(BAD) } else { Ok(()) }
}

struct Index {
    key: Tag,
    columns: Vec<String>,
    tags: HashSet<Tag>,
    candidates: HashSet<u64>,
    seed: RandomState,
}
impl Index {
    fn positions(&self, names: &[String]) -> Option<Vec<usize>> {
        self.columns
            .iter()
            .map(|col| names.iter().position(|s| s == col))
            .collect()
    }
    fn tag(&self, positions: &[usize], row: &StringRecord) -> Option<Tag> {
        let mut fields = Vec::new();
        for (name, pos) in self.columns.iter().zip(positions) {
            let value = canonical(name, row.get(*pos)?);
            if value.is_empty() || value.eq_ignore_ascii_case("null") {
                return None;
            }
            fields.push(value);
        }
        Some(fingerprint(
            &self.key,
            b"row-v1",
            self.columns
                .iter()
                .zip(&fields)
                .flat_map(|(k, v)| [k.as_str(), v.as_ref()]),
        ))
    }
    fn compare(&self, positions: &[usize], row: &StringRecord) -> Result<()> {
        if self
            .tag(positions, row)
            .is_some_and(|tag| self.tags.contains(&tag))
        {
            return Err(if self.columns.len() == 1 {
                Verdict::SingleColumn
            } else {
                Verdict::SameRecord
            });
        }
        Ok(())
    }
    fn normalized_token(&self, text: &str) -> Result<()> {
        let name = self.columns[0].as_str();
        let value = canonical_value(name, Cow::Borrowed(text.trim()));
        // A keyed lookup only eliminates impossible candidates. Independently
        // confirm every hit with the same column-bound MAC used for full rows.
        if self
            .candidates
            .contains(&self.seed.hash_one(value.as_ref()))
            && self
                .tags
                .contains(&fingerprint(&self.key, b"row-v1", [name, value.as_ref()]))
        {
            return Err(Verdict::SingleColumn);
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Policy {
    session_key: std::sync::OnceLock<Box<str>>,
    pub(crate) sources: Option<crate::profile::Sources>,
    indexes: Vec<Index>,
    names: HashMap<String, String>,
    labels: std::sync::OnceLock<Option<regex::Regex>>,
    pub(crate) ocr: Option<crate::ocr::Reader>,
    pub(crate) documents: Option<crate::word::Documents>,
}
impl Policy {
    /// This value is already required for ingress authentication. Keep a
    /// single per-session copy in memory and treat it as forbidden content.
    pub(crate) fn bind_session(&self, key: &str) -> bool {
        key.len() == 32
            && key.bytes().all(|c| c.is_ascii_hexdigit())
            && self.session_key.get_or_init(|| key.into()).as_ref() == key
    }
    pub fn register_alias(&mut self, alias: &str, column: &str) -> Result<()> {
        let alias = clean(alias);
        let column = clean(column);
        if alias.is_empty()
            || alias.len() > 128
            || self.names.contains_key(&alias)
            || self.names.get(&column) != Some(&column)
            || self.names.len() >= 576
        {
            return Err(BAD);
        }
        self.names.insert(alias, column);
        self.labels.take();
        Ok(())
    }
    pub fn image_review_available(&self) -> bool {
        self.ocr.is_some()
    }
    pub fn enable_ocr(&mut self, dir: &std::path::Path) -> Result<()> {
        self.ocr = Some(crate::ocr::Reader::load(dir)?);
        Ok(())
    }
    pub fn register_visual(&mut self, img: &[u8], expected: &str) -> Result<()> {
        self.ocr
            .as_mut()
            .ok_or(Verdict::Unavailable)?
            .register(img, expected)
    }
    fn documents(&mut self) -> Result<&mut crate::word::Documents> {
        if self.documents.is_none() {
            self.documents = Some(crate::word::Documents::new()?)
        }
        self.documents.as_mut().ok_or(BAD)
    }
    pub fn register_word(&mut self, bytes: &[u8]) -> Result<()> {
        let doc = crate::word::parse(bytes, &mut { crate::opc::MAX_EXPANDED })?;
        self.documents()?.register(bytes, doc)
    }
    pub fn register_phrase(&mut self, text: &str) -> Result<()> {
        self.documents()?.phrase(text)
    }
    pub fn empty() -> Self {
        Self::default()
    }
    pub fn register_csv(&mut self, source: &str, columns: &[&str]) -> Result<()> {
        if self.indexes.len() >= 32 || source.len() > crate::http::MAX_BODY || columns.len() > 16 {
            return Err(BAD);
        }
        lexical(source, b',')?;
        let mut index = Index {
            key: fresh()?,
            columns: header(columns)?,
            tags: HashSet::new(),
            candidates: HashSet::new(),
            seed: RandomState::new(),
        };
        let mut reader = ReaderBuilder::new().from_reader(source.as_bytes());
        let names = header(reader.headers().map_err(|_| BAD)?)?;
        let positions = index.positions(&names).ok_or(BAD)?;
        for (i, item) in reader.records().enumerate() {
            let row = item.map_err(|_| BAD)?;
            if i >= MAX_ROWS || row.iter().any(|v| v.len() > 65536) {
                return Err(BAD);
            }
            let tag = index.tag(&positions, &row).ok_or(BAD)?;
            if positions.len() == 1 {
                let value = canonical(&index.columns[0], row.get(positions[0]).ok_or(BAD)?);
                index.candidates.insert(index.seed.hash_one(value.as_ref()));
            }
            index.tags.insert(tag);
        }
        if index.tags.is_empty() {
            return Err(BAD);
        }
        if index
            .columns
            .iter()
            .any(|c| self.names.get(c).is_some_and(|v| v != c))
        {
            return Err(BAD);
        }
        for name in &index.columns {
            self.names.insert(name.clone(), name.clone());
        }
        self.labels.take();
        self.indexes.push(index);
        Ok(())
    }
    fn known(&self, s: &str) -> bool {
        self.names.contains_key(s)
    }
    fn mapped(&self, names: Vec<String>) -> Result<Vec<String>> {
        let mapped: Vec<_> = names
            .into_iter()
            .map(|s| self.names.get(&s).cloned().unwrap_or(s))
            .collect();
        if mapped.iter().collect::<HashSet<_>>().len() != mapped.len() {
            return Err(BAD);
        }
        Ok(mapped)
    }
    pub(crate) fn check_row(&self, names: &[String], row: &StringRecord) -> Result<()> {
        if names.len() != row.len() {
            return Err(BAD);
        }
        for (name, value) in names.iter().zip(row) {
            if !value.trim().is_empty()
                && let Some(field) = review::Field::classify(name)
            {
                field.check(Some(value))?;
            }
        }
        for index in &self.indexes {
            if let Some(positions) = index.positions(names) {
                index.compare(&positions, row)?;
            }
        }
        Ok(())
    }
    pub(crate) fn object(&self, obj: &Map<String, Value>) -> Result<()> {
        if self.indexes.is_empty() {
            return Ok(());
        }
        let mut names = Vec::new();
        let mut row = StringRecord::new();
        for (k, v) in obj {
            let name = clean(k);
            if !self.known(&name) {
                continue;
            }
            names.push(name);
            match v {
                Value::String(s) => row.push_field(s),
                Value::Number(n) => row.push_field(&n.to_string()),
                Value::Null => row.push_field(""),
                _ => return Err(BAD),
            }
        }
        if !names.is_empty() {
            self.check_row(&self.mapped(header(names)?)?, &row)?;
        }
        Ok(())
    }
    pub(crate) fn table(&self, raw: &str, sep: u8) -> Result<()> {
        lexical(raw, sep)?;
        let mut reader = ReaderBuilder::new()
            .delimiter(sep)
            .from_reader(raw.as_bytes());
        let names = self.mapped(header(reader.headers().map_err(|_| BAD)?)?)?;
        // An encoding marker tells us to parse a table. It cannot establish
        // how unrecognized columns map to an enrolled record.
        if !self.indexes.is_empty()
            && !names.iter().any(|s| {
                self.known(s)
                    || matches!(review::Field::classify(s), Some(review::Field::Credential))
            })
        {
            return Err(BAD);
        }
        for (i, item) in reader.records().enumerate() {
            if i >= MAX_ROWS {
                return Err(BAD);
            }
            let record = item.map_err(|_| BAD)?;
            self.check_row(&names, &record)?;
        }
        Ok(())
    }
    fn labelled(&self, raw: &str) -> Result<()> {
        let re=self.labels.get_or_init(||{
            let mut keys=self.names.keys().map(|n|regex::escape(n)).collect::<Vec<_>>();
            keys.sort_by_key(|s|std::cmp::Reverse(s.len()));
            regex::Regex::new(&format!(r"(?:^|[ \t,，、])(?:请)?(?:核对|查询|核实|检查)?({})[ \t]*(?:[:=：]|是|为|([0-9０-９]))",keys.join("|"))).ok()
        }).as_ref().ok_or(BAD)?;
        // Separate sentences or records never contribute to a single tuple.
        for clause in raw.split([';', '；', '。', '！', '？']) {
            let mut names = Vec::new();
            let mut row = StringRecord::new();
            let mut matches = re.captures_iter(clause).peekable();
            while let Some(m) = matches.next() {
                let raw_name = m.get(1).ok_or(BAD)?.as_str();
                let name = self.names.get(raw_name).ok_or(BAD)?;
                let start = m
                    .get(2)
                    .map_or(m.get(0).ok_or(BAD)?.end(), |first| first.start());
                let end = matches
                    .peek()
                    .and_then(|cap| cap.get(0))
                    .map_or(clause.len(), |v| v.start());
                let value = clause[start..end]
                    .split([',', '，', '、'])
                    .next()
                    .unwrap_or_default()
                    .trim();
                if names.len() >= MAX_FIELDS {
                    return Err(BAD);
                }
                names.push(name.clone());
                row.push_field(value);
            }
            if !names.is_empty() {
                self.check_row(&header(names)?, &row)?
            }
        }
        Ok(())
    }
    fn records(&self, text: &str, normalized_input: bool) -> Result<()> {
        if self.indexes.is_empty() && !text.contains(['\r', '\n']) {
            return Ok(());
        }
        let mut inferred = false;
        // Do not interpret two arbitrary commas in an instruction manual as
        // a headerless table. Require consecutive, column-shaped rows.
        let mut previous = None;
        for (i, line) in text.lines().enumerate() {
            if i >= MAX_ROWS {
                return Err(BAD);
            }
            let raw = line.trim();
            let arguments = raw.strip_prefix("- ").is_some_and(|v| {
                v.starts_with('[')
                    && v.ends_with(']')
                    && !v.contains('\\')
                    && serde_json::from_str::<Vec<String>>(v).is_ok_and(|list| {
                        !list.is_empty()
                            && list
                                .iter()
                                .all(|arg| arg.is_ascii() && !arg.contains(['\n', '\t', ',']))
                    })
            });
            let fields = if !arguments
                && raw.contains(',')
                && raw
                    .split(',')
                    .all(|v| v.len() <= 128 && v.split_whitespace().count() <= 4)
            {
                Some(raw.matches(',').count())
            } else {
                None
            };
            let unlabelled = fields.is_some() && previous == fields;
            previous = fields;
            if raw.is_empty() {
                continue;
            }
            if !self.indexes.is_empty()
                && (raw.contains([':', '：', '=', '是', '为'])
                    || raw.bytes().any(|c| c.is_ascii_digit()))
            {
                self.labelled(raw)?;
            }
            if inferred || !raw.contains(['\t', ',', '|']) {
                continue;
            }
            let sep = if raw.contains('\t') {
                '\t'
            } else if raw.contains('|') {
                '|'
            } else {
                ','
            };
            let registered = raw.split(sep).take(MAX_FIELDS + 1).any(|v| {
                let field = clean(v.trim_matches('"'));
                self.known(&field) || review::Field::classify(&field).is_some()
            });
            if !registered {
                if !self.indexes.is_empty() && (sep == '\t' || (sep == ',' && unlabelled)) {
                    return Err(BAD);
                }
                continue;
            }
            let remaining = text.lines().skip(i);
            let data = if sep == '|' {
                remaining
                    .map(|s| s.trim().trim_matches('|'))
                    .filter(|r| !r.chars().all(|c| "-|: ".contains(c)))
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                remaining.collect::<Vec<_>>().join("\n")
            };
            self.table(&data, sep as u8)?;
            inferred = true;
        }
        let singles = self.indexes.iter().filter(|idx| idx.columns.len() == 1);
        if singles.clone().next().is_none() {
            return Ok(());
        }
        for (i, token) in text
            .split(|c: char| c.is_whitespace() || ",，;；:：=|/\"'{}[]。".contains(c))
            .filter(|s| !s.is_empty())
            .enumerate()
        {
            if i >= 1_048_576 {
                return Err(BAD);
            }
            // Normalize a raw token once for all single-column rules.
            // Substrings of the already normalized view retain NFKC.
            let normalized = if normalized_input {
                Cow::Borrowed(token)
            } else {
                review::normalized(token)
            };
            for index in singles.clone() {
                index.normalized_token(&normalized)?;
            }
            // Check the exact token first (a registered value may itself
            // contain punctuation), then complete ASCII identifiers at
            // CJK, filename and punctuation boundaries. X0007Z remains
            // a different identifier and 10007 never becomes 0007.
            if token.as_bytes().iter().any(u8::is_ascii_digit) || !token.is_ascii() {
                for id in normalized
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .filter(|s| !s.is_empty() && *s != normalized.as_ref())
                {
                    for index in singles.clone() {
                        index.normalized_token(id)?
                    }
                }
            }
        }
        Ok(())
    }
    pub(crate) fn inspect(&self, text: &str, loc: Location) -> std::result::Result<(), Finding> {
        let mut value = Cow::Borrowed(text);
        for _ in 0..=3 {
            // The same transient view feeds document matching, rules and
            // escape decoding. Both sets of record boundaries still matter.
            let normalized = review::normalized(&value);
            self.enrolled_views(&value, &normalized, loc)?;
            review::inspect_normalized(&normalized, loc)?;
            if normalized != value {
                self.records(&normalized, true)
                    .map_err(|v| Finding::new(v, loc))?;
            }
            let Some(decoded) =
                review::decode_once(&normalized).map_err(|_| Finding::invalid(loc))?
            else {
                return Ok(());
            };
            value = Cow::Owned(decoded);
        }
        Err(Finding::invalid(loc))
    }
    pub(crate) fn inspect_enrolled(
        &self,
        text: &str,
        loc: Location,
    ) -> std::result::Result<(), Finding> {
        self.enrolled_views(text, &review::normalized(text), loc)
    }
    fn enrolled_views(
        &self,
        text: &str,
        normalized: &str,
        loc: Location,
    ) -> std::result::Result<(), Finding> {
        // Export this already extracted view, never the authentication header.
        // The gateway's per-request boundary cannot change the policy result.
        #[cfg(feature = "gateway-tls")]
        crate::gateway::observe_fragment(text, normalized, loc);
        self.check_enrolled_views(text, normalized, loc)
    }
    // The validated wire grammar supplies a closed set of ASCII keywords.
    // Keep all normal rules, but do not classify a protocol constant as an
    // authentication value pasted by the caller.
    pub(crate) fn inspect_keyword(
        &self,
        text: &str,
        loc: Location,
    ) -> std::result::Result<(), Finding> {
        if !text.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_') {
            return self.inspect(text, loc);
        }
        self.check_enrolled_views(text, text, loc)?;
        review::inspect_normalized(text, loc)
    }
    fn check_enrolled_views(
        &self,
        text: &str,
        normalized: &str,
        loc: Location,
    ) -> std::result::Result<(), Finding> {
        if self.session_key.get().is_some_and(|key| {
            text.contains(key.as_ref()) || (text != normalized && normalized.contains(key.as_ref()))
        }) {
            return Err(Finding::new(Verdict::Credential, loc));
        }
        self.records(text, text == normalized)
            .map_err(|v| Finding::new(v, loc))?;
        if self
            .documents
            .as_ref()
            .is_some_and(|d| d.contains_normalized(normalized))
        {
            return Err(Finding::new(Verdict::Document, loc));
        }
        Ok(())
    }
}
