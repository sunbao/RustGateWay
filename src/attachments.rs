use crate::{Finding, Location, Part, Policy, Verdict, protocol, word};
use base64::{Engine, engine::general_purpose::STANDARD};
type Check = Result<(), Finding>;

/// First upload is its own release decision. A returned id never grants
/// permission to send a later, opaque reference.
pub(crate) fn multipart(policy: &Policy, boundary: &str, body: &[u8]) -> Check {
    let loc = Location::Attachment(1);
    let bad = Finding::invalid(loc);
    policy.inspect(boundary, Location::Request)?;
    let begin = format!("--{boundary}\r\n");
    let marker = format!("\r\n--{boundary}");
    let mut cursor = body.strip_prefix(begin.as_bytes()).ok_or(bad)?;
    let mut file = None;
    let mut purpose = false;
    for i in 0..2 {
        let end = memchr::memmem::find(cursor, marker.as_bytes()).ok_or(bad)?;
        let part = &cursor[..end];
        cursor = cursor[end + marker.len()..]
            .strip_prefix(if i == 0 {
                b"\r\n".as_slice()
            } else {
                b"--\r\n".as_slice()
            })
            .ok_or(bad)?;
        let split = memchr::memmem::find(&part[..part.len().min(2048)], b"\r\n\r\n").ok_or(bad)?;
        let head = std::str::from_utf8(&part[..split]).map_err(|_| bad)?;
        let data = &part[split + 4..];
        if head == r#"Content-Disposition: form-data; name="purpose""# {
            if purpose || !matches!(data, b"user_data" | b"assistants" | b"vision") {
                return Err(bad);
            }
            purpose = true;
        } else {
            let (line, mime) = head.split_once("\r\nContent-Type: ").ok_or(bad)?;
            let name = line
                .strip_prefix(r#"Content-Disposition: form-data; name="file"; filename=""#)
                .and_then(|v| v.strip_suffix('"'))
                .ok_or(bad)?;
            if file.is_some() || name.contains(['%', ';']) || mime.contains(['\n', '\r']) {
                return Err(bad);
            }
            file = Some((name, mime, data));
        }
    }
    if !cursor.is_empty() || !purpose {
        return Err(bad);
    }
    let (name, mime, data) = file.ok_or(bad)?;
    Batch::default().file(policy, Some(name), mime, data)
}
const DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";

pub(crate) struct Batch {
    count: u16,
    remaining: usize,
    images: u16,
}
impl Default for Batch {
    fn default() -> Self {
        Self {
            count: 0,
            remaining: crate::opc::MAX_EXPANDED,
            images: 0,
        }
    }
}
impl Batch {
    pub fn inline(&mut self, policy: &Policy, name: Option<&str>, source: &str) -> Check {
        let loc = if name.is_some() {
            Location::Attachment(self.count + 1)
        } else {
            Location::Image(self.count + 1)
        };
        let bad = Finding::invalid(loc);
        let (mime, payload) = source
            .strip_prefix("data:")
            .and_then(|s| s.split_once(";base64,"))
            .ok_or(bad)?;
        let data = STANDARD.decode(payload).map_err(|_| bad)?;
        self.file(policy, name, mime, &data)
    }
    pub fn file(&mut self, policy: &Policy, name: Option<&str>, mime: &str, data: &[u8]) -> Check {
        self.count += 1;
        let loc = if name.is_some() {
            Location::Attachment(self.count)
        } else {
            Location::Image(self.count)
        };
        let bad = Finding::invalid(loc);
        if self.count > 16 || data.is_empty() || data.len() > crate::http::MAX_BODY {
            return Err(bad);
        }
        let Some(name) = name else {
            return self.image(policy, mime, data, loc);
        };
        if name.len() > 255
            || name.contains(['/', '\\', ':', '"'])
            || name.chars().any(|c| c.is_control())
        {
            return Err(bad);
        }
        policy.inspect(name, loc).map_err(|f| f.at(Part::Name))?;
        let (stem, ext) = name
            .rsplit_once('.')
            .filter(|(stem, _)| !stem.trim().is_empty())
            .ok_or(bad)?;
        policy.inspect(stem, loc).map_err(|f| f.at(Part::Name))?;
        let ext = ext.to_ascii_lowercase();
        match (ext.as_str(), mime) {
            ("xlsx", crate::sheet::MIME) => {
                crate::sheet::inspect(policy, data, loc, &mut self.remaining)
                    .map_err(|v| Finding::new(v, loc).at(Part::Table))
            }
            ("docx", DOCX) => {
                if policy
                    .documents
                    .as_ref()
                    .is_some_and(|idx| idx.original(data))
                {
                    return Err(Finding::new(Verdict::Document, loc));
                }
                let doc =
                    word::parse(data, &mut self.remaining).map_err(|e| Finding::new(e, loc))?;
                for text in &doc.tables {
                    policy.inspect(text, loc).map_err(|f| f.at(Part::Table))?;
                }
                for (section, text) in &doc.lines {
                    policy.inspect(text, loc).map_err(|f| f.at(*section))?
                }
                for text in &doc.metadata {
                    policy
                        .inspect(text, loc)
                        .map_err(|f| f.at(Part::Properties))?
                }
                for (section, name, image) in doc.images {
                    let mime = if name.ends_with(".png") {
                        "image/png"
                    } else {
                        "image/jpeg"
                    };
                    self.image(policy, mime, &image, loc)
                        .map_err(|f| f.at(section))?
                }
                Ok(())
            }
            ("txt", "text/plain")
            | ("csv", "text/csv")
            | ("tsv", "text/tab-separated-values")
            | ("json", "application/json") => {
                let text = std::str::from_utf8(data)
                    .map_err(|_| bad)?
                    .trim_start_matches('\u{feff}');
                if text.trim().is_empty()
                    || text
                        .chars()
                        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                {
                    return Err(bad);
                }
                if ext == "json" {
                    return protocol::inspect_json(policy, text.as_bytes(), loc);
                }
                if ext == "txt" {
                    return protocol::inspect_text(policy, text, loc, 0);
                }
                if ext != "txt" {
                    policy
                        .table(text, if ext == "csv" { b',' } else { b'\t' })
                        .map_err(|e| Finding::new(e, loc))?;
                }
                policy.inspect(text, loc)
            }
            ("png", "image/png") | ("jpg" | "jpeg", "image/jpeg") => {
                self.image(policy, mime, data, loc)
            }
            _ => Err(bad),
        }
    }
    fn image(&mut self, policy: &Policy, mime: &str, data: &[u8], loc: Location) -> Check {
        self.images += 1;
        if self.images > 16 {
            return Err(Finding::invalid(loc));
        }
        let reader = policy.ocr.as_ref().ok_or_else(|| Finding::invalid(loc))?;
        let result = reader.read(data, mime).map_err(|v| Finding::new(v, loc))?;
        policy.inspect(&result.text, loc)?;
        if result.text.contains('\n') {
            policy.inspect(&result.text.replace('\n', ""), loc)?;
        }
        if !result.checked {
            return Err(Finding::invalid(loc));
        }
        Ok(())
    }
}
