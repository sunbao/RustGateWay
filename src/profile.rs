//! Construct an immutable snapshot before opening any listener. A source
//! missing from this batch cannot silently disable one of its rules.
use crate::{Policy, Verdict, http, protocol};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};
use std::{fs, io::Read, path::Path};

const BAD: Verdict = Verdict::Incomplete;
type Result<T> = std::result::Result<T, Verdict>;
fn check(v: bool) -> Result<()> {
    if v { Ok(()) } else { Err(BAD) }
}
fn read(path: &Path, max: usize) -> Result<Vec<u8>> {
    let metadata = path.symlink_metadata().map_err(|_| BAD)?;
    check(metadata.is_file() && metadata.len() <= max as u64)?;
    let mut data = Vec::new();
    fs::File::open(path)
        .map_err(|_| BAD)?
        .take(max as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| BAD)?;
    check(data.len() as u64 == metadata.len() && !data.is_empty())?;
    Ok(data)
}
fn text(v: &Value) -> Result<&str> {
    v.as_str().filter(|s| !s.trim().is_empty()).ok_or(BAD)
}
fn list<'a>(obj: &'a Value, key: &str, limit: usize) -> Result<&'a [Value]> {
    match obj.get(key) {
        Some(Value::Array(arr)) if !arr.is_empty() && arr.len() <= limit => Ok(arr),
        None => Ok(&[]),
        _ => Err(BAD),
    }
}
fn fields(val: &Value, allowed: &[&str]) -> Result<()> {
    let obj = val.as_object().ok_or(BAD)?;
    check(!obj.is_empty() && obj.keys().all(|s| allowed.contains(&s.as_str())))
}
pub(crate) struct Sources {
    key: crate::policy::Tag,
    enrolled: HashMap<PathBuf, (usize, crate::policy::Tag)>,
    invalid: AtomicBool,
}
impl Sources {
    #[cfg(feature = "gateway-tls")]
    pub(crate) fn revoked(&self) -> bool {
        self.invalid.load(Ordering::Acquire)
    }
    fn tag(&self, data: &[u8]) -> crate::policy::Tag {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).expect("fixed key");
        mac.update(b"profile-file-v1");
        mac.update(data);
        mac.finalize().into_bytes().into()
    }
    fn add(&mut self, path: &Path, limit: usize) -> Result<Vec<u8>> {
        let bytes = read(path, limit)?;
        let record = (bytes.len(), self.tag(&bytes));
        if self
            .enrolled
            .insert(path.to_path_buf(), record)
            .is_some_and(|old| old != record)
        {
            return Err(BAD);
        }
        Ok(bytes)
    }
    pub fn valid(&self) -> bool {
        if self.invalid.load(Ordering::Acquire) {
            return false;
        }
        let same = self.enrolled.iter().all(|(path, (len, tag))| {
            read(path, *len).is_ok_and(|data| data.len() == *len && self.tag(&data) == *tag)
        });
        if !same {
            self.invalid.store(true, Ordering::Release)
        }
        !self.invalid.load(Ordering::Acquire)
    }
}
impl Policy {
    pub fn load_profile(path: &Path, ocr: Option<&Path>) -> Result<Self> {
        let raw = path.as_os_str().to_string_lossy();
        check(!raw.replace('\\', "/").starts_with("//"))?;
        let path = std::path::absolute(path).map_err(|_| BAD)?;
        let parent = path.parent().ok_or(BAD)?;
        let mut sources = Sources {
            key: crate::policy::fresh()?,
            enrolled: HashMap::new(),
            invalid: AtomicBool::new(false),
        };
        let json = sources.add(&path, 128 * 1024)?;
        let mut policy = Self::profile(&json, ocr, |name| {
            sources.add(&parent.join(name), http::MAX_BODY)
        })?;
        check(sources.valid())?;
        policy.sources = Some(sources);
        Ok(policy)
    }
    /// Embedded fixtures are synthetic. The optional runtime is loaded only
    /// from the distribution's own pinned folder, never from a rules file.
    pub fn demonstration(ocr: Option<&Path>) -> Result<Self> {
        let mut p = Self::profile(
            include_bytes!("../examples/synthetic/policy.json"),
            ocr,
            |name| match name {
                "customers.csv" => {
                    Ok(include_bytes!("../examples/synthetic/customers.csv").to_vec())
                }
                "protected.docx" => {
                    Ok(include_bytes!("../examples/synthetic/protected.docx").to_vec())
                }
                "protected-2.docx" => {
                    Ok(include_bytes!("../examples/synthetic/protected-2.docx").to_vec())
                }
                _ => Err(BAD),
            },
        )?;
        if p.image_review_available() {
            p.register_visual(
                include_bytes!("../examples/synthetic/ordinary.png"),
                "示例说明书\n请检查编译错误",
            )?;
        }
        Ok(p)
    }
    fn profile(
        bytes: &[u8],
        ocr: Option<&Path>,
        mut source: impl FnMut(&str) -> Result<Vec<u8>>,
    ) -> Result<Self> {
        let conf = protocol::json(bytes).map_err(|_| BAD)?;
        fields(
            &conf,
            &["documents", "tables", "phrases", "visuals", "aliases"],
        )?;
        let mut total = 0;
        let mut open = |name: &str, ext: &[&str]| -> Result<Vec<u8>> {
            check(
                name.len() <= 180
                    && !name.starts_with('.')
                    && name.trim() == name
                    && !name.contains(['/', '\\', ':', '*', '?', '<', '>', '"', '|'])
                    && !name.chars().any(char::is_control)
                    && ext.iter().any(|s| name.to_ascii_lowercase().ends_with(s)),
            )?;
            let data = source(name)?;
            total += data.len();
            check(total <= 32 * 1024 * 1024)?;
            Ok(data)
        };
        let mut p = Self::empty();
        for doc in list(&conf, "documents", 32)? {
            p.register_word(&open(text(doc)?, &[".docx"])?)?;
        }
        for phrase in list(&conf, "phrases", 256)? {
            p.register_phrase(text(phrase)?)?;
        }
        for tbl in list(&conf, "tables", 32)? {
            fields(tbl, &["file", "columns"])?;
            let data = open(text(&tbl["file"])?, &[".csv"])?;
            let columns = list(tbl, "columns", 16)?
                .iter()
                .map(text)
                .collect::<Result<Vec<_>>>()?;
            p.register_csv(std::str::from_utf8(&data).map_err(|_| BAD)?, &columns)?;
        }
        if let Some(aliases) = conf.get("aliases") {
            let map = aliases.as_object().ok_or(BAD)?;
            check(!map.is_empty() && map.len() <= 64)?;
            for (alias, target) in map {
                p.register_alias(alias, text(target)?)?
            }
        }
        if let Some(dir) = ocr {
            p.enable_ocr(dir)?
        }
        for img in list(&conf, "visuals", 64)? {
            fields(img, &["file", "expected"])?;
            let data = open(text(&img["file"])?, &[".png", ".jpg", ".jpeg"])?;
            p.register_visual(&data, text(&img["expected"])?)?;
        }
        Ok(p)
    }
}
