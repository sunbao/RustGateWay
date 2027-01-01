//! Local recognition for bounded, high-contrast, horizontal printed text.
//! OCR alone does not rule out a face, barcode or embedded metadata. A positive
//! release also requires an exact, separately reviewed visual reference.
use crate::{
    Verdict,
    policy::{Tag, fingerprint, fresh},
};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::{collections::HashSet, path::Path};

type Result<T> = std::result::Result<T, Verdict>;
const BAD: Verdict = Verdict::Incomplete;
const OFF: Verdict = Verdict::Unavailable;
pub(crate) struct Reading {
    pub text: String,
    pub checked: bool,
}
#[cfg(any(target_os = "macos", all(windows, target_arch = "x86_64")))]
mod surface;
pub(crate) struct Reader {
    engine: Arc<runtime::Engine>,
    key: Tag,
    visuals: HashSet<Tag>,
}
impl Reader {
    pub fn load(dir: &Path) -> Result<Self> {
        if !dir.is_absolute() {
            return Err(OFF);
        }
        // ONNX Runtime allows only one environment per process. Share the
        // pinned model, never the registration or per-request data.
        static MODEL: Mutex<Option<(std::path::PathBuf, Arc<runtime::Engine>)>> = Mutex::new(None);
        let path = dir.canonicalize().map_err(|_| OFF)?;
        let mut model = MODEL.lock().map_err(|_| OFF)?;
        let engine = match model.as_ref() {
            Some((loaded, engine)) if *loaded == path => engine.clone(),
            Some(_) => return Err(OFF),
            None => {
                let engine = Arc::new(runtime::Engine::load(&path)?);
                *model = Some((path, engine.clone()));
                engine
            }
        };
        Ok(Self {
            engine,
            key: fresh()?,
            visuals: HashSet::new(),
        })
    }
    fn tag(&self, data: &[u8], text: &str) -> Tag {
        let hash = format!("{:x}", Sha256::digest(data));
        fingerprint(&self.key, b"visual-v1", [hash.as_str(), text])
    }
    pub fn register(&mut self, img: &[u8], text: &str) -> Result<()> {
        if self.visuals.len() >= 64 || text.trim().is_empty() || text.len() > 8192 {
            return Err(BAD);
        }
        let mime = if img.starts_with(b"\x89PNG\r\n\x1a\n") {
            "image/png"
        } else {
            "image/jpeg"
        };
        let (actual, reliable) = self.engine.infer(img, mime)?;
        if !reliable || actual != text {
            return Err(BAD);
        }
        self.visuals.insert(self.tag(img, text));
        Ok(())
    }
    pub fn read(&self, data: &[u8], mime: &str) -> Result<Reading> {
        let (text, reliable) = self.engine.infer(data, mime)?;
        let checked = reliable && self.visuals.contains(&self.tag(data, &text));
        Ok(Reading { text, checked })
    }
}
#[cfg(not(any(target_os = "macos", all(windows, target_arch = "x86_64"))))]
mod runtime {
    use super::*;
    pub(super) struct Engine;
    impl Engine {
        pub fn load(_: &Path) -> Result<Self> {
            Err(OFF)
        }
        pub fn infer(&self, _: &[u8], _: &str) -> Result<(String, bool)> {
            Err(OFF)
        }
    }
}
#[cfg(any(target_os = "macos", all(windows, target_arch = "x86_64")))]
mod runtime {
    use super::*;
    use image::{ImageFormat, ImageReader, Limits, RgbImage, imageops};
    use ort::{session::Session, value::Tensor};
    use std::{io::Cursor, sync::Mutex};

    #[cfg(windows)]
    const RUNTIME: (&str, &str) = (
        "onnxruntime.dll",
        "2f92a249542d4d91302807cd2a873a91d89f712de87a029e9a7f755e21355952",
    );
    #[cfg(target_os = "macos")]
    const RUNTIME: (&str, &str) = (
        "libonnxruntime.1.20.1.dylib",
        "f713f7fdd4201fee5c2867eb308ba67a36904fcf409a93bcbadf837df8386aa1",
    );
    const MODEL_SHA: &str = "48fc40f24f6d2a207a2b1091d3437eb3cc3eb6b676dc3ef9c37384005483683b";
    const SYMBOLS: usize = 6625;
    const MAX_PIXELS: u64 = 6_000_000;
    fn pinned(path: &Path, hash: &str) -> Result<Vec<u8>> {
        let meta = path.symlink_metadata().map_err(|_| OFF)?;
        if !meta.is_file() || meta.len() > 64 * 1024 * 1024 {
            return Err(OFF);
        }
        let bytes = std::fs::read(path).map_err(|_| OFF)?;
        if format!("{:x}", Sha256::digest(&bytes)) != hash {
            return Err(OFF);
        }
        Ok(bytes)
    }

    pub(super) struct Engine {
        session: Mutex<Session>,
        alphabet: Vec<String>,
    }
    impl Engine {
        pub fn load(dir: &Path) -> Result<Self> {
            let dll = dir.join(RUNTIME.0);
            pinned(&dll, RUNTIME.1)?;
            let model = pinned(&dir.join("ch_PP-OCRv4_rec_infer.onnx"), MODEL_SHA)?;
            let env = ort::init_from(&dll)
                .map_err(|_| OFF)?
                .with_telemetry(false)
                .build()
                .map_err(|_| OFF)?;
            env.set_log_level(ort::logging::LogLevel::Fatal);
            let session = Session::builder(&env)
                .map_err(|_| OFF)?
                .with_intra_threads(2)
                .map_err(|_| OFF)?
                .with_inter_threads(1)
                .map_err(|_| OFF)?
                .commit_from_memory(&model)
                .map_err(|_| OFF)?;
            let charset = session
                .metadata()
                .map_err(|_| OFF)?
                .custom("character")
                .ok_or(OFF)?;
            let mut alphabet = vec![String::new()];
            alphabet.extend(charset.lines().map(String::from));
            alphabet.push(" ".into());
            if alphabet.len() != SYMBOLS {
                return Err(OFF);
            }
            Ok(Self {
                session: Mutex::new(session),
                alphabet,
            })
        }
        // Size is validated before the decoder allocates a pixel buffer.
        pub fn infer(&self, data: &[u8], mime: &str) -> Result<(String, bool)> {
            let format = match mime {
                "image/png" => ImageFormat::Png,
                "image/jpeg" => ImageFormat::Jpeg,
                _ => return Err(BAD),
            };
            if image::guess_format(data).ok() != Some(format) {
                return Err(BAD);
            }
            let reader = || ImageReader::with_format(Cursor::new(data), format);
            let (w, h) = reader().into_dimensions().map_err(|_| BAD)?;
            if w < 12 || h < 12 || u64::from(w) * u64::from(h) > MAX_PIXELS {
                return Err(BAD);
            }
            let mut limits = Limits::default();
            limits.max_image_width = Some(4096);
            limits.max_image_height = Some(4096);
            limits.max_alloc = Some(64 * 1024 * 1024);
            let mut input = reader();
            input.limits(limits);
            let im = input.decode().map_err(|_| BAD)?;
            let mut reliable = !im.color().has_alpha()
                && match format {
                    ImageFormat::Png => super::surface::png(data, w, h),
                    ImageFormat::Jpeg => super::surface::jpeg(data),
                    _ => false,
                };
            let rgb = im.into_rgb8();
            let mut spans: Vec<(u32, u32, u32, u32)> = Vec::new();
            for (y, row) in rgb.rows().enumerate() {
                let y = y as u32;
                let mut left = w;
                let mut right = 0;
                for (x, p) in row.enumerate() {
                    if p.0.iter().any(|&v| v < 210) {
                        left = left.min(x as u32);
                        right = x as u32 + 1;
                    }
                }
                if right == 0 {
                    continue;
                }
                if let Some(last) = spans.last_mut()
                    && y <= last.3 + 2
                {
                    last.0 = last.0.min(left);
                    last.2 = last.2.max(right);
                    last.3 = y + 1;
                } else {
                    if spans.len() >= 48 {
                        return Err(BAD);
                    }
                    spans.push((left, y, right, y + 1));
                }
            }
            let mut lines = Vec::new();
            let mut total_width = 0;
            for (x, y, right, bottom) in spans {
                let height = bottom - y;
                if height < 12 || right - x < 6 || height > 220 {
                    reliable = false;
                    continue;
                }
                let pad = (height / 12).max(1);
                let lx = x.saturating_sub(pad);
                let ty = y.saturating_sub(pad);
                let cw = (right + pad).min(w) - lx;
                let ch = (bottom + pad).min(h) - ty;
                let width = (cw * 48).div_ceil(ch);
                if width > 1536 {
                    reliable = false;
                    continue;
                }
                total_width += width.max(320);
                if total_width > 16384 {
                    return Err(BAD);
                }
                let crop = imageops::crop_imm(&rgb, lx, ty, cw, ch).to_image();
                let line = imageops::resize(&crop, width, 48, imageops::FilterType::Triangle);
                let (text, score) = self.recognize(&line)?;
                if score < 0.90 || text.is_empty() {
                    reliable = false
                }
                if !text.is_empty() {
                    lines.push(text)
                }
            }
            if lines.is_empty() {
                return Err(BAD);
            }
            Ok((lines.join("\n"), reliable))
        }
        fn recognize(&self, im: &RgbImage) -> Result<(String, f32)> {
            let width = (im.width() as usize).max(320);
            let mut pixels = vec![0f32; 3 * 48 * width];
            for (x, y, p) in im.enumerate_pixels() {
                for c in 0..3 {
                    pixels[(c * 48 + y as usize) * width + x as usize] =
                        p[2 - c] as f32 / 127.5 - 1.;
                }
            }
            let tensor = Tensor::from_array(([1usize, 3, 48, width], pixels)).map_err(|_| OFF)?;
            let mut session = self.session.lock().map_err(|_| OFF)?;
            let outputs = session.run(ort::inputs![tensor]).map_err(|_| OFF)?;
            if outputs.len() != 1 {
                return Err(OFF);
            }
            let (shape, scores) = outputs[0].try_extract_tensor::<f32>().map_err(|_| OFF)?;
            if shape.len() != 3 || shape[0] != 1 || shape[2] != SYMBOLS as i64 {
                return Err(OFF);
            }
            let mut line = String::new();
            let mut prev = 0;
            let mut confidence = 0.;
            let mut count = 0;
            let (rows, trailing) = scores.as_chunks::<SYMBOLS>();
            if !trailing.is_empty() || rows.len() != shape[1] as usize {
                return Err(OFF);
            }
            for row in rows {
                let (idx, &prob) = row
                    .iter()
                    .enumerate()
                    .max_by(|a, b| a.1.total_cmp(b.1))
                    .ok_or(OFF)?;
                if !prob.is_finite() {
                    return Err(OFF);
                }
                if idx != prev && idx != 0 {
                    line.push_str(&self.alphabet[idx]);
                    confidence += prob;
                    count += 1;
                }
                prev = idx;
            }
            Ok((line.trim().to_owned(), confidence / count.max(1) as f32))
        }
    }
}
