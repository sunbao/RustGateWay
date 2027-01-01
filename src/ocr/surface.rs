//! Positive visual references must be simple single-view files. Decoding
//! only the first image is insufficient to authorize the original bytes.
use std::io::{self, Read};

pub(super) fn png(data: &[u8], w: u32, h: u32) -> bool {
    let Some(mut raw) = data.strip_prefix(b"\x89PNG\r\n\x1a\n") else {
        return false;
    };
    let mut deflate = Vec::new();
    let mut chunks = 0;
    while raw.len() >= 12 && chunks < 2048 {
        let n = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        if n > raw.len() - 12 {
            return false;
        }
        let mut crc = flate2::Crc::new();
        crc.update(&raw[4..8 + n]);
        if crc.sum().to_be_bytes() != raw[8 + n..12 + n] {
            return false;
        }
        let chunk = &raw[4..8];
        let payload = &raw[8..8 + n];
        raw = &raw[12 + n..];
        match chunk {
            // 8-bit, noninterlaced true color. No palette, profiles,
            // textual fields, alternate frames, alpha or hidden trailers.
            b"IHDR" if chunks == 0 && n == 13 && payload[8..] == [8, 2, 0, 0, 0] => (),
            b"IDAT" if chunks > 0 && n > 0 => deflate.extend_from_slice(payload),
            b"IEND" if n == 0 && raw.is_empty() && !deflate.is_empty() => {
                let length = u64::from(h) * (1 + 3 * u64::from(w));
                let mut reader = flate2::bufread::ZlibDecoder::new(&deflate[..]);
                let size = io::copy(&mut (&mut reader).take(length + 1), &mut io::sink());
                return size.is_ok_and(|n| n == length)
                    && reader.total_in() == deflate.len() as u64;
            }
            _ => return false,
        }
        chunks += 1;
    }
    false
}

pub(super) fn jpeg(data: &[u8]) -> bool {
    let Some(mut raw) = data.strip_prefix(b"\xff\xd8") else {
        return false;
    };
    let mut frame = false;
    for i in 0..128 {
        if raw.len() < 4 || raw[0] != 0xff {
            return false;
        }
        let marker = raw[1];
        let n = u16::from_be_bytes([raw[2], raw[3]]) as usize;
        if n < 2 || n + 2 > raw.len() {
            return false;
        }
        let payload = &raw[4..n + 2];
        raw = &raw[n + 2..];
        match marker {
            0xe0 if i == 0
                && n == 16
                && payload.starts_with(b"JFIF\0")
                && payload[12..] == [0, 0] =>
            {
                // A fixed-size JFIF header with no thumbnail.
            }
            0xdb | 0xc4 | 0xdd => (),
            0xc0 if !frame && n == 17 && payload[0] == 8 && payload[5] == 3 => frame = true,
            0xda if frame && n == 12 && payload[0] == 3 => {
                // Exactly one baseline scan. No additional APP segments,
                // comments, thumbnails, concatenated streams or other views.
                while let Some(pos) = memchr::memchr(0xff, raw) {
                    raw = &raw[pos + 1..];
                    match raw.split_first() {
                        Some((0 | 0xd0..=0xd7, tail)) => raw = tail,
                        Some((0xd9, [])) => return true,
                        _ => return false,
                    }
                }
                return false;
            }
            _ => return false,
        }
    }
    false
}
