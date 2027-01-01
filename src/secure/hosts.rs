//! A byte-preserving plan for one explicit mapping. This module never
//! opens the system hosts file and never issues a DNS query.
use super::{denied, invalid};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
const MARK: &[u8] = b"\r\n# RustGateway begin ";
const MAX: u64 = 1024 * 1024;

pub fn validate(name: &str) -> io::Result<()> {
    if !name.is_ascii()
        || name.len() > 253
        || !name.contains('.')
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        || !name.rsplit('.').next().is_some_and(|label| {
            label.len() >= 2
                && label.bytes().all(|b| b.is_ascii_lowercase())
                && !matches!(label, "localhost" | "local")
        })
    {
        return Err(invalid());
    }
    Ok(())
}

pub struct Mapping {
    data: Vec<u8>,
    original: usize,
    name: String,
}
fn entries(input: &[u8], name: &str) -> io::Result<Vec<IpAddr>> {
    let mut ips = Vec::new();
    let input = input.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(input);
    for line in input.split(|b| matches!(b, b'\n' | b'\r')) {
        let data = line.split(|b| *b == b'#').next().unwrap_or_default();
        let mut terms = data
            .split(u8::is_ascii_whitespace)
            .filter(|v| !v.is_empty());
        let Some(ip) = terms.next() else { continue };
        for field in terms {
            if field
                .strip_suffix(b".")
                .unwrap_or(field)
                .eq_ignore_ascii_case(name.as_bytes())
            {
                ips.push(
                    std::str::from_utf8(ip)
                        .map_err(|_| invalid())?
                        .parse()
                        .map_err(|_| invalid())?,
                );
            }
        }
    }
    Ok(ips)
}

/// Also used on the bytes read back from the private test file. No DNS
/// fallback is allowed if either address family is missing or ambiguous.
pub fn resolve(input: &[u8], name: &str) -> io::Result<[IpAddr; 2]> {
    validate(name)?;
    let ips = entries(input, name)?;
    let expected: [IpAddr; 2] = [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
    if ips != expected {
        return Err(denied());
    }
    Ok(expected)
}
impl Mapping {
    pub fn prepare(input: &[u8], name: &str) -> io::Result<Self> {
        validate(name)?;
        if input.len() as u64 > MAX || input.contains(&0) {
            return Err(invalid());
        }
        if memchr::memmem::find(input, b"# RustGateway ").is_some()
            || !entries(input, name)?.is_empty()
        {
            return Err(denied());
        }
        let mut data = input.to_vec();
        let digest = Sha256::digest(input);
        data.extend_from_slice(format!("\r\n# RustGateway begin {digest:x}\r\n127.0.0.1 {name}\r\n::1 {name}\r\n# RustGateway end\r\n").as_bytes());
        Ok(Self {
            data,
            original: input.len(),
            name: name.into(),
        })
    }
    pub fn mapped(&self) -> &[u8] {
        &self.data
    }
    pub fn restore<'a>(&'a self, current: &[u8]) -> io::Result<&'a [u8]> {
        if current != self.data {
            return Err(denied());
        }
        Ok(&self.data[..self.original])
    }
    pub fn addresses(&self, host: &str) -> io::Result<[IpAddr; 2]> {
        if host != self.name {
            return Err(denied());
        }
        resolve(&self.data, host)
    }
}

fn read(file: &mut File) -> io::Result<Vec<u8>> {
    if !file.metadata()?.is_file() {
        return Err(invalid());
    }
    file.rewind()?;
    let mut bytes = Vec::new();
    file.take(MAX + 1025).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX + 1024 {
        return Err(invalid());
    }
    Ok(bytes)
}

/// The caller must supply a file opened exclusively for writing. Never
/// replace, rewrite or rename the original. Append and remove only our suffix.
#[must_use]
pub struct Lease {
    file: File,
    plan: Mapping,
    armed: bool,
}
impl Lease {
    pub fn activate(mut file: File, name: &str) -> io::Result<Self> {
        let bytes = read(&mut file)?;
        let plan = Mapping::prepare(&bytes, name)?;
        let mut lease = Self {
            file,
            plan,
            armed: true,
        };
        if lease.file.seek(SeekFrom::End(0))? != bytes.len() as u64 {
            lease.armed = false;
            return Err(denied());
        }
        let append = lease.file.write_all(&lease.plan.data[bytes.len()..]);
        if let Err(err) = append {
            // The suffix may be incomplete on an exhausted filesystem.
            let current = read(&mut lease.file)?;
            if current.len() >= bytes.len() && lease.plan.data.starts_with(&current) {
                lease.file.set_len(bytes.len() as u64)?;
                lease.file.sync_all()?;
            }
            lease.armed = false;
            return Err(err);
        }
        lease.file.sync_all()?;
        lease.verify()?;
        Ok(lease)
    }
    pub fn verify(&mut self) -> io::Result<[IpAddr; 2]> {
        let current = read(&mut self.file)?;
        self.plan.restore(&current)?;
        resolve(&current, &self.plan.name)
    }
    pub fn restore(&mut self) -> io::Result<()> {
        if !self.armed {
            return Ok(());
        }
        let current = read(&mut self.file)?;
        let original = self.plan.restore(&current)?;
        self.file.set_len(original.len() as u64)?;
        self.file.sync_all()?;
        if read(&mut self.file)? != original {
            return Err(invalid());
        }
        self.armed = false;
        Ok(())
    }
    pub fn recover(mut file: File, name: &str) -> io::Result<()> {
        let current = read(&mut file)?;
        let start = memchr::memmem::rfind(&current, MARK).ok_or_else(denied)?;
        let plan = Mapping::prepare(&current[..start], name)?;
        plan.restore(&current)?;
        Self {
            file,
            plan,
            armed: true,
        }
        .restore()
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}
