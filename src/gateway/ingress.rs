//! Credentials are removed at the HTTP boundary. Only the model request is
//! passed to the inspector. No credentials are parsed from model content.
use super::config::Protocol;
use crate::http::{self, field};
use std::io::{self, BufReader, Read};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

mod echo;
pub(crate) use echo::observe_fragment;

pub(super) struct Submission {
    pub request: http::Request,
    credential: echo::Header,
}

pub(super) struct Review {
    pub fully_parsed: bool,
    pub decision: Result<bool, crate::Finding>,
}

fn bad() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

/// Before a port or recipe can be published, exercise the real HTTP decoder,
/// inspector and request writer entirely in memory. No provider, user token,
/// notification or coverage record participates in this check.
pub(super) fn self_check(policy: &crate::Policy) -> io::Result<()> {
    const ADDR: &str = "127.0.0.1:1";
    const NORMAL: &str = r#"{"model":"local-test","input":"hello"}"#;
    const RISK: &str = r#"{"model":"local-test","input":"13800000001"}"#;
    const UNKNOWN: &str =
        r#"{"model":"local-test","input":"hello","previous_response_id":"unknown"}"#;
    let read = |body: &str| {
        let data = format!(
            "POST /v1/responses HTTP/1.1\r\nHost: {ADDR}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        Submission::receive(data.as_bytes(), ADDR, None, &mut None)
    };
    // A site may explicitly prohibit the positive control's text. Check
    // normal decoding and unknown references with only the built-in rules,
    // then require the loaded policy itself to block a known privacy risk.
    let baseline = crate::Policy::empty();
    let normal = read(NORMAL)?;
    if normal.review(&baseline, None) != Ok(false)
        || !normal
            .wire("self-check.invalid", false)?
            .ends_with(NORMAL.as_bytes())
        || !read(UNKNOWN)?
            .review(&baseline, None)
            .is_err_and(|f| f.verdict == crate::Verdict::Incomplete)
        || !read(RISK)?
            .review(policy, None)
            .is_err_and(|f| f.verdict.status() == 403)
    {
        return Err(bad());
    }
    Ok(())
}

fn extract(
    headers: &[httparse::Header<'_>],
    path: &str,
    local_token: Option<&str>,
) -> io::Result<Zeroizing<Vec<u8>>> {
    match (
        local_token,
        field(headers, "X-RustGateway-Token").map_err(|_| io::ErrorKind::PermissionDenied)?,
    ) {
        (None, None) => (),
        (Some(key), Some(token))
            if key.len() == 32
                && key.bytes().all(|b| b.is_ascii_hexdigit())
                && bool::from(key.as_bytes().ct_eq(token.as_bytes())) => {}
        _ => return Err(io::ErrorKind::PermissionDenied.into()),
    }

    const ALLOWED: &[&str] = &[
        "Host",
        "Content-Type",
        "Content-Length",
        "Transfer-Encoding",
        "Content-Encoding",
        "Connection",
        "User-Agent",
        "Accept",
        "Accept-Encoding",
        "Authorization",
        "X-API-Key",
        "X-RustGateway-Token",
        "Anthropic-Version",
    ];
    for h in headers {
        if !ALLOWED.iter().any(|name| h.name.eq_ignore_ascii_case(name)) {
            return Err(bad());
        }
        // Reject ambiguous duplicates, even for headers that will be discarded.
        field(headers, h.name)?;
    }
    if field(headers, "Connection")?
        .is_some_and(|c| !c.eq_ignore_ascii_case("close") && !c.eq_ignore_ascii_case("keep-alive"))
        || field(headers, "Anthropic-Version")?
            .is_some_and(|v| v != "2023-06-01" || path != "/v1/messages")
    {
        return Err(bad());
    }

    let (prefix, value) = match (
        field(headers, "Authorization")?,
        field(headers, "X-API-Key")?,
    ) {
        (None, None) => return Ok(Zeroizing::new(Vec::new())),
        (Some(bearer), None) => (
            "Authorization: Bearer ",
            bearer.strip_prefix("Bearer ").ok_or_else(bad)?,
        ),
        (None, Some(api)) if path == "/v1/messages" => ("X-API-Key: ", api),
        _ => return Err(bad()),
    };
    if !(1..=8192).contains(&value.len())
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
    {
        return Err(bad());
    }
    // A local authorization value can never double as a provider credential.
    if local_token.is_some_and(|token| value.contains(token)) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Preallocate once so that reallocations cannot leave intermediate copies.
    let mut line = Zeroizing::new(Vec::with_capacity(prefix.len() + value.len() + 2));
    line.extend_from_slice(prefix.as_bytes());
    line.extend_from_slice(value.as_bytes());
    line.extend_from_slice(b"\r\n");
    Ok(line)
}

impl Submission {
    pub fn review(
        &self,
        policy: &crate::Policy,
        local_token: Option<&str>,
    ) -> Result<bool, crate::Finding> {
        self.review_with_status(policy, local_token).decision
    }

    pub(super) fn review_with_status(
        &self,
        policy: &crate::Policy,
        local_token: Option<&str>,
    ) -> Review {
        let mut fully_parsed = false;
        let decision = echo::review(&self.credential, local_token, || {
            // Policy can stop early. A pasted header value can also deny the
            // request after this exact inspection has already completed.
            let streaming = crate::inspect_request(policy, &self.request)?;
            fully_parsed = true;
            Ok(streaming)
        });
        Review {
            fully_parsed,
            decision,
        }
    }

    pub fn receive(
        mut reader: impl Read,
        authority: &str,
        local_token: Option<&str>,
        observed: &mut Option<Protocol>,
    ) -> io::Result<Self> {
        // Start with one bounded, wiped header allocation. BufReader is used
        // only for the body so that its internal buffer never holds auth headers.
        let mut bytes = Zeroizing::new(vec![0; http::MAX_HEADER]);
        let mut len: usize = 0;
        let end = loop {
            if len == bytes.len() {
                return Err(bad());
            }
            let start = len.saturating_sub(3);
            let n = reader.read(&mut bytes[len..])?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            len += n;
            if let Some(i) = memchr::memmem::find(&bytes[start..len], b"\r\n\r\n") {
                break start + i + 4;
            }
        };
        let head = &bytes[..end];
        if !head
            .split_inclusive(|&b| b == b'\n')
            .all(|line| line.ends_with(b"\r\n"))
            || head.starts_with(b"\r\n")
        {
            return Err(bad());
        }
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut parsed = httparse::Request::new(&mut headers);
        if parsed.parse(head).map_err(|_| bad())? != httparse::Status::Complete(end)
            || parsed.method != Some("POST")
            || parsed.version != Some(1)
            || field(parsed.headers, "Host")? != Some(authority)
        {
            return Err(bad());
        }
        let path = parsed.path.ok_or_else(bad)?;
        *observed = Some(Protocol::for_path(path).ok_or_else(bad)?);
        let credential = extract(parsed.headers, path, local_token)?;
        let framing = http::post_framing(path, parsed.headers)?;
        let path = path.to_owned();
        bytes[..end].zeroize();
        let input = BufReader::new(bytes[end..len].chain(reader));
        let request = http::post_body(input, path, framing)?;
        Ok(Self {
            request,
            credential: std::rc::Rc::new(credential),
        })
    }

    pub fn wire(&self, authority: &str, streaming: bool) -> io::Result<Zeroizing<Vec<u8>>> {
        if authority.is_empty()
            || !authority
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-.:".contains(&b))
        {
            return Err(bad());
        }
        let head = http::model_head(&self.request, authority, streaming);
        let mut frame = Zeroizing::new(Vec::with_capacity(
            head.len() + self.credential.len() + 2 + self.request.body.len(),
        ));
        frame.extend_from_slice(head.as_bytes());
        frame.extend_from_slice(&self.credential);
        frame.extend_from_slice(b"\r\n");
        frame.extend_from_slice(&self.request.body);
        Ok(frame)
    }
}

#[cfg(test)]
pub(super) mod tests;
