//! One-way text output from a synchronous review. The HTTP credential stays
//! at the gateway. No policy, index or event ever receives it. The gateway
//! compares already extracted text (including OCR) and keeps only a location.
use crate::{Finding, Location, Verdict};
use std::{cell::RefCell, rc::Rc};
use zeroize::Zeroizing;

pub(super) type Header = Rc<Zeroizing<Vec<u8>>>;

struct Comparison {
    header: Header,
    local: Option<Zeroizing<String>>,
    found: Option<Location>,
}

// Each worker performs one complete synchronous inspection at a time. Nested
// reviews are rejected. Dropping the guard also clears the slot on unwind.
thread_local! {
    static ACTIVE: RefCell<Option<Comparison>> = const { RefCell::new(None) };
}

struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        ACTIVE.with_borrow_mut(|slot| *slot = None);
    }
}

pub(super) fn review(
    header: &Header,
    local: Option<&str>,
    inspect: impl FnOnce() -> Result<bool, Finding>,
) -> Result<bool, Finding> {
    ACTIVE.with_borrow_mut(|slot| {
        if slot.is_some() {
            return Err(Finding::new(Verdict::Unavailable, Location::Request));
        }
        *slot = Some(Comparison {
            header: Rc::clone(header),
            local: local.map(|s| Zeroizing::new(s.to_owned())),
            found: None,
        });
        Ok(())
    })?;
    let _guard = Guard;
    let streaming = inspect()?;
    if let Some(location) = ACTIVE.with_borrow(|slot| slot.as_ref().and_then(|c| c.found)) {
        return Err(Finding::new(Verdict::Credential, location));
    }
    Ok(streaming)
}

fn pasted(text: &[u8], secret: &[u8]) -> bool {
    if text == secret {
        return !secret.is_empty();
    }
    if secret.len() >= 12 {
        return memchr::memmem::find(text, secret).is_some();
    }
    // A single letter is common prose. Require an entire field or the
    // explicit authorization scheme. Check every short-token occurrence.
    if secret.is_empty() {
        return false;
    }
    memchr::memchr_iter(secret[0], text).any(|at| {
        (at == 0 || !text[at - 1].is_ascii_alphanumeric())
            && text[at..].starts_with(secret)
            && text
                .get(at + secret.len())
                .is_none_or(|b| !b.is_ascii_alphanumeric())
            && (secret.len() > 1 || after_bearer(&text[..at]))
    })
}

fn after_bearer(prefix: &[u8]) -> bool {
    let head = prefix.trim_ascii_end();
    let Some(start) = head.len().checked_sub(b"Bearer".len()) else {
        return false;
    };
    head.len() < prefix.len()
        && head[start..].eq_ignore_ascii_case(b"Bearer")
        && (start == 0 || !head[start - 1].is_ascii_alphanumeric())
}

pub(crate) fn observe_fragment(text: &str, normalized: &str, location: Location) {
    ACTIVE.with_borrow_mut(|slot| {
        let Some(comparison) = slot.as_mut().filter(|c| c.found.is_none()) else {
            return;
        };
        let matches = |secret: &[u8]| {
            pasted(text.as_bytes(), secret)
                || (normalized != text && pasted(normalized.as_bytes(), secret))
        };
        let provider = comparison
            .header
            .strip_prefix(b"Authorization: Bearer ")
            .or_else(|| comparison.header.strip_prefix(b"X-API-Key: "))
            .and_then(|line| line.strip_suffix(b"\r\n"));
        if provider.is_some_and(matches)
            || comparison
                .local
                .as_ref()
                .is_some_and(|token| matches(token.as_bytes()))
        {
            comparison.found = Some(location);
        }
    });
}
