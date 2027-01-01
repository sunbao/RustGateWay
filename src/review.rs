//! Pure, local checks. No logging or network access.
use crate::{Finding, Location, Verdict};
use regex::Regex;
use std::borrow::Cow;
use std::sync::LazyLock;
use unicode_normalization::{IsNormalized, UnicodeNormalization, is_nfkc_quick};

static CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
    r"(?i)(?:(?-u:\b)(?:sk|rk|pk)-(?:proj-|svcacct-)?[a-z0-9_-]{12,}|",
    r"(?-u:\b)(?:github_pat_|gh[pousr]_|xox[baprs]-)[a-z0-9_-]{12,}|",
    r"(?-u:\b)(?:AKIA|ASIA)[0-9A-Z]{16}|-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|",
    r"(?-u:\b)bearer\s+[a-z0-9_.~+/=-]{8,}|",
    r#"(?:api[_ -]?key|(?:access|auth|refresh)[_ -]?token|(?-u:\b)(?:token|authorization)|(?:private|secret)[_ -]?key|secret|passwd|password|pwd|密码|令牌|口令|密钥)["']?\s*[:=]\s*["']?[^\s"'{}=:,]|"#,
    r"(?:(?:mysql|mongodb(?:\+srv)?|redis|postgres(?:ql)?)://)[^\s/]+:[^\s/]+@)"
)).expect("static credential patterns")
});

static PRIVACY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
    r"(?i)(?:1[\s()‐-]*[3-9](?:[\s()‐-]*[0-9]){9}|",
    r"[a-z0-9_+.-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+|",
    r"[1-9][0-9]{5}(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9x]|",
    r"(?:[0-9][ -]?){15}[0-9]|",
    r#"(?:身份证号?|证件号|银行卡号|手机号码?|家庭住址|家庭地址|护照号|社会保障号)["']?\s*[:=]\s*["']?[^\s"'{}]{3,})"#
)).expect("static privacy patterns")
});
static ENCODED: LazyLock<Regex> = LazyLock::new(|| {
    // Only typed attachments are decoded as binary by the attachment parser.
    // A labelled blob in free text cannot be treated as ordinary prose.
    Regex::new(concat!(
        r"(?i)data:(?:[a-z0-9.+-]+/[a-z0-9.+-]+)?(?:;[^,\s]*)?;base64,|",
        r"data:(?:image|audio|video|application)/[^,\s]+,|",
        r#"(?-u:\b)(?:base64|b64)(?:[-_.]?(?:url|json))?["']?\s*[:=]|"#,
        r#"(?:encoding|type)["']?\s*[:=]\s*["']?(?:base64|b64)(?:[-_]?url)?(?-u:\b)"#
    ))
    .expect("static encoded payload markers")
});

/// A pasted table, a tool argument and a metadata entry all need the same
/// label semantics, even when the serialization punctuation is gone.
pub(crate) enum Field {
    Credential,
    EncodedPayload,
    Encoding,
}
impl Field {
    pub(crate) fn classify(name: &str) -> Option<Self> {
        if name.len() > 192 {
            return None;
        }
        let mut label = normalize(name);
        label.make_ascii_lowercase();
        label.retain(|c| !c.is_whitespace() && !matches!(c, '-' | '_' | '.'));
        match label.as_str() {
            "password" | "passwd" | "pwd" | "apikey" | "authorization" | "proxyauthorization"
            | "clientsecret" | "refreshtoken" | "authtoken" | "xapikey" | "secretkey" | "token"
            | "accesstoken" | "privatekey" | "secret" | "密码" | "口令" | "密钥" | "令牌" => {
                Some(Self::Credential)
            }
            "base64" | "b64" | "base64url" | "b64url" | "b64json" | "base64json" => {
                Some(Self::EncodedPayload)
            }
            "encoding" | "contentencoding" | "contenttransferencoding" | "type" => {
                Some(Self::Encoding)
            }
            _ => None,
        }
    }
    pub(crate) fn check(&self, text: Option<&str>) -> Result<(), Verdict> {
        match self {
            Self::Credential => Err(Verdict::Credential),
            Self::EncodedPayload => Err(Verdict::Incomplete),
            Self::Encoding
                if matches!(text.and_then(Self::classify), Some(Self::EncodedPayload)) =>
            {
                Err(Verdict::Incomplete)
            }
            Self::Encoding => Ok(()),
        }
    }
}

fn ignored(c: char) -> bool {
    matches!(c, '\u{00ad}'|'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}')
}

pub(crate) fn normalized(text: &str) -> Cow<'_, str> {
    if text.is_ascii()
        || (is_nfkc_quick(text.chars()) == IsNormalized::Yes && !text.chars().any(ignored))
    {
        return Cow::Borrowed(text);
    }
    // Remove ignored formatting before composition. An invisible character
    // between a letter and a combining mark must not prevent their joining.
    Cow::Owned(text.chars().filter(|&c| !ignored(c)).nfkc().collect())
}

pub(crate) fn normalize(text: &str) -> String {
    normalized(text).into_owned()
}

/// Only transform unambiguous byte escapes. Never silently drop an invalid
/// byte or rely on lossy UTF-8 to turn an unreadable value into safe text.
pub(crate) fn decode_once(text: &str) -> Result<Option<String>, ()> {
    if memchr::memchr2(b'%', b'\\', text.as_bytes()).is_none() {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    let mut start = 0;
    let mut p = 0;
    while let Some(offset) = memchr::memchr2(b'%', b'\\', &text.as_bytes()[p..]) {
        p += offset;
        let raw = &text.as_bytes()[p..];
        let (prefix, width) = match raw {
            [b'%', ..] => (1, 2),
            [b'\\', b'x', ..] => (2, 2),
            [b'\\', b'u', ..] => (2, 4),
            _ => {
                p += 1;
                continue;
            }
        };
        let Some(hex) = raw
            .get(prefix..prefix + width)
            .filter(|s| s.iter().all(u8::is_ascii_hexdigit))
        else {
            p += 1;
            continue;
        };
        let val =
            u32::from_str_radix(std::str::from_utf8(hex).map_err(|_| ())?, 16).map_err(|_| ())?;
        bytes.extend_from_slice(&text.as_bytes()[start..p]);
        if width == 2 {
            bytes.push(val as u8)
        } else {
            let c = char::from_u32(val).ok_or(())?;
            bytes.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
        }
        p += prefix + width;
        start = p;
    }
    if start == 0 {
        return Ok(None);
    }
    bytes.extend_from_slice(&text.as_bytes()[start..]);
    String::from_utf8(bytes).map(Some).map_err(|_| ())
}

pub(crate) fn inspect(text: &str, location: Location) -> Result<(), Finding> {
    inspect_normalized(&normalized(text), location)
}

pub(crate) fn inspect_normalized(view: &str, location: Location) -> Result<(), Finding> {
    if view.contains('\0') {
        return Err(Finding::invalid(location));
    }
    if CREDENTIAL.is_match(view) {
        return Err(Finding::new(Verdict::Credential, location));
    }
    if PRIVACY.is_match(view) {
        return Err(Finding::new(Verdict::Privacy, location));
    }
    if ENCODED.is_match(view) {
        return Err(Finding::invalid(location));
    }
    Ok(())
}
