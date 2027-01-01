//! Apple Network Extension. No macOS API behavior is emulated on Windows.
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(target_os = "macos")]
mod provider;
#[cfg(target_os = "macos")]
pub use provider::run;

/// Only an exact signing identifier and the registered build may open a
/// content channel. Matching a host or a shared address alone is insufficient.
#[cfg(any(target_os = "macos", test))]
struct Scope {
    signing: String,
    binary: Vec<u8>,
    host: String,
    service: std::net::SocketAddr,
}
#[cfg(any(target_os = "macos", test))]
impl Scope {
    fn new(signing: &str, hex: &str, host: &str, service: std::net::SocketAddr) -> Option<Self> {
        if signing.len() > 255
            || !signing.contains('.')
            || !signing
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
            || !(40..=128).contains(&hex.len())
            || !hex.len().is_multiple_of(2)
            || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            || service.port() != 443
            || host.is_empty()
        {
            return None;
        }
        let binary = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
            .collect::<Option<Vec<_>>>()?;
        if binary.iter().all(|v| *v == 0) {
            return None;
        }
        Some(Self {
            signing: signing.into(),
            binary,
            host: host.into(),
            service,
        })
    }
    fn accept(
        &self,
        signing: &str,
        binary: &[u8],
        endpoint: &str,
        port: &str,
        hint: Option<&str>,
    ) -> bool {
        self.signing == signing
            && self.binary == binary
            && port == "443"
            && hint.is_none_or(|h| h.eq_ignore_ascii_case(&self.host))
            && (endpoint.eq_ignore_ascii_case(&self.host)
                || endpoint
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip == self.service.ip()))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_an_unsigned_or_different_build_and_any_other_service_before_reading() {
        let rule = Scope::new(
            "com.example.agent",
            "0123456789abcdef0123456789abcdef01234567",
            "agent.test",
            "192.0.2.17:443".parse().unwrap(),
        )
        .unwrap();
        let hash = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
        ];
        assert!(rule.accept(
            "com.example.agent",
            &hash,
            "192.0.2.17",
            "443",
            Some("agent.test")
        ));
        assert!(rule.accept("com.example.agent", &hash, "agent.test", "443", None));
        assert!(!rule.accept("com.example.other", &hash, "agent.test", "443", None));
        assert!(!rule.accept("com.example.agent", &[], "agent.test", "443", None));
        assert!(!rule.accept("com.example.agent", &[0; 20], "agent.test", "443", None));
        assert!(!rule.accept("com.example.agent", &hash, "192.0.2.18", "443", None));
        assert!(!rule.accept(
            "com.example.agent",
            &hash,
            "192.0.2.17",
            "443",
            Some("other.test")
        ));
        assert!(!rule.accept("com.example.agent", &hash, "agent.test", "80", None));
        assert!(!rule.accept("com.example.agent", &hash, "agent.test.other", "443", None));
    }
    #[test]
    fn no_blanket_app_allow_or_empty_identity() {
        for (name, hash) in [
            ("com.example.*", "0123456789abcdef0123456789abcdef01234567"),
            (
                "com.example.agent",
                "0000000000000000000000000000000000000000",
            ),
            ("com.example.agent", "not-hex"),
        ] {
            assert!(
                Scope::new(name, hash, "agent.test", "192.0.2.17:443".parse().unwrap()).is_none()
            );
        }
    }
}
