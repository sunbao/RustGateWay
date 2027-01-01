//! Explicit, operator-provisioned single-service profile. The client-facing
//! key never serves as a trust anchor for connections made to the service.
use super::*;
use rustls::pki_types::pem::PemObject;
use std::{fs, net::IpAddr, path::Path};
use zeroize::Zeroizing;

fn read(path: &Path) -> io::Result<Vec<u8>> {
    let metadata = path.symlink_metadata()?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > 65536 {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(invalid());
    }
    Ok(bytes)
}

impl HttpsReview {
    /// Read just the public destination for confirmation, before loading
    /// any TLS or policy material. This performs no address resolution.
    pub fn service_identity(dir: &Path) -> io::Result<(String, SocketAddr)> {
        if !dir.is_absolute() || !dir.symlink_metadata()?.is_dir() {
            return Err(invalid());
        }
        let route =
            crate::protocol::json(&read(&dir.join("service.json"))?).map_err(|_| invalid())?;
        let config = route
            .as_object()
            .filter(|v| v.len() == 2)
            .ok_or_else(invalid)?;
        let field = |k: &str| config.get(k).and_then(|v| v.as_str()).ok_or_else(invalid);
        let name = field("host")?;
        hosts::validate(name)?;
        let ip: IpAddr = field("ip")?.parse().map_err(|_| invalid())?;
        if !public(ip)
            || ["test", "invalid", "example", "onion"]
                .contains(&name.rsplit('.').next().unwrap_or(""))
        {
            return Err(denied());
        }
        Ok((name.to_owned(), SocketAddr::new(ip, 443)))
    }

    /// A live profile has exactly one external service, one fixed address and
    /// a pre-provisioned matching TLS leaf. No system trust edits or discovery.
    pub fn load(dir: &Path) -> io::Result<Self> {
        let (name, origin) = Self::service_identity(dir)?;
        let chain = read(&dir.join("service.pem"))?;
        let certs = CertificateDer::pem_slice_iter(&chain)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid())?;
        let key = Zeroizing::new(read(&dir.join("service-key.pem"))?);
        let key = PrivateKeyDer::from_pem_slice(&key).map_err(|_| invalid())?;
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let policy = Policy::load_profile(&dir.join("policy.json"), None).map_err(|_| invalid())?;
        Self::build(name, origin, certs, key, roots, Some(policy))
    }
}

fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !v.is_loopback()
                && !v.is_link_local()
                && !v.is_documentation()
                && !v.is_private()
                && !v.is_multicast()
                && v.octets()[0] != 0
                && v.octets()[0] < 240
                && !(v.octets()[0] == 100 && (64..128).contains(&v.octets()[1]))
                && !matches!(v.octets(), [198, 18..=19, _, _] | [192, 0, 0, _])
        }
        IpAddr::V6(v) => {
            (v.segments()[0] & 0xe000) == 0x2000
                && !matches!(
                    v.segments(),
                    [0x2001, 0xdb8, ..] | [0x2002, ..] | [0x2001, 0, ..]
                )
        }
    }
}
