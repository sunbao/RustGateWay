//! Load all trust inputs before opening an application port. A local file is
//! configuration, never proof of enrollment, ownership, or receiver identity.
use super::config::{self, GatewayConfig, Route};
use crate::Policy;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

pub(super) struct Snapshot {
    pub policy: Policy,
    // Only policy can allow per-file decisions instead of whole-batch review.
    // It cannot attest that a request contains a whole file. The adapter must
    // establish that separately. Neither value comes from client input.
    pub(super) independent_uploads: Option<bool>,
    file: PathBuf,
    digest: [u8; 32],
    revoked: AtomicBool,
}

fn read_config(file: &Path) -> io::Result<Vec<u8>> {
    if !config::local_path(file) {
        return Err(config::invalid());
    }
    let meta = file.symlink_metadata()?;
    if !meta.is_file() || meta.len() > config::MAX_CONFIG as u64 {
        return Err(config::invalid());
    }
    let mut data = Vec::new();
    fs::File::open(file)?
        .take(config::MAX_CONFIG as u64 + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 != meta.len() {
        return Err(config::invalid());
    }
    Ok(data)
}

impl Snapshot {
    pub(super) fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
    }

    pub(super) fn revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
            || self.policy.sources.as_ref().is_none_or(|s| s.revoked())
    }

    pub(super) fn current(&self) -> bool {
        if self.revoked() {
            return false;
        }
        let valid = read_config(&self.file)
            .is_ok_and(|data| <[u8; 32]>::from(Sha256::digest(data)) == self.digest)
            && self
                .policy
                .sources
                .as_ref()
                .is_some_and(|sources| sources.valid());
        if !valid {
            self.revoke();
        }
        !self.revoked()
    }
}

/// The launch command has no switch to enable unverified applications.
pub struct LocalGateway {
    pub(super) snapshot: Arc<Snapshot>,
    pub(super) routes: Vec<Route>,
}

impl LocalGateway {
    pub fn load(path: &Path, ocr: Option<&Path>) -> io::Result<Self> {
        if !config::local_path(path) {
            return Err(config::invalid());
        }
        let file = std::path::absolute(path)?;
        let data = read_config(&file)?;
        let config = GatewayConfig::parse(&data)?;
        let policy_path = file
            .parent()
            .ok_or_else(config::invalid)?
            .join(&config.policy);
        let policy = Policy::load_profile(&policy_path, ocr).map_err(|_| config::invalid())?;
        super::ingress::self_check(&policy)?;
        let snapshot = Snapshot {
            policy,
            independent_uploads: None,
            file,
            digest: Sha256::digest(data).into(),
            revoked: AtomicBool::new(false),
        };
        if !snapshot.current() {
            return Err(config::invalid());
        }
        Ok(Self {
            snapshot: Arc::new(snapshot),
            routes: config.routes,
        })
    }

    pub fn has_verified_route(&self) -> bool {
        self.routes
            .iter()
            .any(|route| route.candidate.bind().is_ok())
    }
}
