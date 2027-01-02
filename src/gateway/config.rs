//! Validate the complete routing table without opening files or resolving any host.
use super::{recipe::Recipe, upstream::Upstream};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    io,
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub(super) const MAX_CONFIG: usize = 128 * 1024;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub(super) enum Protocol {
    Responses,
    ChatCompletions,
    Messages,
    Embeddings,
    Files,
}

impl Protocol {
    pub(super) fn for_path(path: &str) -> Option<Self> {
        match path {
            crate::protocol::RESPONSES => Some(Self::Responses),
            crate::protocol::CHAT => Some(Self::ChatCompletions),
            "/v1/messages" => Some(Self::Messages),
            "/v1/embeddings" => Some(Self::Embeddings),
            "/v1/files" => Some(Self::Files),
            _ => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    schema: u8,
    policy: String,
    upstreams: Vec<Provider>,
    recipes: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provider {
    id: String,
    base_url: String,
    protocols: Vec<Protocol>,
    expires_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    image: PathBuf,
    upstream: String,
    candidate: serde_json::Value,
}

pub(super) struct Target {
    pub authority: String,
    pub protocols: HashSet<Protocol>,
    pub transport: Upstream,
    expiry: SystemTime,
    deadline: Instant,
    expired: AtomicBool,
}

impl Target {
    #[cfg(test)]
    pub(super) fn expire_after(&mut self, duration: Duration) {
        self.deadline = Instant::now() + duration;
    }
    #[cfg(test)]
    pub(super) fn observe_expiry(&self) {
        assert!(!self.current_at(self.deadline, self.expiry));
    }
    pub(super) fn current(&self) -> bool {
        self.current_at(Instant::now(), SystemTime::now())
    }
    fn current_at(&self, elapsed: Instant, wall: SystemTime) -> bool {
        if elapsed >= self.deadline || wall >= self.expiry {
            self.expired.store(true, Ordering::Release);
        }
        !self.expired.load(Ordering::Acquire)
    }
}

pub(super) struct Route {
    pub candidate: Recipe,
    pub image: PathBuf,
    pub target: Arc<Target>,
}

/// A candidate configuration confers no authority to activate an application.
pub struct GatewayConfig {
    pub(super) policy: PathBuf,
    pub(super) routes: Vec<Route>,
}

pub(super) fn invalid() -> io::Error {
    io::ErrorKind::InvalidInput.into()
}

fn identifier(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
}

pub(super) fn local_path(path: &Path) -> bool {
    let Some(raw) = path.to_str() else {
        return false;
    };
    if raw.is_empty()
        || raw.chars().any(char::is_control)
        || raw.replace('\\', "/").starts_with("//")
        || raw.split(['/', '\\']).any(|s| matches!(s, "." | ".."))
    {
        return false;
    }
    #[cfg(windows)]
    if path.components().any(|c| match c {
        Component::Prefix(p) => !matches!(p.kind(), std::path::Prefix::Disk(_)),
        Component::Normal(p) => p.to_string_lossy().contains(':'),
        _ => false,
    }) {
        return false;
    }
    true
}

fn parse_target(provider: Provider) -> io::Result<Target> {
    let raw = provider
        .base_url
        .strip_prefix("https://")
        .ok_or_else(invalid)?;
    let raw = raw.strip_suffix('/').unwrap_or(raw);
    let (host, port) = match raw.split_once(':') {
        Some((host, digits)) => {
            let port = digits.parse::<u16>().map_err(|_| invalid())?;
            if port.to_string() != digits {
                return Err(invalid());
            }
            (host, port)
        }
        None => (raw, 443),
    };
    let host = host.to_ascii_lowercase();
    if !host.contains('.') || host.ends_with(".localhost") {
        return Err(invalid());
    }
    let transport = Upstream::new(&host, port)?;
    let authority = if port == 443 {
        host
    } else {
        format!("{host}:{port}")
    };
    let protocols = provider.protocols.iter().copied().collect::<HashSet<_>>();
    if protocols.is_empty() || protocols.len() != provider.protocols.len() {
        return Err(invalid());
    }
    let expiry = UNIX_EPOCH
        .checked_add(Duration::from_secs(provider.expires_at))
        .ok_or_else(invalid)?;
    let remaining = expiry
        .duration_since(SystemTime::now())
        .map_err(|_| invalid())?;
    let deadline = Instant::now().checked_add(remaining).ok_or_else(invalid)?;
    Ok(Target {
        authority,
        protocols,
        transport,
        expiry,
        deadline,
        expired: AtomicBool::new(false),
    })
}

impl GatewayConfig {
    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > MAX_CONFIG {
            return Err(invalid());
        }
        // The strict parser rejects even escaped duplicate names inside candidates.
        let value = crate::protocol::json(bytes).map_err(|_| invalid())?;
        let doc: Document = serde_json::from_value(value).map_err(|_| invalid())?;
        let policy = PathBuf::from(&doc.policy);
        if doc.schema != 1
            || !(1..=32).contains(&doc.upstreams.len())
            || !(1..=32).contains(&doc.recipes.len())
            || !matches!(policy.components().next(), Some(Component::Normal(_)))
            || !local_path(&policy)
            || doc.policy.contains(['/', '\\', ':'])
            || !doc.policy.ends_with(".json")
        {
            return Err(invalid());
        }
        let mut providers = HashMap::new();
        let mut origins = HashSet::new();
        for provider in doc.upstreams {
            let id = provider.id.clone();
            let target = parse_target(provider)?;
            if !identifier(&id)
                || !origins.insert(target.authority.clone())
                || providers.insert(id, Arc::new(target)).is_some()
            {
                return Err(invalid());
            }
        }
        let mut names = HashSet::new();
        let mut images = HashSet::new();
        let mut ports = HashSet::new();
        let mut routes = Vec::with_capacity(doc.recipes.len());
        for entry in doc.recipes {
            let candidate =
                Recipe::parse(&serde_json::to_vec(&entry.candidate).map_err(|_| invalid())?)
                    .map_err(|_| invalid())?;
            let target = providers.get(&entry.upstream).ok_or_else(invalid)?;
            // The only current candidate covers Codex CLI Responses, never its other functions.
            if !identifier(&entry.id)
                || !names.insert(entry.id)
                || !entry.image.is_absolute()
                || !local_path(&entry.image)
                || entry.image.file_name().is_none()
                || !images.insert(entry.image.to_string_lossy().to_lowercase())
                || !ports.insert(candidate.port())
                || !target.protocols.contains(&Protocol::Responses)
            {
                return Err(invalid());
            }
            routes.push(Route {
                candidate,
                image: entry.image,
                target: Arc::clone(target),
            });
        }
        Ok(Self { policy, routes })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn an_observed_upstream_expiry_cannot_be_undone_by_a_clock_correction() {
        let target = parse_target(Provider {
            id: "fixture".into(),
            base_url: "https://api.example.invalid".into(),
            protocols: vec![Protocol::Responses],
            expires_at: 4_102_444_800,
        })
        .unwrap();
        let first = Instant::now();
        let wall = SystemTime::now();
        assert!(target.current_at(first, wall));
        assert!(!target.current_at(first + Duration::from_secs(1), target.expiry));
        assert!(!target.current_at(first + Duration::from_secs(2), wall));
    }
}
