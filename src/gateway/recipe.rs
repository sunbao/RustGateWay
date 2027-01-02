//! A candidate describes an application version and a narrow configuration edit.
//! Only a vetted adapter can create a binding that performs the edit.

use super::config::Protocol;
use edit::Original;
use journal::Receipt;
use std::{
    num::NonZeroU16,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

mod edit;
mod files;
mod journal;

#[cfg(test)]
mod tests;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipeError {
    Schema,
    UnverifiedReceiver,
    Unavailable,
    Conflict,
}

pub struct Recipe {
    version: String,
    port: NonZeroU16,
}

const PROVIDER: &str = "rustgateway";
const FILE: &str = "config.toml";
const RECEIPT: &str = "codex-restore.v2";
const LOCK: &str = "codex.lock";

// An entry must supply per-installation checks of the application and the
// client's ability to authenticate this user's gateway before the first byte.
// The existing OSS-provider fixture does not establish either property.
type Adapter = fn(&Recipe) -> Result<Binding<'_>, RecipeError>;
const VERIFIED_CODEX: &[(&str, Adapter)] = &[];

/// The verified adapter obtains these independently from the authenticated
/// installation and session. Never derive a grant from the route JSON.
struct RouteGrant {
    image: PathBuf,
    authority: String,
    // Only a vetted adapter for a dedicated operation can set this.
    // A generic provider URL, prompt or caller-supplied label is not proof.
    function: Option<super::coverage::Function>,
    // A vetted adapter must establish that every request on this route
    // contains a complete logical input for this protocol. A function
    // label alone cannot distinguish a draft snapshot from a delta.
    complete_input_for: Option<Protocol>,
    certificate: Vec<u8>,
    token: Option<Zeroizing<String>>,
}

pub struct Binding<'a> {
    recipe: &'a Recipe,
    home: PathBuf,
    state: PathBuf,
    journal_key: Option<Zeroizing<[u8; 32]>>,
    grant: RouteGrant,
    check: Box<dyn Fn() -> Result<(), RecipeError> + Send + Sync + 'a>,
}

/// Isolated gateway transport tests only. No directories or filesystem authority.
#[cfg(test)]
pub(crate) fn isolated_binding<'a>(
    recipe: &'a Recipe,
    certificate: &[u8],
    image: &Path,
    authority: &str,
    token: Option<&str>,
) -> Binding<'a> {
    Binding {
        recipe,
        home: PathBuf::new(),
        state: PathBuf::new(),
        journal_key: None,
        grant: RouteGrant {
            certificate: certificate.to_vec(),
            image: image.to_owned(),
            authority: authority.to_owned(),
            function: None,
            complete_input_for: None,
            token: token.map(|s| Zeroizing::new(s.to_owned())),
        },
        check: Box::new(|| Ok(())),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Installed,
    Repaired,
    Unchanged,
    Restored,
}

impl Change {
    pub fn disclosure(self) -> &'static str {
        match self {
            Self::Installed => {
                "Codex CLI 已写入 model_provider 和 model_providers.rustgateway，原值已记录。主对话接入待验证，其他功能另行核实。"
            }
            Self::Repaired => {
                "Codex CLI 的模型地址与接入记录不一致，已重新写入。配置变更期间未覆盖，当前接入待验证。"
            }
            Self::Unchanged => "Codex CLI 模型接入配置未变，实际调用和保护能力需单独核实。",
            Self::Restored => "Codex CLI 已还原仍属于本产品的配置项，保留后续修改。",
        }
    }
}

impl Binding<'_> {
    pub(super) fn complete_input_for(&self) -> Option<Protocol> {
        self.grant.complete_input_for
    }

    #[cfg(test)]
    pub(super) fn attest_complete_input_in_lab(&mut self, protocol: Protocol) {
        self.grant.complete_input_for = Some(protocol);
    }

    pub(super) fn function(&self) -> Option<super::coverage::Function> {
        self.grant.function
    }

    #[cfg(test)]
    pub(super) fn in_dedicated_lab(&mut self, function: super::coverage::Function) {
        self.grant.function = Some(function);
    }

    #[cfg(test)]
    pub(crate) fn in_lab(&mut self, root: &Path, key: &[u8; 32]) {
        self.home = root.join("app").canonicalize().unwrap();
        self.state = root.join("state").canonicalize().unwrap();
        self.journal_key = Some(Zeroizing::new(*key));
    }

    /// The gateway supplies the absolute application path and canonical HTTPS
    /// authority (including any non-default port) of the selected route.
    pub(crate) fn confirm_route(
        &self,
        certificate_der: &[u8],
        image: &Path,
        authority: &str,
    ) -> Result<(), RecipeError> {
        if !image.is_absolute()
            || image.as_os_str() != self.grant.image.as_os_str()
            || authority.is_empty()
            || authority != self.grant.authority
        {
            return Err(RecipeError::UnverifiedReceiver);
        }
        self.confirm_receiver(certificate_der)
    }

    pub(crate) fn local_token(&self) -> Option<&str> {
        self.grant.token.as_ref().map(|s| s.as_str())
    }

    /// Check only the published application route. The caller must also
    /// verify the current session grant and policy. Never start a transaction
    /// here: acquiring the writer lock can create a file or clean up a stage.
    pub(super) fn published_configuration_matches(&self) -> bool {
        #[cfg(test)]
        if self.home.as_os_str().is_empty()
            && self.state.as_os_str().is_empty()
            && self.journal_key.is_none()
        {
            // Only isolated transport tests have no application files.
            return true;
        }
        if self.validate_directories().is_err() {
            return false;
        }
        let Ok(Some(saved)) = files::read(&self.state.join(RECEIPT)) else {
            return false;
        };
        let Ok(record) = Receipt::decode(&saved, self) else {
            return false;
        };
        if !record.published {
            return false;
        }
        let Ok(Some(config)) = files::read(&self.home.join(FILE)) else {
            return false;
        };
        let config = Zeroizing::new(config);
        if !matches!(
            edit::owns(self.recipe, Some(&config), record.owner),
            Ok(true)
        ) {
            return false;
        }
        // Ownership survives selector and endpoint edits. Reuse the exact
        // in-memory recipe validation and require that no edit is needed.
        edit::install(
            self.recipe,
            Some(&config),
            Some(record.original),
            record.owner,
        )
        .is_ok_and(|(_, edited)| Zeroizing::new(edited) == config)
    }

    pub(crate) fn confirm_receiver(&self, certificate_der: &[u8]) -> Result<(), RecipeError> {
        if certificate_der.is_empty()
            || certificate_der != self.grant.certificate
            || self.local_token().is_some_and(|token| {
                token.len() != 32 || !token.bytes().all(|b| b.is_ascii_hexdigit())
            })
        {
            return Err(RecipeError::UnverifiedReceiver);
        }
        (self.check)()
    }

    #[cfg(test)]
    fn reconcile(&self, certificate_der: &[u8]) -> Result<Change, RecipeError> {
        self.reconcile_if(certificate_der, || true)
    }

    /// Re-check live gateway authorization after each identity check and at
    /// publication. A revoked installation never initiates an automatic restore.
    pub(crate) fn reconcile_if(
        &self,
        certificate_der: &[u8],
        current: impl Fn() -> bool,
    ) -> Result<Change, RecipeError> {
        let authorize = || current().then_some(()).ok_or(RecipeError::Unavailable);
        authorize()?;
        self.confirm_receiver(certificate_der)?;
        authorize()?;
        let tx = self.lock()?;
        let state = self.state.join(RECEIPT);
        let app = self.home.join(FILE);
        let saved = files::read(&state)?;
        let prior = saved
            .as_deref()
            .map(|s| Receipt::decode(s, self))
            .transpose()?;
        let config = Zeroizing::new(files::read(&app)?);
        let owned = match &prior {
            Some(record) => edit::owns(self.recipe, config.as_deref(), record.owner)?,
            None => false,
        };
        // A prepared receipt alone cannot establish that our rewrite happened.
        // If it never reached the file, capture the current selector afresh.
        let prior = prior.filter(|r| r.published || owned);
        let owner = match &prior {
            Some(record) => record.owner,
            None => Receipt::new_owner()?,
        };
        let original = prior.as_ref().filter(|_| owned).map(|r| r.original);
        let (before, edited) = edit::install(self.recipe, config.as_deref(), original, owner)?;
        let edited = Zeroizing::new(edited);
        if edited.len() > files::MAX {
            return Err(RecipeError::Conflict);
        }
        let mut record = prior.unwrap_or(Receipt {
            owner,
            original: before,
            published: false,
        });
        let receipt = record.encode(self)?;
        if saved.as_deref() != Some(&receipt) {
            tx.replace(&state, saved.as_deref(), &receipt, authorize, || {
                files::unchanged(&app, config.as_deref())
            })?;
        }
        let change = if config.as_deref() == Some(&edited) {
            Change::Unchanged
        } else {
            tx.replace(&app, config.as_deref(), &edited, authorize, || {
                self.confirm_receiver(certificate_der)?;
                authorize()?;
                files::unchanged(&state, Some(&receipt))
            })?;
            if saved.is_some() {
                Change::Repaired
            } else {
                Change::Installed
            }
        };
        if !record.published {
            record.published = true;
            tx.replace(
                &state,
                Some(&receipt),
                &record.encode(self)?,
                authorize,
                || files::unchanged(&app, Some(&edited)),
            )?;
        }
        authorize()?;
        Ok(change)
    }

    pub fn restore(&self) -> Result<Change, RecipeError> {
        let tx = self.lock()?;
        let state = self.state.join(RECEIPT);
        let app = self.home.join(FILE);
        let Some(saved) = files::read(&state)? else {
            return Ok(Change::Unchanged);
        };
        let record = Receipt::decode(&saved, self)?;
        let current = Zeroizing::new(files::read(&app)?);
        let mut change = Change::Unchanged;
        if let Some(current) = current.as_deref()
            && edit::owns(self.recipe, Some(current), record.owner)?
        {
            let edited = Zeroizing::new(edit::restore(self.recipe, record.original, current)?);
            if record.original == Original::NoFile
                && current == edit::install(self.recipe, None, None, record.owner)?.1
            {
                let _receipt = files::unchanged(&state, Some(&saved))?;
                files::remove(&app, current)?;
            } else if current != *edited {
                // An explicit restore must still work with the gateway down.
                tx.replace(
                    &app,
                    Some(current),
                    &edited,
                    || Ok(()),
                    || files::unchanged(&state, Some(&saved)),
                )?;
            }
            change = Change::Restored;
        }
        files::remove(&state, &saved)?;
        Ok(change)
    }
}

impl Recipe {
    pub(crate) fn port(&self) -> u16 {
        self.port.get()
    }

    pub(crate) fn version(&self) -> &str {
        &self.version
    }

    /// Parse a pinned, bounded recipe. No external path, URL or credential
    /// can be substituted by metadata. The endpoint is derived from the port.
    pub fn parse(bytes: &[u8]) -> Result<Self, RecipeError> {
        use RecipeError::Schema;
        if bytes.len() > 2048 {
            return Err(Schema);
        }
        let value = crate::protocol::json(bytes).map_err(|_| Schema)?;
        let fields = value.as_object().ok_or(Schema)?;
        if fields.len() != 9
            || value["schema"] != 1
            || value["application"] != "codex-cli"
            || value["function"] != "responses"
            || value["file"] != FILE
            || value["provider"] != PROVIDER
            || value["backup"] != "original-keys"
            || value["restore"] != "unchanged-only"
        {
            return Err(Schema);
        }
        let version = value["version"].as_str().ok_or(Schema)?;
        if version.split('.').count() != 3
            || !version
                .split('.')
                .all(|part| part.parse::<u32>().is_ok_and(|n| n.to_string() == part))
        {
            return Err(Schema);
        }
        let port = value["port"]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .and_then(NonZeroU16::new)
            .ok_or(Schema)?;
        Ok(Self {
            version: version.to_owned(),
            port,
        })
    }

    /// A candidate alone never grants permission to read or change client files.
    pub fn bind(&self) -> Result<Binding<'_>, RecipeError> {
        let (_, adapter) = VERIFIED_CODEX
            .iter()
            .find(|(version, _)| *version == self.version)
            .ok_or(RecipeError::UnverifiedReceiver)?;
        adapter(self)
    }
}
