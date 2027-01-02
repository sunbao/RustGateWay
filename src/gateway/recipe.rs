//! A candidate describes an application version and a narrow configuration edit.
//! Only a vetted adapter can create a binding that performs the edit.

use super::config::Protocol;
use edit::Original;
use files::Destination;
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

/// Keep the operation that failed. The public recipe errors alone cannot
/// distinguish an unreadable app file from a lost authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReconcileError {
    Configuration,
    Receipt,
    Retry(RecipeError),
    WriterBusy,
    State(RecipeError),
    Guard(RecipeError),
}

impl ReconcileError {
    fn application(error: RecipeError) -> Self {
        match error {
            RecipeError::Conflict => Self::Configuration,
            RecipeError::Unavailable => Self::Retry(error),
            _ => Self::Guard(error),
        }
    }

    fn receipt(error: RecipeError) -> Self {
        match error {
            RecipeError::Conflict => Self::Receipt,
            _ => Self::State(error),
        }
    }
}

impl From<ReconcileError> for RecipeError {
    fn from(error: ReconcileError) -> Self {
        match error {
            ReconcileError::Configuration | ReconcileError::Receipt => Self::Conflict,
            ReconcileError::WriterBusy => Self::Unavailable,
            ReconcileError::Retry(e) | ReconcileError::State(e) | ReconcileError::Guard(e) => e,
        }
    }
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

    #[cfg(test)]
    pub(super) fn published_configuration_matches(&self) -> bool {
        self.check_publication() == Ok(true)
    }

    /// Check only the published application route. The caller must also
    /// verify the current session grant and policy. Never start a transaction
    /// here: acquiring the writer lock can create a file or clean up a stage.
    pub(super) fn check_publication(&self) -> Result<bool, ReconcileError> {
        #[cfg(test)]
        if self.home.as_os_str().is_empty()
            && self.state.as_os_str().is_empty()
            && self.journal_key.is_none()
        {
            // Only isolated transport tests have no application files.
            return Ok(true);
        }
        self.validate_directories().map_err(ReconcileError::State)?;
        let Some(saved) = files::read_receipt(&self.state.join(RECEIPT))? else {
            return Ok(false);
        };
        let record = Receipt::decode(&saved, self).map_err(ReconcileError::receipt)?;
        if !record.published {
            return Ok(false);
        }
        let Some(config) =
            files::read(&self.home.join(FILE)).map_err(ReconcileError::application)?
        else {
            return Ok(false);
        };
        let config = Zeroizing::new(config);
        if !edit::owns(self.recipe, Some(&config), record.owner)
            .map_err(ReconcileError::application)?
        {
            return Ok(false);
        }
        // Ownership survives selector and endpoint edits. Reuse the exact
        // in-memory recipe validation and require that no edit is needed.
        edit::install(
            self.recipe,
            Some(&config),
            Some(record.original),
            record.owner,
        )
        .map(|(_, edited)| Zeroizing::new(edited) == config)
        .map_err(ReconcileError::application)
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

    #[cfg(test)]
    pub(crate) fn reconcile_if(
        &self,
        certificate_der: &[u8],
        current: impl Fn() -> bool,
    ) -> Result<Change, RecipeError> {
        self.maintain(certificate_der, current).map_err(Into::into)
    }

    /// Re-check live gateway authorization after each identity check and at
    /// publication. A revoked installation never initiates an automatic restore.
    pub(super) fn maintain(
        &self,
        certificate_der: &[u8],
        current: impl Fn() -> bool,
    ) -> Result<Change, ReconcileError> {
        use ReconcileError::{Guard, State};
        let authorize = || {
            current()
                .then_some(())
                .ok_or(Guard(RecipeError::Unavailable))
        };
        authorize()?;
        self.confirm_receiver(certificate_der).map_err(Guard)?;
        authorize()?;
        let tx = self.lock()?;
        let state = self.state.join(RECEIPT);
        let app = self.home.join(FILE);
        let saved = files::read_receipt(&state)?;
        let prior = saved
            .as_deref()
            .map(|s| Receipt::decode(s, self))
            .transpose()
            .map_err(ReconcileError::receipt)?;
        let config = Zeroizing::new(files::read(&app).map_err(ReconcileError::application)?);
        let owned = match &prior {
            Some(record) => edit::owns(self.recipe, config.as_deref(), record.owner)
                .map_err(ReconcileError::application)?,
            None => false,
        };
        // A prepared receipt alone cannot establish that our rewrite happened.
        // If it never reached the file, capture the current selector afresh.
        let prior = prior.filter(|r| r.published || owned);
        let owner = match &prior {
            Some(record) => record.owner,
            None => Receipt::new_owner().map_err(Guard)?,
        };
        let original = prior.as_ref().filter(|_| owned).map(|r| r.original);
        let (before, edited) = edit::install(self.recipe, config.as_deref(), original, owner)
            .map_err(ReconcileError::application)?;
        let edited = Zeroizing::new(edited);
        if edited.len() > files::MAX {
            return Err(ReconcileError::Configuration);
        }
        let mut record = prior.unwrap_or(Receipt {
            owner,
            original: before,
            published: false,
        });
        let receipt = record.encode(self).map_err(State)?;
        if saved.as_deref() != Some(&receipt) {
            tx.replace(
                Destination::Receipt(&state),
                saved.as_deref(),
                &receipt,
                authorize,
                || files::unchanged(&app, config.as_deref()).map_err(ReconcileError::Retry),
            )?;
        }
        let change = if config.as_deref() == Some(&edited) {
            Change::Unchanged
        } else {
            tx.replace(
                Destination::Application(&app),
                config.as_deref(),
                &edited,
                authorize,
                || {
                    self.confirm_receiver(certificate_der).map_err(Guard)?;
                    authorize()?;
                    files::unchanged_receipt(&state, Some(&receipt))
                },
            )?;
            if saved.is_some() {
                Change::Repaired
            } else {
                Change::Installed
            }
        };
        if !record.published {
            record.published = true;
            tx.replace(
                Destination::Receipt(&state),
                Some(&receipt),
                &record.encode(self).map_err(State)?,
                authorize,
                || files::unchanged(&app, Some(&edited)).map_err(ReconcileError::Retry),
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
                    Destination::Application(&app),
                    Some(current),
                    &edited,
                    || Ok(()),
                    || files::unchanged(&state, Some(&saved)).map_err(ReconcileError::State),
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
