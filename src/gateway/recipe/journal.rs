//! Authenticate the minimal undo metadata, not the content of the user's file.
//! Session pins and tokens may rotate across a restart. The installer must
//! supply a separate per-installation secret from protected storage.
use super::{
    Binding, RecipeError,
    RecipeError::{Conflict, Unavailable},
    edit::Original,
};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub(super) struct Receipt {
    pub original: Original,
    pub owner: u128,
    pub published: bool,
}

fn signer(binding: &Binding<'_>, body: &str) -> Result<Hmac<Sha256>, RecipeError> {
    let key = binding.journal_key.as_ref().ok_or(Conflict)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&key[..]).map_err(|_| Unavailable)?;
    mac.update(b"rustgateway/codex/restore/v2");
    mac.update(&binding.recipe.port().to_be_bytes());
    for part in [
        binding.recipe.version().as_bytes(),
        binding.grant.authority.as_bytes(),
        binding.grant.image.as_os_str().as_encoded_bytes(),
        binding.home.as_os_str().as_encoded_bytes(),
        binding.state.as_os_str().as_encoded_bytes(),
        body.as_bytes(),
    ] {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    Ok(mac)
}

impl Receipt {
    pub fn new_owner() -> Result<u128, RecipeError> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| Unavailable)?;
        Ok(u128::from_ne_bytes(nonce))
    }

    pub fn encode(&self, binding: &Binding<'_>) -> Result<String, RecipeError> {
        let original = match self.original {
            Original::NoFile => "missing",
            Original::Default => "default",
            Original::OpenAi => "openai",
        };
        let state = if self.published {
            "published"
        } else {
            "prepared"
        };
        let body = format!("{state}/{original}/{:032x}", self.owner);
        let tag = signer(binding, &body)?.finalize().into_bytes();
        Ok(format!("{body}\n{}", STANDARD_NO_PAD.encode(tag)))
    }

    pub fn decode(saved: &str, binding: &Binding<'_>) -> Result<Self, RecipeError> {
        if saved.len() > 128 {
            return Err(Conflict);
        }
        let (body, tag) = saved.split_once('\n').ok_or(Conflict)?;
        let tag = STANDARD_NO_PAD.decode(tag).map_err(|_| Conflict)?;
        signer(binding, body)?
            .verify_slice(&tag)
            .map_err(|_| Conflict)?;
        let (state, rest) = body.split_once('/').ok_or(Conflict)?;
        let (key, owner) = rest.split_once('/').ok_or(Conflict)?;
        let published = match state {
            "prepared" => false,
            "published" => true,
            _ => return Err(Conflict),
        };
        let original = match key {
            "missing" => Original::NoFile,
            "default" => Original::Default,
            "openai" => Original::OpenAi,
            _ => return Err(Conflict),
        };
        let owner = u128::from_str_radix(owner, 16).map_err(|_| Conflict)?;
        Ok(Self {
            original,
            owner,
            published,
        })
    }
}
