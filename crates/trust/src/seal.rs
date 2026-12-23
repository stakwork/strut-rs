//! Secrets sealed to the runner's X25519 key: HPKE (RFC 9180), base mode,
//! DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256 as X25519;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::error::{Code, Refusal, Result, refuse};
use crate::json::{self, Fields, is_name, is_step_kind};
use crate::runner::RunnerKeys;

const INFO: &[u8] = b"strut-run/v1/seal";
/// A secret is at most 16 KiB; `sealed` adds the sender's key and a tag.
pub const MAX_SECRET: usize = 16 * 1024;
const ENC: usize = 32;
const TAG: usize = 16;

/// A secret, still sealed.
#[derive(Clone, Debug)]
pub struct SealedSecret {
    pub name: String,
    pub version: u64,
    /// The only step types that may use it.
    pub steps: Vec<String>,
    /// Where it may be used, in the words of the package it is for.
    pub binding: Value,
    /// Of the signed `body`, for `check_version`.
    pub hash: String,
    server: String,
    sealed: Vec<u8>,
}

/// What is authenticated beside a secret: the body without `sealed`, and the
/// server it is for.
pub fn aad(
    server: &str,
    name: &str,
    version: u64,
    steps: &[String],
    binding: &Value,
) -> Result<Vec<u8>> {
    json::jcs(&json!({
        "server": server, "name": name, "version": version, "steps": steps, "binding": binding,
    }))
}

/// Seals `plaintext` to a runner's `seal_key` (hex). The answer is the
/// body's `sealed`.
pub fn seal(seal_key: &str, aad: &[u8], plaintext: &[u8]) -> Result<String> {
    if plaintext.is_empty() || plaintext.len() > MAX_SECRET {
        return refuse(Code::TooLarge, "a secret is 1 byte to 16 KiB");
    }
    let key = hex::decode(seal_key)
        .ok()
        .and_then(|b| <X25519 as Kem>::PublicKey::from_bytes(&b).ok());
    let Some(key) = key else {
        return refuse(Code::BadKey, "a seal key is 64 hex characters");
    };
    let (enc, sealed) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519>(
        &OpModeS::Base,
        &key,
        INFO,
        plaintext,
        aad,
    )
    .map_err(|_| Refusal::new(Code::BadKey, "can't seal to this key"))?;
    let mut out = enc.to_bytes().to_vec();
    out.extend(sealed);
    Ok(URL_SAFE_NO_PAD.encode(out))
}

fn decode(sealed: &str) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(sealed).ok()?;
    (ENC + TAG + 1..=ENC + TAG + MAX_SECRET)
        .contains(&bytes.len())
        .then_some(bytes)
}

pub(crate) fn public(private: &[u8; 32]) -> Vec<u8> {
    X25519::sk_to_pk(&private_key(private)).to_bytes().to_vec()
}

fn private_key(bytes: &[u8; 32]) -> <X25519 as Kem>::PrivateKey {
    <X25519 as Kem>::PrivateKey::from_bytes(bytes).expect("any 32 bytes are an X25519 key")
}

impl SealedSecret {
    pub(crate) fn from_body(server: &str, body: &Map<String, Value>) -> Result<Self> {
        let known = ["name", "version", "steps", "binding", "sealed"];
        let f = Fields::of(body, "secret", &known)?;
        let Some(sealed) = f.get("sealed")?.as_str().and_then(decode) else {
            return f.bad("sealed", "base64url without padding");
        };
        f.object("binding")?;
        Ok(Self {
            name: f.shaped("name", is_name, "a secret's name")?.into(),
            version: f.count("version")?,
            steps: f.full_list("steps", is_step_kind)?,
            binding: f.get("binding")?.clone(),
            hash: json::hash(&body.clone().into())?,
            server: server.into(),
            sealed,
        })
    }

    /// Opens the secret for one step type it names. The text wipes itself.
    /// Ask [`check_again`](crate::Reader::check_again) first: its author may
    /// have been cut off.
    pub fn open(&self, keys: &RunnerKeys, step_kind: &str) -> Result<Zeroizing<String>> {
        if !self.steps.iter().any(|s| s == step_kind) {
            let detail = format!("{} is not for this step", self.name);
            return refuse(Code::SecretNotForStep, detail);
        }
        let cannot = || Refusal::new(Code::CannotUnseal, format!("{} doesn't open", self.name));
        let aad = aad(
            &self.server,
            &self.name,
            self.version,
            &self.steps,
            &self.binding,
        )?;
        let (enc, sealed) = self.sealed.split_at_checked(ENC).ok_or_else(cannot)?;
        let enc = <X25519 as Kem>::EncappedKey::from_bytes(enc).map_err(|_| cannot())?;
        let plain = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519>(
            &OpModeR::Base,
            &private_key(&keys.seal.0),
            &enc,
            INFO,
            sealed,
            &aad,
        )
        .map_err(|_| cannot())?;
        String::from_utf8(plain).map(Zeroizing::new).map_err(|e| {
            drop(Zeroizing::new(e.into_bytes()));
            cannot()
        })
    }
}
