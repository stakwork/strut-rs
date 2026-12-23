//! Section 8: a grant with its last key's private half.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::error::{Code, Refusal, Result, refuse};
use crate::grant::{Grant, Layer, Proof};
use crate::json::{self, Fields, MAX_BYTES};
use crate::keys::{Alg, SecretKey};

pub const PREFIX: &str = "bklv1_";

/// Whoever has it can use it until it ends, so it is a secret as a whole.
#[derive(Clone)]
pub struct Token {
    grant: Grant,
    secret: SecretKey,
}

impl Token {
    /// `secret` must be the last holder's key, and that layer a carried one.
    pub fn new(grant: Grant, secret: SecretKey) -> Result<Self> {
        grant.check_signs_nothing(&secret.public())?;
        Self::with(grant, secret)
    }

    fn with(grant: Grant, secret: SecretKey) -> Result<Self> {
        let last = grant.last();
        if last.proof != Proof::Carry {
            return refuse(Code::WrongProof, "this grant's holder signs each action");
        }
        if last.holder.single() != Some(&secret.public()) {
            let detail = "the secret is not the last holder's key";
            return refuse(Code::BadSignature, detail);
        }
        Ok(Self { grant, secret })
    }

    /// Reads one, and refuses every spelling but one. The secret is wiped from
    /// memory after, unless the text is not even JSON as it must be. Its signatures and times
    /// are checked by [`Verifier::token`](crate::Verifier::token).
    pub fn parse(text: &str, algs: &[Alg]) -> Result<Self> {
        let bad = |why: &str| Refusal::new(Code::Malformed, why);
        let Some(coded) = text.strip_prefix(PREFIX) else {
            return Err(bad("a token starts with bklv1_"));
        };
        if coded.len() > MAX_BYTES.div_ceil(3) * 4 {
            return Err(bad("over 64 KiB in all"));
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(coded.len()));
        URL_SAFE_NO_PAD
            .decode_vec(coded, &mut bytes)
            .map_err(|_| bad("not base64url without padding"))?;
        let mut again = Zeroizing::new(String::with_capacity(coded.len() + 4));
        URL_SAFE_NO_PAD.encode_string(&*bytes, &mut again);
        if *again != coded {
            return Err(bad("not in the one spelling a token has"));
        }

        let mut value = json::parse(&bytes)?;
        // Out of the tree first, so that it is wiped whatever comes next.
        let secret = match value.get_mut("secret").map(Value::take) {
            Some(Value::String(s)) => Zeroizing::new(s),
            _ => return Err(bad("token.secret must be text")),
        };
        let f = Fields::new(&value, "token", &["grant", "secret"])?;
        let grant = Grant::read(f.get("grant")?, algs)?;
        let Some(key) = grant.last().holder.single() else {
            return refuse(Code::WrongProof, "a group cannot carry a key");
        };
        let secret = SecretKey::from_hex(key.alg(), &secret)?;
        Self::with(grant, secret)
    }

    pub fn to_text(&self) -> Result<Zeroizing<String>> {
        // The secret goes in last, by hand, so that no copy of it stays behind.
        let empty = json::write(&json!({ "grant": self.grant.to_value(), "secret": "" }))?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(empty.len() + 64));
        bytes.extend(&empty[..empty.len() - 2]);
        bytes.extend(self.secret.expose_hex().as_bytes());
        bytes.extend(b"\"}");
        if bytes.len() > MAX_BYTES {
            return refuse(Code::Malformed, "over 64 KiB in all");
        }

        let mut text = Zeroizing::new(String::with_capacity(bytes.len() / 3 * 4 + 16));
        text.push_str(PREFIX);
        URL_SAFE_NO_PAD.encode_string(&*bytes, &mut text);
        Ok(text)
    }

    pub fn grant(&self) -> &Grant {
        &self.grant
    }

    /// A smaller one to hand on, for a fresh key. What it holds is the new
    /// secret, so the layer added here cannot be taken off again.
    pub fn pass_on(&self, layer: Layer, secret: SecretKey) -> Result<Self> {
        let mut grant = self.grant.pass_on(layer)?;
        let sig = self.secret.sign(grant.message());
        grant.add(sig);
        Self::new(grant, secret)
    }
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[token under {}]", self.grant.id())
    }
}
