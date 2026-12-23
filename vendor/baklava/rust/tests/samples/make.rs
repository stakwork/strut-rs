//! Builds samples, bad ones included, without asking the crate whether they
//! are any good. Only the good ones are then made again with the crate itself.

use std::collections::BTreeMap;

use baklava::{Alg, SecretKey};
use ed25519_dalek::Signer as _;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::common::test_key;

pub const NOW: u64 = 1_798_000_200;
pub const FROM: u64 = 1_798_000_000;
pub const UNTIL: u64 = 1_798_600_000;

/// A test key, by its label.
#[derive(Clone)]
pub struct Key {
    pub label: String,
    pub alg: Alg,
    pub secret: SecretKey,
}

pub fn key(alg: Alg, label: &str) -> Key {
    let (label, secret) = (label.to_string(), test_key(alg, label));
    Key { label, alg, secret }
}

impl Key {
    pub fn public(&self) -> Value {
        self.secret.public().to_value()
    }

    pub fn hex(&self) -> String {
        self.secret.public().hex().into()
    }

    pub fn secret_hex(&self) -> String {
        self.secret.expose_hex().to_string()
    }

    pub fn bytes(&self) -> [u8; 32] {
        hex::decode(self.secret_hex()).unwrap().try_into().unwrap()
    }

    /// Signs any bytes, by the curve's library alone.
    pub fn sign(&self, bytes: &[u8]) -> Vec<u8> {
        match self.alg {
            Alg::Ed25519 => {
                let key = ed25519_dalek::SigningKey::from_bytes(&self.bytes());
                key.sign(bytes).to_bytes().to_vec()
            }
            Alg::P256 => {
                let key = p256::ecdsa::SigningKey::from_slice(&self.bytes()).unwrap();
                let sig: p256::ecdsa::Signature = key.sign(bytes);
                sig.normalize_s().to_bytes().to_vec()
            }
            Alg::Secp256k1 => {
                let key = k256::ecdsa::SigningKey::from_slice(&self.bytes()).unwrap();
                let sig: k256::ecdsa::Signature = key.sign(bytes);
                sig.normalize_s().to_bytes().to_vec()
            }
        }
    }

    pub fn entry(&self, bytes: &[u8]) -> Value {
        json!({ "by": self.hex(), "sig": hex::encode(self.sign(bytes)) })
    }
}

/// Everyone the samples are about.
pub struct People {
    pub laptop: Key,
    pub phone: Key,
    pub bob: Key,
    pub carol: Key,
    pub offline: [Key; 2],
    /// Holds a grant alone, with one key of each kind.
    pub erin: Key,
    pub agent: Key,
    pub tool: Key,
    pub carried: [Key; 3],
    pub stranger: Key,
}

impl People {
    pub fn new() -> Self {
        use Alg::*;
        Self {
            laptop: key(P256, "alice's laptop"),
            phone: key(P256, "alice's phone"),
            bob: key(Ed25519, "bob"),
            carol: key(Secp256k1, "carol"),
            offline: [key(Ed25519, "offline 1"), key(Ed25519, "offline 2")],
            erin: key(Ed25519, "erin"),
            agent: key(P256, "agent"),
            tool: key(Secp256k1, "tool"),
            carried: [
                key(Ed25519, "carried 1"),
                key(P256, "carried 2"),
                key(Secp256k1, "carried 3"),
            ],
            stranger: key(Ed25519, "stranger"),
        }
    }

    pub fn all(&self) -> Vec<&Key> {
        let mut all = vec![&self.laptop, &self.phone, &self.bob, &self.carol];
        all.extend(&self.offline);
        all.extend([&self.erin, &self.agent, &self.tool]);
        all.extend(&self.carried);
        all.push(&self.stranger);
        all
    }

    /// Two of three people, one of them with a phone and a laptop: the same as
    /// in examples/payment.json.
    pub fn team(&self) -> Value {
        let alice = group(1, &[&self.laptop, &self.phone]);
        json!({ "need": 2, "of": [alice, self.bob.public(), self.carol.public()] })
    }

    pub fn trust(&self) -> Value {
        let changes = group(2, &[&self.offline[0], &self.offline[1]]);
        json!({ "v": 1, "org": "acme", "seq": 1, "prev": "", "grants": self.team(), "changes": changes })
    }
}

pub fn group(need: usize, keys: &[&Key]) -> Value {
    let of: Vec<_> = keys.iter().map(|k| k.public()).collect();
    json!({ "need": need, "of": of })
}

// A Map is sorted here, and what the samples hold needs no other care.
pub fn text(v: &Value) -> String {
    v.to_string()
}

pub fn signed_bytes(kind: &str, content: &Value) -> Vec<u8> {
    format!("baklava/v1/{kind}\n{}", text(content)).into_bytes()
}

pub fn id_of(kind: &str, content: &Value) -> String {
    hex::encode(Sha256::digest(signed_bytes(kind, content)))
}

pub fn sigs(bytes: &[u8], who: &[&Key]) -> Value {
    let mut out: Vec<_> = who.iter().map(|k| k.entry(bytes)).collect();
    out.sort_by_key(|e| e["by"].as_str().unwrap().to_string());
    Value::Array(out)
}

/// `content` with its `sigs`.
pub fn signed(kind: &str, content: &Value, who: &[&Key]) -> Value {
    let mut out = content.clone();
    out["sigs"] = sigs(&signed_bytes(kind, content), who);
    out
}

pub fn edit(mut v: Value, change: impl FnOnce(&mut Value)) -> Value {
    change(&mut v);
    v
}

pub fn without(v: &Value, field: &str) -> Value {
    edit(v.clone(), |v| {
        v.as_object_mut().unwrap().remove(field).unwrap();
    })
}

pub fn nonce(n: u8) -> String {
    format!("{n:02x}").repeat(16)
}

/// A layer that says nothing unusual.
pub fn layer(n: u8, holder: Value, pass: u8) -> Value {
    json!({ "nonce": nonce(n), "from": FROM, "until": UNTIL, "holder": holder, "proof": "sign",
            "pass": pass, "terms": { "sats": 500_000 } })
}

pub fn layer_content(grant: &Value, prev: &str, layer: &Value) -> Value {
    json!({ "v": grant["v"], "org": grant["org"], "app": grant["app"], "prev": prev, "layer": layer })
}

pub fn head() -> Value {
    json!({ "v": 1, "org": "acme", "app": "demo", "layers": [] })
}

/// The id of a grant's last layer, worked out from the first up.
pub fn top(grant: &Value) -> String {
    let mut prev = String::new();
    for l in grant["layers"].as_array().unwrap() {
        prev = id_of("layer", &layer_content(grant, &prev, &without(l, "sigs")));
    }
    prev
}

/// `grant` with one more layer, signed.
pub fn stack(grant: &Value, layer: &Value, who: &[&Key]) -> Value {
    let content = layer_content(grant, &top(grant), layer);
    let layer = edit(layer.clone(), |l| {
        l["sigs"] = sigs(&signed_bytes("layer", &content), who);
    });
    edit(grant.clone(), |g| {
        g["layers"].as_array_mut().unwrap().push(layer);
    })
}

/// An action that says nothing unusual, under `grant`.
pub fn pay(grant: &Value, n: u8) -> Value {
    json!({ "v": 1, "grant": top(grant), "at": "node-1", "type": "pay", "id": nonce(n),
            "from": FROM + 100, "until": FROM + 3_700, "body": { "sats": 1_000, "to": "the shop" } })
}

pub fn send(action: &Value, grant: &Value) -> Value {
    json!({ "action": action, "grant": grant })
}

pub fn token_text(json: &str) -> String {
    use base64::Engine as _;
    let coded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json);
    format!("bklv1_{coded}")
}

pub fn token(grant: &Value, secret: &str) -> String {
    token_text(&text(&json!({ "grant": grant, "secret": secret })))
}

// ─── the samples themselves ───────────────────────────────────────────

/// What the verifier has beside `setup.json`, for one sample.
#[derive(Clone, Default)]
pub struct Given(Map<String, Value>);

pub fn given(name: &str, value: impl Into<Value>) -> Given {
    Given::default().and(name, value)
}

impl Given {
    pub fn and(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.0.insert(name.into(), value.into());
        self
    }
}

pub enum Sent {
    Text(String),
    Bytes(Vec<u8>),
}

impl From<&Value> for Sent {
    fn from(v: &Value) -> Self {
        Sent::Text(text(v))
    }
}

impl From<Value> for Sent {
    fn from(v: Value) -> Self {
        Sent::Text(text(&v))
    }
}

impl From<String> for Sent {
    fn from(s: String) -> Self {
        Sent::Text(s)
    }
}

impl From<&str> for Sent {
    fn from(s: &str) -> Self {
        Sent::Text(s.into())
    }
}

impl From<Vec<u8>> for Sent {
    fn from(b: Vec<u8>) -> Self {
        String::from_utf8(b).map_or_else(|e| Sent::Bytes(e.into_bytes()), Sent::Text)
    }
}

#[derive(Default)]
pub struct Samples {
    pub files: BTreeMap<&'static str, Vec<Value>>,
    file: &'static str,
}

impl Samples {
    pub fn file(&mut self, name: &'static str) {
        self.file = name;
        self.files.entry(name).or_default();
    }

    /// `rule` is one of rules.rs, `expect` is `ok`, a code, or `app_says_no`.
    pub fn add(
        &mut self,
        rule: &str,
        name: &str,
        check: &str,
        sent: impl Into<Sent>,
        expect: &str,
    ) {
        self.with(rule, name, check, Given::default(), sent, expect);
    }

    pub fn with(
        &mut self,
        rule: &str,
        name: &str,
        check: &str,
        given: Given,
        sent: impl Into<Sent>,
        expect: &str,
    ) {
        let mut out = json!({ "name": name, "rule": rule, "check": check, "expect": expect });
        match sent.into() {
            Sent::Text(s) => out["sent"] = s.into(),
            Sent::Bytes(b) => out["sent_hex"] = hex::encode(b).into(),
        }
        if !given.0.is_empty() {
            out["given"] = Value::Object(given.0);
        }
        self.files.get_mut(self.file).expect("a file").push(out);
    }
}
