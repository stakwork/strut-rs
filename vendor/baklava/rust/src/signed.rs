//! Section 5: the exact bytes a signature covers, and what carries them.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::json::{self, Fields, Id};
use crate::keys::Alg;
use crate::signer::{Sig, Sigs};

/// What a signature is for. It is part of what is signed, so one kind is never
/// good for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Layer,
    Action,
    Root,
    Revoke,
    Revoked,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Layer => "layer",
            Kind::Action => "action",
            Kind::Root => "root",
            Kind::Revoke => "revoke",
            Kind::Revoked => "revoked",
        }
    }
}

/// The exact bytes to sign.
///
/// Ed25519 signs [`bytes`](Self::bytes). P-256 and secp256k1 sign their
/// SHA-256: give a chip the bytes if it hashes by itself, else
/// [`digest`](Self::digest).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message(Vec<u8>);

impl Message {
    pub(crate) fn new(kind: Kind, content: &Value) -> Result<Self> {
        let mut out = format!("baklava/v1/{}\n", kind.as_str()).into_bytes();
        out.extend(json::write(content)?);
        Ok(Self(out))
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(&self.0).into()
    }

    /// The id of the thing signed. Who signed it is not part of it.
    pub fn id(&self) -> Id {
        json::Hex(self.digest())
    }
}

/// What can be signed by itself: an [`Action`](crate::Action), a
/// [`Trust`](crate::Trust) record, a [`Revoke`](crate::Revoke) or a
/// [`RevokedList`](crate::RevokedList). A layer needs its grant.
pub trait Content: Sized + sealed::Content {}

pub(crate) mod sealed {
    use super::*;

    pub trait Content: Sized {
        const KIND: Kind;
        const AT: &'static str;
        /// Without `v`, which all have, and `sigs`, which are not signed.
        const FIELDS: &'static [&'static str];

        fn read(f: &Fields, algs: &[Alg]) -> Result<Self>;
        /// Every one of `FIELDS`.
        fn fields(&self) -> Map<String, Value>;
    }
}

/// `content` with `"v": 1`.
pub(crate) fn to_map<T: sealed::Content>(content: &T) -> Map<String, Value> {
    let mut map = content.fields();
    map.insert("v".into(), 1.into());
    map
}

/// Reads one with `also` beside its own fields, and no other.
pub(crate) fn read<T: sealed::Content>(value: &Value, also: &[&str], algs: &[Alg]) -> Result<T> {
    let names = [&["v"], also, T::FIELDS].concat();
    T::read(&Fields::versioned(value, T::AT, &names)?, algs)
}

/// Something to sign, with the signatures it has so far.
///
/// The signed bytes are written from the very content the caller gets, not
/// from the text it came in. So whatever this crate might misread or leave out
/// makes the signature fail, instead of passing unseen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed<T> {
    content: T,
    message: Message,
    sigs: Sigs,
}

impl<T: Content> Signed<T> {
    /// Not signed yet. Refuses what a verifier would refuse to read.
    pub fn new(content: T) -> Result<Self> {
        let value = Value::Object(to_map(&content));
        read::<T>(&value, &[], Alg::ALL)?;
        Self::with(content, Sigs::default())
    }

    fn with(content: T, sigs: Sigs) -> Result<Self> {
        let message = Message::new(T::KIND, &Value::Object(to_map(&content)))?;
        Ok(Self {
            content,
            message,
            sigs,
        })
    }

    /// Reads its shape. Its signatures are checked by a
    /// [`Verifier`](crate::Verifier), or by [`Signer::check`](crate::Signer).
    pub fn read(value: &Value, algs: &[Alg]) -> Result<Self> {
        let content = read(value, &["sigs"], algs)?;
        let sigs = value.get("sigs").unwrap_or(&Value::Null);
        Self::with(content, Sigs::read(sigs)?)
    }

    pub fn parse(bytes: &[u8], algs: &[Alg]) -> Result<Self> {
        Self::read(&json::parse(bytes)?, algs)
    }

    pub fn content(&self) -> &T {
        &self.content
    }

    pub fn message(&self) -> &Message {
        &self.message
    }

    pub fn id(&self) -> Id {
        self.message.id()
    }

    pub fn sigs(&self) -> &Sigs {
        &self.sigs
    }

    /// Puts one more signature in its place in the list. One by the same key
    /// makes way for it.
    pub fn add(&mut self, sig: Sig) {
        self.sigs.add(sig);
    }

    pub fn to_value(&self) -> Value {
        let mut map = to_map(&self.content);
        map.insert("sigs".into(), self.sigs.to_value());
        Value::Object(map)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        json::write(&self.to_value())
    }
}
