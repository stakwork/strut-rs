//! Section 4: who must sign, and the list of signatures.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::error::{Code, Result, refuse};
use crate::json::Fields;
use crate::keys::{Alg, PublicKey, is_hex, lower_s, unhex};
use crate::signed::Message;

pub const MAX_MEMBERS: usize = 16;
pub const MAX_KEYS: usize = 32;

/// A key, or a group of which some number must sign. It always keeps the
/// limits of section 4.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signer(Node);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Node {
    Key(PublicKey),
    Group { need: usize, of: Vec<Node> },
}

impl From<PublicKey> for Signer {
    fn from(key: PublicKey) -> Self {
        Signer(Node::Key(key))
    }
}

impl Signer {
    /// `need` of these must sign. A member may be a group of keys itself.
    pub fn group(need: usize, of: impl IntoIterator<Item = Signer>) -> Result<Self> {
        let of = of.into_iter().map(|s| s.0).collect();
        Self::checked(Node::Group { need, of })
    }

    pub(crate) fn read(value: &Value, algs: &[Alg]) -> Result<Self> {
        Self::checked(Node::read(value, algs)?)
    }

    fn checked(node: Node) -> Result<Self> {
        node.check_groups(0)?;
        let mut keys = Vec::new();
        node.keys(&mut keys);
        if keys.len() > MAX_KEYS {
            return refuse(Code::Malformed, "a signer has at most 32 keys");
        }
        // By their text alone: two kinds of key may share one.
        let texts: BTreeSet<_> = keys.iter().map(|k| k.hex()).collect();
        if texts.len() != keys.len() {
            return refuse(Code::Malformed, "a signer names a key twice");
        }
        Ok(Signer(node))
    }

    pub fn to_value(&self) -> Value {
        self.0.to_value()
    }

    /// The key, if this is a single one and not a group.
    pub fn single(&self) -> Option<&PublicKey> {
        match &self.0 {
            Node::Key(key) => Some(key),
            Node::Group { .. } => None,
        }
    }

    /// Every key in it, groups inside too.
    pub fn keys(&self) -> Vec<&PublicKey> {
        let mut out = Vec::new();
        self.0.keys(&mut out);
        out
    }

    /// By its text, whatever its `alg`.
    pub(crate) fn names(&self, key: &PublicKey) -> bool {
        self.keys().iter().any(|k| k.hex() == key.hex())
    }

    /// Whether `sigs` are all good, all by keys in here, and enough. Gives the
    /// keys that signed.
    pub fn check(&self, message: &Message, sigs: &Sigs) -> Result<Vec<PublicKey>> {
        let by = check_each(&[self], message, sigs)?;
        self.check_enough(sigs)?;
        Ok(by)
    }

    /// Only whether they are enough. [`check_each`] comes first.
    pub(crate) fn check_enough(&self, sigs: &Sigs) -> Result<()> {
        if self.0.satisfied(sigs) {
            return Ok(());
        }
        refuse(Code::NotEnough, "more signatures are needed")
    }
}

/// Whether every signature is good, by a key in at least one of `signers`.
/// Where several name that key, it must be good for each.
pub(crate) fn check_each(
    signers: &[&Signer],
    message: &Message,
    sigs: &Sigs,
) -> Result<Vec<PublicKey>> {
    let keys: Vec<_> = signers.iter().flat_map(|s| s.keys()).collect();
    let mut by = Vec::new();
    for sig in &sigs.0 {
        let mut named = keys.iter().filter(|k| k.hex() == sig.by).peekable();
        let Some(key) = named.peek().copied().copied() else {
            return refuse(Code::BadSignature, "signed by a key that has no say here");
        };
        let good = |k: &&PublicKey| k.verifies(message.bytes(), &sig.sig);
        if !named.all(good) {
            return refuse(Code::BadSignature, "a signature is not good");
        }
        by.push(key.clone());
    }
    Ok(by)
}

impl Node {
    fn read(value: &Value, algs: &[Alg]) -> Result<Self> {
        if value.get("need").is_none() {
            return PublicKey::read(value, algs).map(Node::Key);
        }
        let f = Fields::new(value, "group", &["need", "of"])?;
        let need = usize::try_from(f.whole("need")?).unwrap_or(usize::MAX);
        // JSON nests at most 16 deep, so this ends. Two is checked after.
        let of = f.list("of")?.iter().map(|m| Node::read(m, algs));
        Ok(Node::Group {
            need,
            of: of.collect::<Result<_>>()?,
        })
    }

    fn to_value(&self) -> Value {
        match self {
            Node::Key(key) => key.to_value(),
            Node::Group { need, of } => {
                let of: Vec<_> = of.iter().map(Node::to_value).collect();
                json!({ "need": need, "of": of })
            }
        }
    }

    fn check_groups(&self, above: usize) -> Result<()> {
        let Node::Group { need, of } = self else {
            return Ok(());
        };
        if above >= 2 {
            return refuse(Code::Malformed, "groups go two deep");
        }
        if !(1..=MAX_MEMBERS).contains(&of.len()) {
            return refuse(Code::Malformed, "a group has 1 to 16 members");
        }
        if !(1..=of.len()).contains(need) {
            return refuse(Code::Malformed, "need is from 1 to the number of members");
        }
        of.iter().try_for_each(|m| m.check_groups(above + 1))
    }

    fn keys<'a>(&'a self, out: &mut Vec<&'a PublicKey>) {
        match self {
            Node::Key(key) => out.push(key),
            Node::Group { of, .. } => of.iter().for_each(|m| m.keys(out)),
        }
    }

    fn satisfied(&self, sigs: &Sigs) -> bool {
        match self {
            Node::Key(key) => sigs.0.iter().any(|s| s.by == key.hex()),
            Node::Group { need, of } => of.iter().filter(|m| m.satisfied(sigs)).count() >= *need,
        }
    }
}

/// One signature, and the key it is by.
#[derive(Clone, PartialEq, Eq)]
pub struct Sig {
    by: String,
    sig: Vec<u8>,
}

impl Sig {
    pub(crate) fn made(by: &PublicKey, sig: &[u8]) -> Self {
        Self {
            by: by.hex().into(),
            sig: sig.into(),
        }
    }

    /// Takes in a signature made where this crate cannot see the key: a
    /// phone's chip, a security key, another program.
    ///
    /// `raw` is the 64 bytes of section 3, not DER. If `s` is in the upper
    /// half it is replaced by the lower one. One that is not good for
    /// `message` is refused.
    pub fn from_outside(by: &PublicKey, message: &Message, raw: &[u8]) -> Result<Self> {
        match lower_s(by.alg(), raw) {
            Some(sig) if by.verifies(message.bytes(), &sig) => Ok(Self::made(by, &sig)),
            _ => refuse(Code::BadSignature, "the signature is not good"),
        }
    }

    /// The public key, in hex.
    pub fn by(&self) -> &str {
        &self.by
    }

    pub fn bytes(&self) -> &[u8] {
        &self.sig
    }
}

impl std::fmt::Debug for Sig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sig by {}", self.by)
    }
}

/// The list of section 4: sorted by key, no key twice.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sigs(Vec<Sig>);

impl Sigs {
    pub(crate) fn read(value: &Value) -> Result<Self> {
        let Value::Array(items) = value else {
            return refuse(Code::Malformed, "sigs must be a list");
        };
        let mut out: Vec<Sig> = Vec::new();
        for item in items {
            let f = Fields::new(item, "signature", &["by", "sig"])?;
            let by = f.text("by")?;
            let (true, Some(sig)) = (is_hex(by), unhex(f.text("sig")?)) else {
                return refuse(Code::Malformed, "by and sig are lowercase hex");
            };
            if out.last().is_some_and(|last| last.by.as_str() >= by) {
                let detail = "sigs are sorted by key, each once";
                return refuse(Code::Malformed, detail);
            }
            out.push(Sig { by: by.into(), sig });
        }
        Ok(Self(out))
    }

    pub fn to_value(&self) -> Value {
        let one = |s: &Sig| json!({ "by": s.by, "sig": hex::encode(&s.sig) });
        Value::Array(self.0.iter().map(one).collect())
    }

    pub fn iter(&self) -> impl Iterator<Item = &Sig> {
        self.0.iter()
    }

    pub(crate) fn add(&mut self, sig: Sig) {
        match self.0.binary_search_by(|s| s.by.cmp(&sig.by)) {
            Ok(i) => self.0[i] = sig,
            Err(i) => self.0.insert(i, sig),
        }
    }
}
