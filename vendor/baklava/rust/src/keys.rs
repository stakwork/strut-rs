//! Section 3: Ed25519, P-256 and secp256k1 keys, one form for each.

use ed25519_dalek::Signer as _;
use k256::ecdsa as k1;
use p256::ecdsa as r1;
use p256::ecdsa::signature::Verifier as _;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::error::{Code, Result, printable, refuse};
use crate::json::Fields;
use crate::signed::Message;
use crate::signer::Sig;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Alg {
    Ed25519,
    /// ECDSA over the SHA-256, as `r` then `s`, with the lower `s`.
    P256,
    /// The same on the other curve.
    Secp256k1,
}

impl Alg {
    /// Every row of the table this crate has.
    pub const ALL: &'static [Alg] = &[Alg::Ed25519, Alg::P256, Alg::Secp256k1];

    pub fn as_str(self) -> &'static str {
        match self {
            Alg::Ed25519 => "ed25519",
            Alg::P256 => "p256",
            Alg::Secp256k1 => "secp256k1",
        }
    }
}

/// 2^252 + 27742317777372353535851937790883648493, the highest byte first.
const ED25519_ORDER: [u8; 32] = [
    0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x14, 0xde, 0xf9, 0xde, 0xa2, 0xf7, 0x9c,
    0xd6, 0x58, 0x12, 0x63, 0x1a, 0x5c, 0xf5, 0xd3, 0xed,
];

/// A public key that is on its curve, in its one form.
#[derive(Clone)]
pub struct PublicKey {
    hex: String,
    point: Point,
}

#[derive(Clone)]
enum Point {
    Ed25519(ed25519_dalek::VerifyingKey),
    P256(r1::VerifyingKey),
    Secp256k1(k1::VerifyingKey),
}

impl PublicKey {
    /// Reads `{ "alg", "key" }`. An `alg` that is not in `algs` is
    /// `unknown_alg`, whatever its key looks like.
    pub(crate) fn read(value: &Value, algs: &[Alg]) -> Result<Self> {
        let f = Fields::new(value, "key", &["alg", "key"])?;
        let name = f.name("alg")?;
        let Some(alg) = algs.iter().find(|a| a.as_str() == name) else {
            let detail = format!("keys of kind {} are not taken here", printable(&name));
            return refuse(Code::UnknownAlg, detail);
        };
        Self::from_hex(*alg, f.text("key")?)
    }

    pub fn to_value(&self) -> Value {
        json!({ "alg": self.alg().as_str(), "key": self.hex })
    }

    /// 32 bytes for Ed25519, a compressed point of 33 for the other two.
    pub fn from_hex(alg: Alg, text: &str) -> Result<Self> {
        let key = unhex(text).and_then(|bytes| {
            let point = Point::read(alg, &bytes)?;
            // The libraries take more than one spelling: a coordinate past the
            // field's end, SEC 1's compact and uncompressed forms.
            (point.bytes() == bytes).then(|| Self {
                hex: text.into(),
                point,
            })
        });
        match key {
            Some(key) => Ok(key),
            None => refuse(
                Code::Malformed,
                format!("not a key of kind {}", alg.as_str()),
            ),
        }
    }

    pub fn alg(&self) -> Alg {
        match self.point {
            Point::Ed25519(_) => Alg::Ed25519,
            Point::P256(_) => Alg::P256,
            Point::Secp256k1(_) => Alg::Secp256k1,
        }
    }

    /// The `key` text, which is also what a signature's `by` holds.
    pub fn hex(&self) -> &str {
        &self.hex
    }

    /// Whether this key made the 64 bytes of `sig` over `message`, in the one
    /// form a signature may have.
    pub fn verifies(&self, message: &[u8], sig: &[u8]) -> bool {
        match &self.point {
            // Strict: no small-order points, and the equation as it stands,
            // not multiplied by 8. The library checks `S` too, unless another
            // crate in the build turns that off (`legacy_compatibility`).
            Point::Ed25519(key) => ed25519_dalek::Signature::from_slice(sig).is_ok_and(|sig| {
                sig.s_bytes().iter().rev().lt(&ED25519_ORDER)
                    && key.verify_strict(message, &sig).is_ok()
            }),
            Point::P256(key) => r1::Signature::from_slice(sig)
                .is_ok_and(|sig| sig.normalize_s() == sig && key.verify(message, &sig).is_ok()),
            Point::Secp256k1(key) => k1::Signature::from_slice(sig)
                .is_ok_and(|sig| sig.normalize_s() == sig && key.verify(message, &sig).is_ok()),
        }
    }
}

impl Point {
    fn read(alg: Alg, bytes: &[u8]) -> Option<Self> {
        Some(match alg {
            Alg::Ed25519 => {
                let bytes = bytes.try_into().ok()?;
                let key = ed25519_dalek::VerifyingKey::from_bytes(bytes).ok()?;
                if key.is_weak() {
                    return None;
                }
                Point::Ed25519(key)
            }
            Alg::P256 => Point::P256(r1::VerifyingKey::from_sec1_bytes(bytes).ok()?),
            Alg::Secp256k1 => Point::Secp256k1(k1::VerifyingKey::from_sec1_bytes(bytes).ok()?),
        })
    }

    /// The one form section 3 gives, worked out from the point itself.
    fn bytes(&self) -> Vec<u8> {
        match self {
            // `to_bytes` would give back whatever bytes it was read from.
            Point::Ed25519(key) => key.to_edwards().compress().to_bytes().to_vec(),
            Point::P256(key) => key.to_sec1_point(true).as_bytes().to_vec(),
            Point::Secp256k1(key) => key.to_sec1_point(true).as_bytes().to_vec(),
        }
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.alg() == other.alg() && self.hex == other.hex
    }
}

impl Eq for PublicKey {}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.alg().as_str(), self.hex)
    }
}

/// The lower of the two `s` a curve's signature can have. It needs no key: a
/// signer whose hardware gives the upper one is put right here.
pub(crate) fn lower_s(alg: Alg, sig: &[u8]) -> Option<Vec<u8>> {
    Some(match alg {
        Alg::Ed25519 => sig.to_vec(),
        Alg::P256 => {
            let sig = r1::Signature::from_slice(sig).ok()?;
            sig.normalize_s().to_bytes().to_vec()
        }
        Alg::Secp256k1 => {
            let sig = k1::Signature::from_slice(sig).ok()?;
            sig.normalize_s().to_bytes().to_vec()
        }
    })
}

/// A private key held in memory. It prints as `[key]` and wipes itself. Where
/// a chip holds the key, use [`Sig::from_outside`] instead.
#[derive(Clone)]
pub struct SecretKey {
    /// The form section 3 gives: a seed, or a scalar.
    bytes: Zeroizing<[u8; 32]>,
    half: Half,
}

// Each wipes itself when it is dropped.
#[derive(Clone)]
enum Half {
    Ed25519(ed25519_dalek::SigningKey),
    P256(r1::SigningKey),
    Secp256k1(k1::SigningKey),
}

impl SecretKey {
    /// A seed for Ed25519, a scalar below the group order for the others. The
    /// bytes must come from good randomness: this crate has none.
    pub fn from_bytes(alg: Alg, bytes: &[u8; 32]) -> Result<Self> {
        let half = match alg {
            Alg::Ed25519 => Some(Half::Ed25519(ed25519_dalek::SigningKey::from_bytes(bytes))),
            Alg::P256 => r1::SigningKey::from_slice(bytes).ok().map(Half::P256),
            Alg::Secp256k1 => k1::SigningKey::from_slice(bytes).ok().map(Half::Secp256k1),
        };
        match half {
            Some(half) => Ok(Self {
                bytes: Zeroizing::new(*bytes),
                half,
            }),
            None => refuse(Code::Malformed, "not a private key"),
        }
    }

    pub(crate) fn from_hex(alg: Alg, text: &str) -> Result<Self> {
        let mut bytes = Zeroizing::new([0; 32]);
        if !is_hex(text) || hex::decode_to_slice(text, &mut *bytes).is_err() {
            let detail = "a private key is 64 lowercase hex characters";
            return refuse(Code::Malformed, detail);
        }
        Self::from_bytes(alg, &bytes)
    }

    /// The private half itself, for whoever has to keep it.
    pub fn expose_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(*self.bytes))
    }

    pub fn public(&self) -> PublicKey {
        let point = match &self.half {
            Half::Ed25519(key) => Point::Ed25519(key.verifying_key()),
            Half::P256(key) => Point::P256(*key.verifying_key()),
            Half::Secp256k1(key) => Point::Secp256k1(*key.verifying_key()),
        };
        PublicKey {
            hex: hex::encode(point.bytes()),
            point,
        }
    }

    /// The same message always gives the same signature.
    pub fn sign(&self, message: &Message) -> Sig {
        let bytes = message.bytes();
        let sig = match &self.half {
            Half::Ed25519(key) => key.sign(bytes).to_bytes().to_vec(),
            Half::P256(key) => {
                let sig: r1::Signature = key.sign(bytes);
                sig.normalize_s().to_bytes().to_vec()
            }
            Half::Secp256k1(key) => {
                let sig: k1::Signature = key.sign(bytes);
                sig.normalize_s().to_bytes().to_vec()
            }
        };
        Sig::made(&self.public(), &sig)
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[key]")
    }
}

/// Lowercase, two characters a byte, and not empty.
pub(crate) fn is_hex(s: &str) -> bool {
    !s.is_empty()
        && s.len().is_multiple_of(2)
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    is_hex(s).then(|| hex::decode(s).ok()).flatten()
}
