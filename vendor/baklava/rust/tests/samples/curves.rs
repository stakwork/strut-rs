//! Keys and signatures in every form but the right one. No key here is hidden:
//! all are made from public text.

use baklava::{Alg, PublicKey, SecretKey};
use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};

use crate::make::{Key, key};

const P256_P: &str = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
const P256_N: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const K1_P: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
const K1_N: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
/// 2^255 - 19 and the group order, little end first, as Ed25519 writes them.
const ED_P: &str = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f";
const ED_L: &str = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";

fn bytes(hex_text: &str) -> [u8; 32] {
    hex::decode(hex_text).unwrap().try_into().unwrap()
}

fn turned(mut b: [u8; 32]) -> [u8; 32] {
    b.reverse();
    b
}

/// The sum of two numbers, big end first. It must fit.
fn add(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let (mut out, mut over) = ([0; 32], 0);
    for i in (0..32).rev() {
        let sum = u16::from(a[i]) + u16::from(b[i]) + over;
        (out[i], over) = (sum as u8, sum >> 8);
    }
    assert_eq!(over, 0);
    out
}

fn small(n: u8) -> [u8; 32] {
    let mut out = [0; 32];
    out[31] = n;
    out
}

/// A key's other forms in SEC 1.
pub fn sec1(k: &Key, form: &str) -> Vec<u8> {
    let secret = k.bytes();
    let whole = match k.alg {
        Alg::P256 => {
            let key = p256::ecdsa::SigningKey::from_slice(&secret).unwrap();
            key.verifying_key().to_sec1_point(false).as_bytes().to_vec()
        }
        Alg::Secp256k1 => {
            let key = k256::ecdsa::SigningKey::from_slice(&secret).unwrap();
            key.verifying_key().to_sec1_point(false).as_bytes().to_vec()
        }
        Alg::Ed25519 => panic!("not a SEC 1 key"),
    };
    match form {
        "uncompressed" => whole,
        "hybrid" => [&[6 + (whole[64] & 1)], &whole[1..]].concat(),
        "compact" => [&[5], &whole[1..33]].concat(),
        _ => panic!("no such form"),
    }
}

fn is_key(alg: Alg, text: &str) -> bool {
    PublicKey::from_hex(alg, text).is_ok()
}

/// Bytes of the right length that are no point of the curve.
pub fn off_curve(alg: Alg) -> String {
    let try_one = |i: u8| {
        let x = hex::encode(Sha256::digest([b"no point ", &[i][..]].concat()));
        match alg {
            Alg::Ed25519 => {
                let read = CompressedEdwardsY(bytes(&x)).decompress();
                read.is_none().then_some(x)
            }
            _ => Some(format!("02{x}")).filter(|x| !is_key(alg, x)),
        }
    };
    (0..=255).find_map(try_one).expect("half of all are")
}

/// A real key, but for its coordinate, which has the field's size added. A
/// reader that takes it modulo the field sees the real one.
pub fn past_field(alg: Alg) -> String {
    let one = |n: u8| match alg {
        Alg::Ed25519 => {
            // y, little end first, of a point that is not of small order.
            let point = CompressedEdwardsY(turned(small(n))).decompress()?;
            let past = turned(add(turned(bytes(ED_P)), small(n)));
            (!point.is_small_order()).then(|| hex::encode(past))
        }
        _ => {
            let p = if alg == Alg::P256 { P256_P } else { K1_P };
            let real = format!("02{}", hex::encode(small(n)));
            is_key(alg, &real).then(|| format!("02{}", hex::encode(add(bytes(p), small(n)))))
        }
    };
    (1..=18).find_map(one).expect("half of all are points")
}

/// Points that the group order's 8 takes to nothing. The first is nothing
/// itself.
pub fn small_order() -> Vec<(&'static str, String)> {
    let names = ["1", "8", "4", "8, another", "2"];
    let one = |(i, name)| {
        let point: EdwardsPoint = EIGHT_TORSION[i];
        (name, hex::encode(point.compress().to_bytes()))
    };
    names.into_iter().enumerate().map(one).collect()
}

/// `R = sB` and `s`. With a key that is nothing, `sB = R + kA` holds for every
/// message.
pub fn forged_for_neutral() -> Vec<u8> {
    let s = Scalar::from(7_u64);
    let r = ED25519_BASEPOINT_POINT * s;
    [r.compress().to_bytes(), s.to_bytes()].concat()
}

/// RFC 8032's secret scalar.
fn ed_scalar(seed: &[u8; 32]) -> Scalar {
    let mut a: [u8; 32] = Sha512::digest(seed)[..32].try_into().unwrap();
    a[0] &= 248;
    a[31] = (a[31] & 127) | 64;
    Scalar::from_bytes_mod_order(a)
}

fn challenge(r: &[u8; 32], a: &[u8; 32], message: &[u8]) -> Scalar {
    let hash = Sha512::digest([r, &a[..], message].concat());
    Scalar::from_bytes_mod_order_wide(&hash.into())
}

/// Made with 0 for the number that must be random: `R` is nothing. The
/// equation holds.
pub fn small_r(seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
    let a = ed_scalar(seed);
    let public = (ED25519_BASEPOINT_POINT * a).compress().to_bytes();
    let r = EIGHT_TORSION[0].compress().to_bytes();
    let s = challenge(&r, &public, message) * a;
    [r, s.to_bytes()].concat()
}

/// A key with a point of order 8 added, and how its holder signs so that the
/// two sides differ by a point of small order. RFC 8032 lets a verifier
/// multiply by 8, which hides that, or not.
pub fn mixed_key(seed: &[u8; 32]) -> (String, impl Fn(&[u8]) -> Vec<u8> + use<>) {
    let a = ed_scalar(seed);
    let point = ED25519_BASEPOINT_POINT * a + EIGHT_TORSION[1];
    assert!(!point.is_small_order());
    let public = point.compress().to_bytes();
    let sign = move |message: &[u8]| {
        let one = |n: u64| {
            let r = Scalar::from(n);
            let big_r = (ED25519_BASEPOINT_POINT * r).compress().to_bytes();
            let k = challenge(&big_r, &public, message);
            let s = r + k * a;
            let (left, right) = (
                ED25519_BASEPOINT_POINT * s,
                CompressedEdwardsY(big_r).decompress()? + point * k,
            );
            assert_eq!(left.mul_by_cofactor(), right.mul_by_cofactor());
            (left != right).then(|| [big_r, s.to_bytes()].concat())
        };
        (1..100).find_map(one).expect("seven of eight are")
    };
    (hex::encode(public), sign)
}

/// `S` with the group order added: the same number, for who does not look.
pub fn plus_order(sig: &[u8]) -> Vec<u8> {
    let s = turned(sig[32..].try_into().unwrap());
    let past = turned(add(s, turned(bytes(ED_L))));
    [&sig[..32], &past].concat()
}

/// The other of the two signatures ECDSA has for a message.
pub fn other_s(alg: Alg, sig: &[u8]) -> Vec<u8> {
    match alg {
        Alg::P256 => {
            let (r, s) = p256::ecdsa::Signature::from_slice(sig)
                .unwrap()
                .split_scalars();
            let other = p256::ecdsa::Signature::from_scalars(r.to_bytes(), (-*s).to_bytes());
            other.unwrap().to_bytes().to_vec()
        }
        _ => {
            let (r, s) = k256::ecdsa::Signature::from_slice(sig)
                .unwrap()
                .split_scalars();
            let other = k256::ecdsa::Signature::from_scalars(r.to_bytes(), (-*s).to_bytes());
            other.unwrap().to_bytes().to_vec()
        }
    }
}

pub fn der(alg: Alg, sig: &[u8]) -> Vec<u8> {
    match alg {
        Alg::P256 => p256::ecdsa::Signature::from_slice(sig)
            .unwrap()
            .to_der()
            .as_bytes()
            .to_vec(),
        _ => k256::ecdsa::Signature::from_slice(sig)
            .unwrap()
            .to_der()
            .as_bytes()
            .to_vec(),
    }
}

/// A key text that is a P-256 key and a secp256k1 key.
pub fn on_both_curves() -> String {
    let one = |i: u8| {
        Some(key(Alg::P256, &format!("both {i}")).hex()).filter(|k| is_key(Alg::Secp256k1, k))
    };
    (0..=255).find_map(one).expect("half of all are")
}

/// A key whose scalar is so small that it still fits in 32 bytes with the
/// group order added: its public key, the scalar, and that sum.
pub fn small_scalar(alg: Alg) -> (Value, String, String) {
    let mut scalar = [0; 32];
    scalar[16..].copy_from_slice(&Sha256::digest(b"baklava test key: small")[..16]);
    let n = if alg == Alg::P256 { P256_N } else { K1_N };
    let public = SecretKey::from_bytes(alg, &scalar)
        .unwrap()
        .public()
        .to_value();
    (
        public,
        hex::encode(scalar),
        hex::encode(add(bytes(n), scalar)),
    )
}
