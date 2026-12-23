#![allow(dead_code)]

use std::path::Path;

use baklava::{Alg, Revoked, SecretKey, Trust};
use serde_json::Value;
use sr_trust::{Heard, Reader, RunnerKeys};

pub fn fixture(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/fixtures")
        .join(name);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

pub fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

pub fn list(v: &Value) -> &Vec<Value> {
    v.as_array().unwrap()
}

pub fn reader() -> Reader {
    let f = fixture("trust.json");
    let trust = Trust::from_value(&f["trust"]).unwrap();
    Reader::new(trust, s(&f["server"])).unwrap()
}

/// The fixtures' clock.
pub fn now() -> u64 {
    fixture("trust.json")["now"].as_u64().unwrap()
}

/// Nothing yet.
pub fn none() -> Revoked {
    Revoked::new(reader().org())
}

/// Someone who has heard this much, all of it from the organization.
pub fn heard(revoked: &Revoked) -> Heard {
    let mut heard = Heard::new(reader().org());
    heard.revoked = revoked.clone();
    heard
}

pub fn key(name: &str) -> SecretKey {
    let k = &fixture("keys.json")[name];
    let alg = Alg::ALL.iter().find(|a| a.as_str() == s(&k["alg"]));
    let bytes = hex::decode(s(&k["private"])).unwrap();
    let key = SecretKey::from_bytes(*alg.unwrap(), &bytes.try_into().unwrap()).unwrap();
    assert_eq!(key.public().hex(), s(&k["public"]));
    key
}

pub fn runner() -> RunnerKeys {
    let k = &fixture("keys.json")["runner"];
    let keys = RunnerKeys::from_hex(s(&k["sign"]), s(&k["seal"]), s(&k["packages"])).unwrap();
    assert_eq!(keys.sign_key(), s(&k["sign_key"]));
    assert_eq!(keys.seal_key(), s(&k["seal_key"]));
    let package = &k["package_key"];
    let key = keys.package_key(s(&package["name"]));
    assert_eq!(hex::encode(*key), s(&package["key"]));
    keys
}
