//! Section 2: JSON with one way to write it.
//!
//! [`parse`] reads, writes again and compares, so spacing, key order, escapes
//! and spellings of numbers need no rules of their own.

use std::cell::Cell;
use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::error::{Code, Refusal, Result, printable, refuse};
use crate::keys::unhex;

/// The most a message may hold. Only a revoked list may be larger.
pub const MAX_BYTES: usize = 64 * 1024;
/// How many objects and lists may be open at once, the outermost counted.
pub const MAX_DEPTH: usize = 16;
/// 2^53 - 1, either way.
pub const MAX_INT: u64 = (1 << 53) - 1;

/// Reads one JSON value of at most 64 KiB, written exactly as [`write()`] would.
pub fn parse(bytes: &[u8]) -> Result<Value> {
    parse_up_to(bytes, MAX_BYTES)
}

pub(crate) fn parse_up_to(bytes: &[u8], most: usize) -> Result<Value> {
    if bytes.len() > most {
        return refuse(Code::Malformed, format!("over {most} bytes"));
    }
    let why = Cell::new("not JSON");
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let seed = Strict { why: &why, open: 0 };
    let value = seed.deserialize(&mut de).and_then(|v| {
        de.end()?;
        Ok(v)
    });
    // serde_json's own message can quote the input, so only its place is kept.
    let value = value.map_err(|e| {
        let at = format!("{}, at line {} column {}", why.get(), e.line(), e.column());
        Refusal::new(Code::Malformed, at)
    })?;
    // It may hold a token's secret. A right one never outgrows its first size.
    let mut again = Zeroizing::new(Vec::with_capacity(bytes.len()));
    write_value(&value, 0, &mut again)?;
    if *again != bytes {
        return refuse(Code::Malformed, "not in the one form there is (RFC 8785)");
    }
    Ok(value)
}

#[derive(Clone, Copy)]
struct Strict<'a> {
    why: &'a Cell<&'static str>,
    /// How many objects and lists are open around this value.
    open: usize,
}

impl Strict<'_> {
    fn no<T, E: de::Error>(self, why: &'static str) -> Result<T, E> {
        self.why.set(why);
        Err(E::custom("refused"))
    }

    /// For what is in the object or list that opens here.
    fn inside<E: de::Error>(self) -> Result<Self, E> {
        if self.open >= MAX_DEPTH {
            return self.no("nested too deep");
        }
        Ok(Self {
            open: self.open + 1,
            ..self
        })
    }
}

impl<'de> DeserializeSeed<'de> for Strict<'_> {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        if v.unsigned_abs() > MAX_INT {
            return self.no("a number beyond 2^53 - 1");
        }
        Ok(v.into())
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        if v > MAX_INT {
            return self.no("a number beyond 2^53 - 1");
        }
        Ok(v.into())
    }

    // Fractions, exponents, `-0`, and anything too big for 64 bits.
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Value, E> {
        self.no("a number that is not whole")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        self.no("a null")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let inside = self.inside()?;
        let mut out = Vec::new();
        while let Some(v) = a.next_element_seed(inside)? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let inside = self.inside()?;
        let mut out = Map::new();
        while let Some(k) = a.next_key::<String>()? {
            if !is_key(&k) {
                return self.no("an object key with other characters");
            }
            if out.contains_key(&k) {
                return self.no("a key twice");
            }
            let v = a.next_value_seed(inside)?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

/// `utf8(JCS(value))`. Refuses whatever [`parse`] would, but for its size, so
/// nothing is signed that a verifier must then refuse.
pub fn write(value: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write_value(value, 0, &mut out)?;
    Ok(out)
}

/// As [`write`], for something to send: at most 64 KiB.
pub(crate) fn write_message(value: &Value) -> Result<Vec<u8>> {
    let out = write(value)?;
    if out.len() > MAX_BYTES {
        return refuse(Code::Malformed, "over 64 KiB in all");
    }
    Ok(out)
}

fn write_value(value: &Value, open: usize, out: &mut Vec<u8>) -> Result<()> {
    if open >= MAX_DEPTH && (value.is_array() || value.is_object()) {
        return refuse(Code::Malformed, "nested too deep");
    }
    match value {
        Value::Null => return refuse(Code::Malformed, "a null"),
        Value::Bool(b) => out.extend(if *b { &b"true"[..] } else { b"false" }),
        Value::Number(n) => match n.as_i64() {
            Some(i) if i.unsigned_abs() <= MAX_INT => out.extend(i.to_string().bytes()),
            _ => return refuse(Code::Malformed, "not a whole number up to 2^53 - 1"),
        },
        Value::String(s) => write_text(s, out)?,
        Value::Array(items) => {
            out.push(b'[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(v, open + 1, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            // Sorted here, since a build may keep a Map in another order. The
            // keys are ASCII, so bytes sort as RFC 8785's UTF-16 does.
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by_key(|(k, _)| k.as_bytes());
            out.push(b'{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if !is_key(k) {
                    let detail = format!("an object key {}", printable(k));
                    return refuse(Code::Malformed, detail);
                }
                if i > 0 {
                    out.push(b',');
                }
                write_text(k, out)?;
                out.push(b':');
                write_value(v, open + 1, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

// serde_json escapes exactly what RFC 8785 asks for: `"`, `\` and controls,
// with the short forms and lowercase hex.
fn write_text(s: &str, out: &mut Vec<u8>) -> Result<()> {
    serde_json::to_writer(out, s).map_err(|_| Refusal::new(Code::Malformed, "a string"))
}

/// `[A-Za-z0-9_.:/-]{1,128}`
fn is_key(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:/-".contains(&b))
}

/// A **name**: `[a-z0-9][a-z0-9._-]{0,63}`.
pub fn is_name(s: &str) -> bool {
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (1..=64).contains(&s.len())
        && plain(s.as_bytes()[0])
        && s.bytes().all(|b| plain(b) || b"._-".contains(&b))
}

/// An object with exactly the fields the spec names, read by name.
pub struct Fields<'a> {
    map: &'a Map<String, Value>,
    at: &'static str,
}

impl<'a> Fields<'a> {
    pub fn new(value: &'a Value, at: &'static str, names: &[&str]) -> Result<Self> {
        let Value::Object(map) = value else {
            return refuse(Code::Malformed, format!("{at} must be an object"));
        };
        if let Some(k) = map.keys().find(|k| !names.contains(&k.as_str())) {
            let detail = format!("{at} has an unknown field {}", printable(k));
            return refuse(Code::Malformed, detail);
        }
        if let Some(k) = names.iter().find(|k| !map.contains_key(**k)) {
            return refuse(Code::Malformed, format!("{at} lacks {k}"));
        }
        Ok(Self { map, at })
    }

    /// As `new`, for what starts with `"v": 1`. The version is looked at
    /// first: another one may well have other fields.
    pub fn versioned(value: &'a Value, at: &'static str, names: &[&str]) -> Result<Self> {
        let v = value.get("v").and_then(Value::as_i64);
        if v.is_some_and(|v| v != 1) {
            return refuse(Code::WrongVersion, format!("{at} is of another version"));
        }
        let fields = Self::new(value, at, names)?;
        match v {
            Some(_) => Ok(fields),
            None => fields.bad("v", "1"),
        }
    }

    pub fn bad<T>(&self, name: &str, must: &str) -> Result<T> {
        let detail = format!("{}.{name} must be {must}", self.at);
        refuse(Code::Malformed, detail)
    }

    pub fn get(&self, name: &str) -> Result<&'a Value> {
        match self.map.get(name) {
            Some(v) => Ok(v),
            None => refuse(Code::Malformed, format!("{} lacks {name}", self.at)),
        }
    }

    pub fn text(&self, name: &str) -> Result<&'a str> {
        match self.get(name)?.as_str() {
            Some(s) => Ok(s),
            None => self.bad(name, "text"),
        }
    }

    pub fn name(&self, name: &str) -> Result<String> {
        match self.text(name)? {
            s if is_name(s) => Ok(s.into()),
            _ => self.bad(name, "a name: a-z, 0-9, and . _ - after the first"),
        }
    }

    pub fn whole(&self, name: &str) -> Result<u64> {
        match self.get(name)?.as_u64() {
            Some(n) => Ok(n),
            None => self.bad(name, "a whole number, 0 or more"),
        }
    }

    /// `from` and `until`.
    pub fn times(&self) -> Result<(u64, u64)> {
        let (from, until) = (self.whole("from")?, self.whole("until")?);
        if until <= from {
            return self.bad("until", "after from");
        }
        Ok((from, until))
    }

    pub fn hex<const N: usize>(&self, name: &str) -> Result<Hex<N>> {
        match Hex::parse(self.text(name)?) {
            Some(h) => Ok(h),
            None => self.bad(name, &format!("{} lowercase hex characters", 2 * N)),
        }
    }

    pub fn object(&self, name: &str) -> Result<&'a Map<String, Value>> {
        match self.get(name)? {
            Value::Object(m) => Ok(m),
            _ => self.bad(name, "an object"),
        }
    }

    pub fn list(&self, name: &str) -> Result<&'a [Value]> {
        match self.get(name)? {
            Value::Array(a) => Ok(a),
            _ => self.bad(name, "a list"),
        }
    }
}

/// `N` bytes, written as lowercase hex.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hex<const N: usize>(pub [u8; N]);

/// The id of a signed thing: the SHA-256 of its signed bytes (section 5).
pub type Id = Hex<32>;
/// 16 random bytes: a layer's `nonce`, or an action's `id` field.
pub type Nonce = Hex<16>;

impl<const N: usize> Hex<N> {
    /// Reads exactly `2 * N` lowercase hex characters.
    pub fn parse(s: &str) -> Option<Self> {
        Some(Self(unhex(s)?.try_into().ok()?))
    }
}

impl<const N: usize> fmt::Display for Hex<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl<const N: usize> fmt::Debug for Hex<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
