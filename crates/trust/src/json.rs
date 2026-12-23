//! Strict JSON in, canonical JSON (RFC 8785) out.
//!
//! Signatures are checked over the parsed value itself, never over a struct
//! rebuilt from it, so nothing can be dropped between checking and reading.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::fmt;
use std::sync::LazyLock;

use regex::Regex;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{Code, Refusal, Result, printable, refuse};

/// The largest object the store holds, and the most `parse` reads.
pub const MAX_BYTES: usize = 1024 * 1024;
const MAX_DEPTH: usize = 32;
const MAX_INT: i64 = (1 << 53) - 1;

/// Parses one JSON value. Refuses duplicate keys, nulls, and any number that
/// isn't written as a whole number below 2^53.
pub fn parse(bytes: &[u8]) -> Result<Value> {
    if bytes.len() > MAX_BYTES {
        return refuse(Code::TooLarge, "over 1 MiB");
    }
    let code = Cell::new(Code::Malformed);
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let seed = Strict {
        code: &code,
        depth: 0,
    };
    let done = seed.deserialize(&mut de).and_then(|v| {
        de.end()?;
        Ok(v)
    });
    // serde_json's own message can quote the input, so only its place is kept.
    done.map_err(|e| {
        Refusal::new(
            code.get(),
            format!("line {} column {}", e.line(), e.column()),
        )
    })
}

struct Strict<'a> {
    code: &'a Cell<Code>,
    depth: usize,
}

impl Strict<'_> {
    fn no<E: de::Error, T>(&self, code: Code) -> std::result::Result<T, E> {
        self.code.set(code);
        Err(E::custom("refused"))
    }

    fn deeper<E: de::Error>(&self) -> std::result::Result<Strict<'_>, E> {
        if self.depth >= MAX_DEPTH {
            return Err(E::custom("too deep"));
        }
        Ok(Strict {
            code: self.code,
            depth: self.depth + 1,
        })
    }
}

impl<'de> DeserializeSeed<'de> for Strict<'_> {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(
        self,
        d: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Value, E> {
        if v < -MAX_INT {
            return self.no(Code::BadNumber);
        }
        Ok(v.into())
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Value, E> {
        if v > MAX_INT as u64 {
            return self.no(Code::BadNumber);
        }
        Ok(v.into())
    }

    // Fractions, exponents, `-0`, and anything too big for 64 bits.
    fn visit_f64<E: de::Error>(self, _: f64) -> std::result::Result<Value, E> {
        self.no(Code::BadNumber)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Value, E> {
        Ok(v.into())
    }

    fn visit_unit<E: de::Error>(self) -> std::result::Result<Value, E> {
        self.no(Code::NullValue)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> std::result::Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = a.next_element_seed(self.deeper()?)? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> std::result::Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = a.next_key::<String>()? {
            if out.contains_key(&k) {
                return self.no(Code::DuplicateKey);
            }
            let v = a.next_value_seed(self.deeper()?)?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

/// `utf8(JCS(value))`. Refuses what `parse` would refuse, so nothing gets
/// signed that a reader must then reject.
pub fn jcs(value: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write(value, 0, &mut out)?;
    Ok(out)
}

fn write(value: &Value, depth: usize, out: &mut Vec<u8>) -> Result<()> {
    if depth > MAX_DEPTH + 4 {
        return refuse(Code::Malformed, "nested too deep");
    }
    match value {
        Value::Null => return refuse(Code::NullValue, "a null can't be signed"),
        Value::Bool(b) => out.extend(if *b { &b"true"[..] } else { b"false" }),
        Value::Number(n) => match n.as_i64() {
            Some(i) if (-MAX_INT..=MAX_INT).contains(&i) => out.extend(i.to_string().bytes()),
            _ => return refuse(Code::BadNumber, "not a whole number below 2^53"),
        },
        Value::String(s) => write_str(s, out)?,
        Value::Array(items) => {
            out.push(b'[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write(v, depth + 1, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            // RFC 8785 sorts by UTF-16 code units, which isn't byte order.
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push(b'{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_str(k, out)?;
                out.push(b':');
                write(v, depth + 1, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

// serde_json escapes exactly what RFC 8785 asks for: `"`, `\` and controls,
// with the short forms and lowercase hex.
fn write_str(s: &str, out: &mut Vec<u8>) -> Result<()> {
    serde_json::to_writer(out, s).map_err(|_| Refusal::new(Code::Malformed, "a string"))
}

/// `hex(sha256(utf8(JCS(value))))`.
pub fn hash(value: &Value) -> Result<String> {
    Ok(hex::encode(Sha256::digest(jcs(value)?)))
}

/// An object whose fields are read by name, and whose field names are all
/// known: `new` refuses any other.
pub(crate) struct Fields<'a> {
    map: &'a Map<String, Value>,
    at: &'a str,
}

impl<'a> Fields<'a> {
    pub fn new(value: &'a Value, at: &'a str, known: &[&str]) -> Result<Self> {
        match value {
            Value::Object(map) => Self::of(map, at, known),
            _ => refuse(Code::Malformed, format!("{at} must be an object")),
        }
    }

    pub fn of(map: &'a Map<String, Value>, at: &'a str, known: &[&str]) -> Result<Self> {
        if let Some(k) = map.keys().find(|k| !known.contains(&k.as_str())) {
            return refuse(
                Code::UnknownField,
                format!("{at} has an unknown field {}", printable(k)),
            );
        }
        Ok(Self { map, at })
    }

    pub fn bad<T>(&self, name: &str, must: &str) -> Result<T> {
        refuse(
            Code::Malformed,
            format!("{}.{name} must be {must}", self.at),
        )
    }

    pub fn opt(&self, name: &str) -> Option<&'a Value> {
        self.map.get(name)
    }

    pub fn get(&self, name: &str) -> Result<&'a Value> {
        match self.map.get(name) {
            Some(v) => Ok(v),
            None => refuse(Code::Malformed, format!("{} lacks {name}", self.at)),
        }
    }

    /// A string that isn't empty.
    pub fn text(&self, name: &str) -> Result<&'a str> {
        match self.get(name)?.as_str() {
            Some(s) if !s.is_empty() => Ok(s),
            _ => self.bad(name, "a non-empty string"),
        }
    }

    /// A string `ok` accepts.
    pub fn shaped(&self, name: &str, ok: fn(&str) -> bool, must: &str) -> Result<&'a str> {
        match self.get(name)?.as_str() {
            Some(s) if ok(s) => Ok(s),
            _ => self.bad(name, must),
        }
    }

    /// A whole number, 1 or more.
    pub fn count(&self, name: &str) -> Result<u64> {
        match self.get(name)?.as_u64() {
            Some(n) if n > 0 => Ok(n),
            _ => self.bad(name, "a whole number above 0"),
        }
    }

    pub fn object(&self, name: &str) -> Result<&'a Map<String, Value>> {
        match self.get(name)? {
            Value::Object(m) => Ok(m),
            _ => self.bad(name, "an object"),
        }
    }

    pub fn array(&self, name: &str) -> Result<&'a Vec<Value>> {
        match self.get(name)? {
            Value::Array(a) => Ok(a),
            _ => self.bad(name, "a list"),
        }
    }

    /// A list of strings `ok` accepts, with no repeats.
    pub fn list(&self, name: &str, ok: fn(&str) -> bool) -> Result<Vec<String>> {
        let mut out: Vec<String> = Vec::new();
        let mut seen = BTreeSet::new();
        for v in self.array(name)? {
            match v.as_str() {
                Some(s) if ok(s) && seen.insert(s) => out.push(s.into()),
                _ => return self.bad(name, "a list of names with no repeats"),
            }
        }
        Ok(out)
    }

    pub fn full_list(&self, name: &str, ok: fn(&str) -> bool) -> Result<Vec<String>> {
        let out = self.list(name, ok)?;
        if out.is_empty() {
            return self.bad(name, "a list that isn't empty");
        }
        Ok(out)
    }

    pub fn time(&self, name: &str) -> Result<crate::Time> {
        match self.get(name)?.as_str().and_then(crate::time::parse) {
            Some(t) => Ok(t),
            None => self.bad(name, "a UTC time like 2026-01-31T09:30:00Z"),
        }
    }
}

// ─── the shapes of names ──────────────────────────────────────────────

/// A server, workflow or secret name: `[a-z0-9-]{1,40}`.
pub fn is_name(s: &str) -> bool {
    (1..=40).contains(&s.len())
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// `[a-z][a-z0-9_]{0,39}`: an input's field, or a unit.
pub fn is_field_name(s: &str) -> bool {
    s.len() <= 40
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// A step type, such as `wait` or `cln/open`.
pub fn is_step_kind(s: &str) -> bool {
    s.len() <= 80 && s.split('/').all(is_name)
}

/// 32 lowercase hex characters: a request's id.
pub fn is_id(s: &str) -> bool {
    s.len() == 32 && is_hex(s)
}

/// 64 lowercase hex characters: a SHA-256, or the id of a signed layer.
pub fn is_hash(s: &str) -> bool {
    s.len() == 64 && is_hex(s)
}

pub(crate) fn is_hex(s: &str) -> bool {
    !s.is_empty()
        && s.len().is_multiple_of(2)
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Text a person sees all of: no control characters, and nothing that hides,
/// takes no space or turns the text around it. By Unicode's own properties, so
/// JavaScript and Swift can ask the same question. U+2800, the empty Braille
/// pattern, counts as a symbol there but shows nothing.
pub fn is_plain(s: &str) -> bool {
    static HIDDEN: LazyLock<Regex> = LazyLock::new(|| {
        let hidden = r"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u{2800}]";
        Regex::new(hidden).expect("a fixed pattern")
    });
    !HIDDEN.is_match(s)
}

/// A name for people: plain, 1 to 80 bytes.
pub(crate) fn is_label(s: &str) -> bool {
    (1..=80).contains(&s.len()) && is_plain(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the store holds may be as large as it takes, and nothing else runs
    /// while it is read.
    #[test]
    fn a_long_list_is_read_quickly() {
        let mut names: Vec<_> = (0..100_000).map(|i| format!("{i:05}")).collect();
        let read = |names: &[String]| {
            let v = serde_json::json!({ "servers": names });
            let started = std::time::Instant::now();
            let list =
                Fields::new(&v, "object", &["servers"]).and_then(|f| f.list("servers", is_name));
            let took = started.elapsed();
            println!("{} names in {took:?}", names.len());
            assert!(took.as_secs() < 2, "{took:?}");
            list
        };
        assert_eq!(read(&names).unwrap(), names);
        names.push("00000".into());
        assert!(read(&names).is_err());
    }
}
