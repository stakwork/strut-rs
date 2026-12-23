//! A value as JavaScript sees it, with the coercions an expression needs.
//! JSON alone can't say `undefined`, `NaN` or "the same object".

use std::sync::Arc;

use serde_json::Value;

use crate::expr::{Budget, ExprError};

type Res<T> = Result<T, ExprError>;

/// Object fields, in JavaScript's order: whole-number keys first.
#[derive(Debug, Default)]
pub struct Map(Vec<(Arc<str>, Val)>);

impl Map {
    pub fn get(&self, key: &str) -> Option<&Val> {
        self.0.iter().find(|(k, _)| **k == *key).map(|(_, v)| v)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Arc<str>, &Val)> {
        self.0.iter().map(|(k, v)| (k, v))
    }
}

impl FromIterator<(Arc<str>, Val)> for Map {
    fn from_iter<I: IntoIterator<Item = (Arc<str>, Val)>>(it: I) -> Self {
        let mut fields: Vec<_> = it.into_iter().collect();
        fields.sort_by_key(|(k, _)| array_index(k).unwrap_or(usize::MAX));
        Self(fields)
    }
}

/// Arrays and objects are shared, never copied: `===` compares identity.
#[derive(Clone, Debug)]
pub enum Val {
    Undef,
    Null,
    Bool(bool),
    Num(f64),
    Str(Arc<str>),
    Arr(Arc<Vec<Val>>),
    Obj(Arc<Map>),
}

impl From<&Value> for Val {
    fn from(v: &Value) -> Self {
        match v {
            Value::Null => Val::Null,
            Value::Bool(b) => Val::Bool(*b),
            Value::Number(n) => Val::Num(n.as_f64().unwrap_or(f64::NAN)),
            Value::String(s) => Val::Str(s.as_str().into()),
            Value::Array(a) => Val::Arr(Arc::new(a.iter().map(Val::from).collect())),
            Value::Object(o) => Val::Obj(Arc::new(
                o.iter()
                    .map(|(k, v)| (k.as_str().into(), v.into()))
                    .collect(),
            )),
        }
    }
}

impl From<&str> for Val {
    fn from(s: &str) -> Self {
        Val::Str(s.into())
    }
}

impl Val {
    /// The value as JSON, as `JSON.stringify` drops and keeps things. `NaN`
    /// and infinities are refused: a step must never read one as null.
    pub fn to_json(&self) -> Res<Value> {
        Ok(match self {
            Val::Undef | Val::Null => Value::Null,
            Val::Bool(b) => Value::Bool(*b),
            // Whole numbers become integers, so a step's `as_u64` works.
            Val::Num(n) if n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_992.0 => {
                Value::from(*n as i64)
            }
            Val::Num(n) => serde_json::Number::from_f64(*n)
                .map(Value::Number)
                .ok_or_else(|| ExprError::new(format!("{} is not a number", num_str(*n))))?,
            Val::Str(s) => Value::String(s.to_string()),
            Val::Arr(a) => Value::Array(a.iter().map(Val::to_json).collect::<Res<_>>()?),
            Val::Obj(o) => Value::Object(
                o.iter()
                    .filter(|(_, v)| !matches!(v, Val::Undef))
                    .map(|(k, v)| Ok((k.to_string(), v.to_json()?)))
                    .collect::<Res<_>>()?,
            ),
        })
    }

    /// `JSON.stringify`, for an object inside a text template.
    pub(crate) fn stringify(&self, out: &mut String, b: &Budget) -> Res<()> {
        let quote = |s: &str| Value::from(s).to_string();
        let start = out.len();
        match self {
            Val::Undef | Val::Null => out.push_str("null"),
            Val::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
            Val::Num(n) if n.is_finite() => out.push_str(&num_str(*n)),
            Val::Num(_) => out.push_str("null"),
            Val::Str(s) => out.push_str(&quote(s)),
            Val::Arr(a) => {
                out.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.stringify(out, b)?;
                }
                out.push(']');
                return b.spend(1);
            }
            Val::Obj(o) => {
                out.push('{');
                let kept = o.iter().filter(|(_, v)| !matches!(v, Val::Undef));
                for (i, (k, v)) in kept.enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&quote(k));
                    out.push(':');
                    b.spend_bytes(k.len())?;
                    v.stringify(out, b)?;
                }
                out.push('}');
                return b.spend(1);
            }
        }
        b.spend_bytes(out.len() - start)
    }

    pub fn truthy(&self) -> bool {
        match self {
            Val::Undef | Val::Null => false,
            Val::Bool(b) => *b,
            Val::Num(n) => !(n.is_nan() || *n == 0.0),
            Val::Str(s) => !s.is_empty(),
            Val::Arr(_) | Val::Obj(_) => true,
        }
    }

    pub fn is_nullish(&self) -> bool {
        matches!(self, Val::Undef | Val::Null)
    }

    pub(crate) fn type_of(&self) -> &'static str {
        match self {
            Val::Undef => "undefined",
            Val::Bool(_) => "boolean",
            Val::Num(_) => "number",
            Val::Str(_) => "string",
            Val::Null | Val::Arr(_) | Val::Obj(_) => "object",
        }
    }

    /// JavaScript's `String(v)`.
    pub(crate) fn to_text(&self, b: &Budget) -> Res<Arc<str>> {
        Ok(match self {
            Val::Undef => "undefined".into(),
            Val::Null => "null".into(),
            Val::Bool(true) => "true".into(),
            Val::Bool(false) => "false".into(),
            Val::Num(n) => num_str(*n).into(),
            Val::Str(s) => s.clone(),
            Val::Arr(a) => join(a, ",", b)?.into(),
            // Data can shadow the method JavaScript would have called.
            Val::Obj(o) if o.get("toString").is_some() => {
                return Err(ExprError::new("Cannot convert object to primitive value"));
            }
            Val::Obj(_) => "[object Object]".into(),
        })
    }

    /// JavaScript's `Number(v)`.
    pub(crate) fn to_num(&self, b: &Budget) -> Res<f64> {
        Ok(match self {
            Val::Undef => f64::NAN,
            Val::Null | Val::Bool(false) => 0.0,
            Val::Bool(true) => 1.0,
            Val::Num(n) => *n,
            Val::Str(s) => {
                b.spend_bytes(s.len())?;
                str_num(s)
            }
            Val::Arr(_) | Val::Obj(_) => str_num(&self.to_text(b)?),
        })
    }

    /// Arrays and objects as the string an operator sees; the rest as is.
    pub(crate) fn to_primitive(&self, b: &Budget) -> Res<Val> {
        Ok(match self {
            Val::Arr(_) | Val::Obj(_) => Val::Str(self.to_text(b)?),
            v => v.clone(),
        })
    }

    /// `===`
    pub(crate) fn strict_eq(&self, other: &Val, b: &Budget) -> Res<bool> {
        Ok(match (self, other) {
            (Val::Undef, Val::Undef) | (Val::Null, Val::Null) => true,
            (Val::Bool(x), Val::Bool(y)) => x == y,
            (Val::Num(x), Val::Num(y)) => x == y,
            (Val::Str(x), Val::Str(y)) => {
                b.spend_bytes(x.len().min(y.len()))?;
                x == y
            }
            (Val::Arr(x), Val::Arr(y)) => Arc::ptr_eq(x, y),
            (Val::Obj(x), Val::Obj(y)) => Arc::ptr_eq(x, y),
            _ => false,
        })
    }

    /// `==`
    pub(crate) fn loose_eq(&self, other: &Val, b: &Budget) -> Res<bool> {
        use Val::*;
        match (self, other) {
            (Undef | Null, Undef | Null) => Ok(true),
            (Undef | Null, _) | (_, Undef | Null) => Ok(false),
            (Bool(_), Bool(_)) | (Num(_), Num(_)) | (Str(_), Str(_)) => self.strict_eq(other, b),
            (Arr(_) | Obj(_), Arr(_) | Obj(_)) => self.strict_eq(other, b),
            (Bool(_), _) => Num(self.to_num(b)?).loose_eq(other, b),
            (_, Bool(_)) => self.loose_eq(&Num(other.to_num(b)?), b),
            (Arr(_) | Obj(_), _) => self.to_primitive(b)?.loose_eq(other, b),
            (_, Arr(_) | Obj(_)) => self.loose_eq(&other.to_primitive(b)?, b),
            (Num(_) | Str(_), Num(_) | Str(_)) => Ok(self.to_num(b)? == other.to_num(b)?),
        }
    }

    /// `self[key]`, for a value that is neither null nor undefined.
    pub(crate) fn get(&self, key: &str, b: &Budget) -> Res<Val> {
        let (found, built_ins) = match self {
            Val::Undef | Val::Null => (None, [].as_slice()),
            Val::Obj(o) => {
                b.spend_bytes(o.0.len())?;
                (o.get(key).cloned(), [].as_slice())
            }
            Val::Arr(a) => {
                let v = if key == "length" {
                    Some(Val::Num(a.len() as f64))
                } else {
                    array_index(key).and_then(|i| a.get(i).cloned())
                };
                (v, ARRAY)
            }
            Val::Str(s) => {
                b.spend_bytes(s.len())?;
                let v = if key == "length" {
                    Some(Val::Num(s.encode_utf16().count() as f64))
                } else {
                    match array_index(key) {
                        Some(i) => utf16_at(s, i)?,
                        None => None,
                    }
                };
                (v, STRING)
            }
            Val::Num(_) => (None, NUMBER),
            Val::Bool(_) => (None, [].as_slice()),
        };
        match found {
            Some(v) => Ok(v),
            None if OBJECT.contains(&key) || built_ins.contains(&key) => Err(built_in(key)),
            None => Ok(Val::Undef),
        }
    }
}

/// `a.join(sep)`
pub(crate) fn join(a: &[Val], sep: &str, b: &Budget) -> Res<String> {
    let mut out = String::new();
    for (i, v) in a.iter().enumerate() {
        let start = out.len();
        if i > 0 {
            out.push_str(sep);
        }
        if !v.is_nullish() {
            out.push_str(&v.to_text(b)?);
        }
        b.spend_bytes(out.len() - start)?;
    }
    Ok(out)
}

/// A key that names a place in an array: `"7"`, not `"07"` or `"-1"`.
pub(crate) fn array_index(key: &str) -> Option<usize> {
    let ok = !key.is_empty()
        && key.len() <= 10
        && key.bytes().all(|c| c.is_ascii_digit())
        && (key == "0" || !key.starts_with('0'));
    ok.then(|| key.parse().ok())
        .flatten()
        .filter(|i| *i < u32::MAX as usize)
}

/// JavaScript counts a character outside the basic plane as two halves. We
/// can't hold half of one, so asking for it is an error, not a wrong answer.
fn utf16_at(s: &str, index: usize) -> Res<Option<Val>> {
    let mut at = 0;
    for c in s.chars() {
        if at == index && c.len_utf16() == 1 {
            return Ok(Some(Val::Str(c.to_string().into())));
        }
        at += c.len_utf16();
        if at > index {
            return Err(ExprError::new("That index is half of a character"));
        }
    }
    Ok(None)
}

/// What JavaScript would answer with a function. We have none to give.
pub(crate) fn built_in(name: &str) -> ExprError {
    ExprError::new(format!(
        "'{name}' is built into JavaScript and is not supported"
    ))
}

pub(crate) const OBJECT: &[&str] = &[
    "constructor",
    "__defineGetter__",
    "__defineSetter__",
    "hasOwnProperty",
    "__lookupGetter__",
    "__lookupSetter__",
    "isPrototypeOf",
    "propertyIsEnumerable",
    "toString",
    "valueOf",
    "__proto__",
    "toLocaleString",
];
#[rustfmt::skip]
const ARRAY: &[&str] = &[
    "at", "concat", "copyWithin", "fill", "find", "findIndex", "findLast", "findLastIndex",
    "lastIndexOf", "pop", "push", "reverse", "shift", "unshift", "slice", "sort", "splice",
    "includes", "indexOf", "join", "keys", "entries", "values", "forEach", "filter", "flat",
    "flatMap", "map", "every", "some", "reduce", "reduceRight", "toReversed", "toSorted",
    "toSpliced", "with",
];
#[rustfmt::skip]
const STRING: &[&str] = &[
    "anchor", "at", "big", "blink", "bold", "charAt", "charCodeAt", "codePointAt", "concat",
    "endsWith", "fontcolor", "fontsize", "fixed", "includes", "indexOf", "isWellFormed",
    "italics", "lastIndexOf", "link", "localeCompare", "match", "matchAll", "normalize",
    "padEnd", "padStart", "repeat", "replace", "replaceAll", "search", "slice", "small",
    "split", "strike", "sub", "substr", "substring", "sup", "startsWith", "toWellFormed",
    "trim", "trimStart", "trimLeft", "trimEnd", "trimRight", "toLocaleLowerCase",
    "toLocaleUpperCase", "toLowerCase", "toUpperCase",
];
const NUMBER: &[&str] = &["toExponential", "toFixed", "toPrecision"];

/// JavaScript's white space, which is not Rust's.
pub(crate) fn is_space(c: char) -> bool {
    c == '\u{feff}' || (c != '\u{85}' && c.is_whitespace())
}

/// A number as JavaScript prints it.
pub(crate) fn num_str(n: f64) -> String {
    if n.is_nan() {
        return "NaN".into();
    }
    if n.is_infinite() {
        return if n > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    if n == 0.0 {
        return "0".into();
    }
    // Rust finds the same shortest digits; only the layout differs.
    let sci = format!("{:e}", n.abs());
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let digits = mantissa.replace('.', "");
    let point = exp.parse::<i32>().unwrap_or(0) + 1;
    let len = digits.len() as i32;
    let zeros = |n: i32| "0".repeat(n.max(0) as usize);
    let body = if (len..=21).contains(&point) {
        format!("{digits}{}", zeros(point - len))
    } else if (1..=21).contains(&point) {
        let (whole, rest) = digits.split_at(point as usize);
        format!("{whole}.{rest}")
    } else if (-5..=0).contains(&point) {
        format!("0.{}{digits}", zeros(-point))
    } else {
        format!("{mantissa}e{:+}", point - 1)
    };
    if n < 0.0 { format!("-{body}") } else { body }
}

/// A string as JavaScript's `Number(s)` reads it.
fn str_num(s: &str) -> f64 {
    let s = s.trim_matches(is_space);
    if s.is_empty() {
        return 0.0;
    }
    if let Some((radix, digits)) = radix_prefix(s) {
        return radix_num(digits, radix).unwrap_or(f64::NAN);
    }
    let unsigned = s.strip_prefix(['+', '-']).unwrap_or(s);
    if unsigned == "Infinity" {
        return if s.starts_with('-') {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    // Rust also reads "inf" and "nan", so only a real digit may start it.
    if !unsigned.starts_with(|c: char| c.is_ascii_digit() || c == '.') {
        return f64::NAN;
    }
    s.parse().unwrap_or(f64::NAN)
}

/// Splits `0x1f` into 16 and `1f`.
pub(crate) fn radix_prefix(s: &str) -> Option<(u32, &str)> {
    let rest = s.strip_prefix('0')?;
    let radix = match rest.chars().next()? {
        'x' | 'X' => 16,
        'o' | 'O' => 8,
        'b' | 'B' => 2,
        _ => return None,
    };
    Some((radix, &rest[1..]))
}

/// Digits in base 2, 8 or 16, rounded once however many there are.
pub(crate) fn radix_num(digits: &str, radix: u32) -> Option<f64> {
    let bits = radix.trailing_zeros();
    let (mut n, mut dropped, mut lost) = (0u128, 0i32, false);
    if digits.is_empty() {
        return None;
    }
    for c in digits.chars() {
        let d = c.to_digit(radix)?;
        if n >> 120 == 0 {
            n = n << bits | u128::from(d);
        } else {
            dropped = dropped.saturating_add(bits as i32);
            lost |= d != 0;
        }
    }
    Some((n | u128::from(lost)) as f64 * 2f64.powi(dropped))
}
