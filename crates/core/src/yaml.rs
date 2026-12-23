//! YAML as js-yaml reads it, which is what strut loads. What a workflow has
//! no need for (tags, anchors, merges, dates) is refused, not guessed at.

use std::sync::Arc;

use saphyr_parser::{Event, Parser, ScalarStyle};

use crate::expr::Budget;
use crate::val::{Val, radix_num, radix_prefix};

const MAX_DEPTH: usize = 32;

type Events<'a> = Parser<'a, saphyr_parser::StrInput<'a>>;

/// Reads one document.
pub fn parse(text: &str) -> Result<Val, String> {
    let mut events = Parser::new_from_str(text);
    let mut doc = None;
    loop {
        match next(&mut events)? {
            Event::StreamEnd => return doc.ok_or_else(|| "The YAML is empty".into()),
            Event::DocumentStart(_) if doc.is_some() => {
                return Err("Only one YAML document is allowed".into());
            }
            Event::DocumentStart(_) => {
                let first = next(&mut events)?;
                doc = Some(node(first, &mut events, 0)?);
            }
            _ => {}
        }
    }
}

fn next<'a>(events: &mut Events<'a>) -> Result<Event<'a>, String> {
    match events.next() {
        Some(Ok((event, _))) => Ok(event),
        Some(Err(e)) => Err(format!("Invalid YAML: {e}")),
        None => Ok(Event::StreamEnd),
    }
}

fn node<'a>(event: Event<'a>, events: &mut Events<'a>, depth: usize) -> Result<Val, String> {
    if depth > MAX_DEPTH {
        return Err("The YAML is nested too deeply".into());
    }
    match event {
        Event::Alias(_) => Err("YAML aliases are not supported".into()),
        Event::Scalar(_, _, 1.., _)
        | Event::SequenceStart(1.., _)
        | Event::MappingStart(1.., _) => Err("YAML anchors are not supported".into()),
        Event::Scalar(.., Some(_))
        | Event::SequenceStart(_, Some(_))
        | Event::MappingStart(_, Some(_)) => Err("YAML tags are not supported".into()),
        Event::Scalar(text, ScalarStyle::Plain, ..) => plain(&text),
        Event::Scalar(text, ..) => Ok(Val::from(&*text)),
        Event::SequenceStart(..) => {
            let mut items = Vec::new();
            loop {
                match next(events)? {
                    Event::SequenceEnd => return Ok(Val::Arr(Arc::new(items))),
                    e => items.push(node(e, events, depth + 1)?),
                }
            }
        }
        Event::MappingStart(..) => {
            let mut fields: Vec<(Arc<str>, Val)> = Vec::new();
            loop {
                let key = match next(events)? {
                    Event::MappingEnd => {
                        return Ok(Val::Obj(Arc::new(fields.into_iter().collect())));
                    }
                    Event::Scalar(t, ScalarStyle::Plain, ..) if t == "<<" => {
                        return Err("YAML merge keys are not supported".into());
                    }
                    e => node(e, events, depth + 1)?,
                };
                if matches!(key, Val::Arr(_) | Val::Obj(_)) {
                    return Err("A template is not in quotes: write \"{{ … }}\"".into());
                }
                let key = key.to_text(&Budget::new()).map_err(|e| e.0)?;
                if &*key == "__proto__" {
                    return Err("A field can't be named __proto__".into());
                }
                if fields.iter().any(|(k, _)| *k == key) {
                    return Err(format!("The field {key} is there twice"));
                }
                let value = next(events)?;
                fields.push((key, node(value, events, depth + 1)?));
            }
        }
        _ => Err("Invalid YAML".into()),
    }
}

/// An unquoted scalar: js-yaml's null, bool, int and float, else text.
fn plain(s: &str) -> Result<Val, String> {
    Ok(match s {
        "" | "~" | "null" | "Null" | "NULL" => Val::Null,
        "true" | "True" | "TRUE" => Val::Bool(true),
        "false" | "False" | "FALSE" => Val::Bool(false),
        ".nan" | ".NaN" | ".NAN" => Val::Num(f64::NAN),
        _ if is_date(s) => return Err(format!("Put the date {s} in quotes")),
        _ => number(s).map_or_else(|| Val::from(s), Val::Num),
    })
}

fn number(s: &str) -> Option<f64> {
    let (sign, body) = match s.as_bytes().first()? {
        b'-' => (-1.0, &s[1..]),
        b'+' => (1.0, &s[1..]),
        _ => (1.0, s),
    };
    if matches!(body, ".inf" | ".Inf" | ".INF") {
        return Some(sign * f64::INFINITY);
    }
    // Only lower case prefixes here, unlike JavaScript's own Number().
    if let Some((radix, digits)) =
        radix_prefix(body).filter(|_| !body[1..].starts_with(['X', 'O', 'B']))
    {
        return radix_num(digits, radix)
            .filter(|n| n.is_finite())
            .map(|n| sign * n);
    }
    // js-yaml reads `-0` as 0, and allows no sign before a bare `.5`.
    if body == "0" {
        return Some(0.0);
    }
    if body.starts_with('.') && body.len() != s.len() {
        return None;
    }
    let digit = |c: char| c.is_ascii_digit();
    let looks_right = body.starts_with(|c| digit(c) || c == '.')
        && body.contains(digit)
        && !body.starts_with(".e")
        && !body.starts_with(".E")
        && body.chars().all(|c| digit(c) || ".eE+-".contains(c));
    looks_right
        .then(|| body.parse::<f64>().ok())
        .flatten()
        .filter(|n| n.is_finite())
        .map(|n| sign * n)
}

/// `2026-12-21`, alone or before a time: js-yaml would make it a Date.
fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    let digits = |from: usize| {
        b[from.min(b.len())..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count()
    };
    if digits(0) != 4 || b.get(4) != Some(&b'-') {
        return false;
    }
    let month = digits(5);
    let day_at = 5 + month + 1;
    if !(1..=2).contains(&month) || b.get(day_at - 1) != Some(&b'-') {
        return false;
    }
    let day = digits(day_at);
    let end = day_at + day;
    (1..=2).contains(&day)
        && match b.get(end) {
            None => month == 2 && day == 2,
            Some(b'T' | b't' | b' ' | b'\t') => s[end + 1..]
                .trim_start()
                .starts_with(|c: char| c.is_ascii_digit()),
            Some(_) => false,
        }
}
