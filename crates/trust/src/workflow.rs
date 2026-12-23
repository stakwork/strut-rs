//! A signed workflow, its manifest, and an input checked against it.

use std::collections::BTreeMap;

use regex::{Regex, RegexBuilder};
use serde_json::{Map, Value};

use crate::app::Level;
use crate::error::{Code, Refusal, Result, printable, refuse};
use crate::json::{self, Fields, is_field_name, is_label, is_name, is_plain, is_step_kind};

const MAX_TEXT: usize = 4096;
const MAX_FIELDS: usize = 32;
/// What one pattern may take in memory.
const MAX_PATTERN: usize = 1 << 20;

#[derive(Clone, Debug)]
pub struct Workflow {
    pub name: String,
    pub version: u64,
    pub yaml: String,
    pub manifest: Manifest,
    /// `workflow_hash`, of the signed `body`: what a request names, and what
    /// `check_version` keeps. Signing it again under a newer grant changes
    /// nothing here.
    pub hash: String,
}

#[derive(Clone, Debug)]
pub struct Manifest {
    pub level: Level,
    /// Seconds between scheduled runs. Only with `look`, and no input.
    pub every: Option<u64>,
    pub steps: Vec<String>,
    /// What each step that changes something does, in a person's words. An
    /// approval shows these. The runner, which knows its steps, checks that
    /// none is left out.
    pub does: BTreeMap<String, String>,
    pub secrets: Vec<String>,
    pub input: BTreeMap<String, Field>,
    title: String,
}

#[derive(Clone, Debug)]
pub struct Field {
    pub label: String,
    pub rule: Rule,
}

#[derive(Clone, Debug)]
pub enum Rule {
    /// The whole string must match.
    Pattern(Regex),
    OneOf(Vec<String>),
    Int {
        min: i64,
        max: i64,
    },
    Bool,
}

impl Workflow {
    pub(crate) fn from_body(body: &Map<String, Value>) -> Result<Self> {
        let known = ["name", "version", "yaml", "manifest"];
        let f = Fields::of(body, "workflow", &known)?;
        Ok(Self {
            name: f.shaped("name", is_name, "a workflow's name")?.into(),
            version: f.count("version")?,
            yaml: f.text("yaml")?.into(),
            manifest: Manifest::from_json(f.get("manifest")?)?,
            hash: json::hash(&body.clone().into())?,
        })
    }
}

impl Manifest {
    pub fn from_json(value: &Value) -> Result<Self> {
        Self::read(value).map_err(|e| match e.code {
            Code::Malformed => Refusal::new(Code::BadManifest, e.detail),
            _ => e,
        })
    }

    fn read(value: &Value) -> Result<Self> {
        let known = [
            "level", "every", "steps", "does", "secrets", "input", "title",
        ];
        let f = Fields::new(value, "manifest", &known)?;
        let level = match f.get("level")?.as_str().and_then(Level::parse) {
            Some(l @ (Level::Look | Level::Fix)) => l,
            _ => return f.bad("level", "look or fix"),
        };
        let every = f.opt("every").map(|_| f.count("every")).transpose()?;
        let steps = f.full_list("steps", is_step_kind)?;
        let secrets = f.list("secrets", is_name)?;
        let mut input = BTreeMap::new();
        let fields = f.object("input")?;
        if fields.len() > MAX_FIELDS {
            return f.bad("input", "at most 32 fields");
        }
        for (name, rule) in fields {
            if !is_field_name(name) {
                return f.bad("input", "fields named like `max_fee`");
            }
            input.insert(name.clone(), Field::from_json(rule)?);
        }
        if let Some(every) = every {
            if every < 10 {
                return f.bad("every", "10 or more");
            }
            if level != Level::Look || !input.is_empty() {
                return f.bad("every", "left out of a fix, or of a workflow with input");
            }
        }
        let does = match f.opt("does") {
            Some(_) => words(&f, &steps)?,
            None => BTreeMap::new(),
        };
        let title = f.text("title")?;
        if title.len() > 200 || !is_plain(title) {
            return f.bad("title", "one line of plain text");
        }
        let manifest = Self {
            level,
            every,
            steps,
            does,
            secrets,
            input,
            title: title.into(),
        };
        manifest.fill(|_| Some(String::new()))?;
        Ok(manifest)
    }

    /// Checks that `input` has every field the manifest names, and no other.
    pub fn check_input(&self, input: &Map<String, Value>) -> Result<()> {
        if let Some(k) = input.keys().find(|k| !self.input.contains_key(*k)) {
            let detail = format!("there is no field {}", printable(k));
            return refuse(Code::BadInput, detail);
        }
        for (name, field) in &self.input {
            let Some(value) = input.get(name) else {
                return refuse(Code::BadInput, format!("{name} is missing"));
            };
            if !field.rule.accepts(value) {
                return refuse(Code::BadInput, format!("{name} is not allowed"));
            }
        }
        Ok(())
    }

    /// The title as an approval shows it, for an input that passes.
    pub fn title(&self, input: &Map<String, Value>) -> Result<String> {
        self.check_input(input)?;
        self.fill(|name| {
            Some(match input.get(name)? {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
        })
    }

    /// Puts each `{field}` in, once: a value with braces stays as it is.
    fn fill(&self, value: impl Fn(&str) -> Option<String>) -> Result<String> {
        let mut out = String::new();
        let mut rest = self.title.as_str();
        while let Some(at) = rest.find(['{', '}']) {
            out.push_str(&rest[..at]);
            let filled = rest[at..].strip_prefix('{').and_then(|after| {
                let (name, tail) = after.split_once('}')?;
                self.input.get(name)?;
                Some((value(name)?, tail))
            });
            let Some((text, tail)) = filled else {
                let detail = "manifest.title may only have {field}s of its input";
                return refuse(Code::BadManifest, detail);
            };
            out.push_str(&text);
            rest = tail;
        }
        out.push_str(rest);
        Ok(out)
    }
}

impl Field {
    fn from_json(value: &Value) -> Result<Self> {
        let known = ["type", "pattern", "enum", "min", "max", "label"];
        let f = Fields::new(value, "input", &known)?;
        let has = |name| f.opt(name).is_some();
        let (texts, ints) = (has("pattern") || has("enum"), has("min") || has("max"));
        let rule = match f.text("type")? {
            "string" if !ints => match (f.opt("pattern"), f.opt("enum")) {
                (Some(_), None) => Rule::Pattern(pattern(f.text("pattern")?)?),
                (None, Some(_)) => Rule::OneOf(f.full_list("enum", is_input_text)?),
                _ => return f.bad("type", "a string with a pattern or an enum"),
            },
            "int" if !texts => match (f.get("min")?.as_i64(), f.get("max")?.as_i64()) {
                (Some(min), Some(max)) if min <= max => Rule::Int { min, max },
                _ => return f.bad("min", "a whole number, at most max"),
            },
            "bool" if !texts && !ints => Rule::Bool,
            _ => return f.bad("type", "string, int or bool, with only its own rules"),
        };
        let label = f.shaped("label", is_label, "a short plain name")?.into();
        Ok(Self { label, rule })
    }
}

impl Rule {
    pub fn accepts(&self, value: &Value) -> bool {
        match (self, value) {
            (Rule::Pattern(p), Value::String(s)) => is_input_text(s) && p.is_match(s),
            (Rule::OneOf(list), Value::String(s)) => list.contains(s),
            (Rule::Int { min, max }, Value::Number(n)) => {
                n.as_i64().is_some_and(|n| (*min..=*max).contains(&n))
            }
            (Rule::Bool, Value::Bool(_)) => true,
            _ => false,
        }
    }
}

/// `does`: what a listed step does, for the person who approves it.
fn words(f: &Fields, steps: &[String]) -> Result<BTreeMap<String, String>> {
    let one = |(step, says): (&String, &Value)| {
        let says = says.as_str().filter(|s| is_label(s))?;
        steps.contains(step).then(|| (step.clone(), says.into()))
    };
    match f.object("does")?.iter().map(one).collect() {
        Some(all) => Ok(all),
        None => f.bad("does", "a short plain line for a step it lists"),
    }
}

fn is_input_text(s: &str) -> bool {
    s.len() <= MAX_TEXT && is_plain(s)
}

/// Compiles a pattern that means the same to Rust, JavaScript and Swift.
/// What they read differently is refused: `(?…)` other than `(?:…)`, set
/// operations inside a class, and a backslash before anything but the
/// characters it is needed for (`\d` differs, and `\<` is a word edge here).
fn pattern(p: &str) -> Result<Regex> {
    let bad = |why: &str| refuse(Code::BadManifest, format!("a pattern {why}"));
    if p.len() > 200 || !p.is_ascii() || !is_plain(p) {
        return bad("is at most 200 plain ASCII characters");
    }
    let mut chars = p.chars();
    while let Some(c) = chars.next() {
        if c == '\\' && !chars.next().is_some_and(|c| r"^$\.*+?()[]{}|/".contains(c)) {
            return bad(r"has a backslash only before one of ^ $ \ . * + ? ( ) [ ] { } | /");
        }
    }
    if p.replace("(?:", "(").contains("(?")
        || ["[[", "[:", "&&", "--", "~~"].iter().any(|s| p.contains(s))
    {
        return bad("uses only plain groups and classes");
    }
    // By itself first: `a)|(b` would only compile once wrapped.
    let build = |p: &str| RegexBuilder::new(p).size_limit(MAX_PATTERN).build();
    build(p)
        .and_then(|_| build(&format!("^(?:{p})$")))
        .or_else(|_| bad("doesn't compile, or is too big"))
}
