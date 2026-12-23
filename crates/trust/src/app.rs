//! strut-run as an app of Baklava: its terms, its kinds of action, and
//! what every layer must allow (docs/FORMATS.md; section 9 of the spec in
//! `vendor/baklava/SPEC.md`).
//!
//! All of it runs inside a [`Reader`](crate::Reader), which gives the answers.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use baklava::{Action, Alg, App, Lasts, OneLayer, Rules, Terms};
use serde_json::{Map, Value};

use crate::draft::Draft;
use crate::error::{Refusal, Result, refuse};
use crate::json::{MAX_BYTES, is_field_name, is_label, is_name};
use crate::macs::Macs;
use crate::reader::Standing;
use crate::seal::SealedSecret;
use crate::workflow::Workflow;
use crate::{Code, Kind};

/// The `app` of every grant.
pub const APP: &str = "strut-run";
/// The longest a request may last, in seconds.
pub const REQUEST_LASTS: u64 = 600;
/// The same for a workflow or a secret.
pub const STANDING_LASTS: u64 = 365 * 86_400;

/// The most of each unit one run may use, such as `sats`.
pub type Limits = BTreeMap<String, u64>;

/// The workflows this server has, by name.
pub type Workflows = BTreeMap<String, Arc<Standing<Workflow>>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Look,
    Fix,
    Author,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Look => "look",
            Level::Fix => "fix",
            Level::Author => "author",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Level::Look, Level::Fix, Level::Author]
            .into_iter()
            .find(|l| l.as_str() == s)
    }
}

/// The terms of one layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allows {
    /// A name for people, in the words of whoever signed the layer.
    pub who: String,
    pub servers: Vec<String>,
    pub levels: Vec<Level>,
    /// `None`: any workflow.
    pub workflows: Option<Vec<String>>,
    /// Empty: no limit.
    pub limits: Limits,
}

/// The smallest limit any of `all` sets, for each unit that has one.
pub fn tightest<'a>(all: impl IntoIterator<Item = &'a Limits>) -> Limits {
    let mut out = Limits::new();
    for (unit, most) in all.into_iter().flatten() {
        let least = out.entry(unit.clone()).or_insert(*most);
        *least = (*least).min(*most);
    }
    out
}

/// The body of an action, read.
#[derive(Clone, Debug)]
pub enum Ask {
    Request {
        workflow: Arc<Standing<Workflow>>,
        input: Map<String, Value>,
    },
    /// Its name. The rest is read only once its signer may write it: that can
    /// cost seconds, and anyone with a permission could make a runner do it.
    Workflow(String),
    Secret(SealedSecret),
    Macs(Macs),
}

pub(crate) struct StrutRun {
    pub server: String,
    /// The one kind that belongs where the bytes were found.
    pub takes: Kind,
    /// What a request may be for.
    pub workflows: Workflows,
}

impl App for StrutRun {
    type Terms = Allows;
    type Ask = Ask;
    type No = Refusal;

    fn rules(&self) -> Rules<'_> {
        Rules {
            name: APP,
            algs: Alg::ALL,
            types: match self.takes {
                Kind::Request => &[("request", Lasts::Once(REQUEST_LASTS))],
                Kind::Workflow => &[("workflow", Lasts::Standing(STANDING_LASTS))],
                Kind::Secret => &[("secret", Lasts::Standing(STANDING_LASTS))],
                Kind::Macs => &[("macs", Lasts::Standing(STANDING_LASTS))],
            },
            list_bytes: MAX_BYTES,
            // The store can hold a list back. Short grants are what helps.
            list_age: None,
        }
    }

    fn terms(&self, t: &mut Terms) -> baklava::Result<Allows> {
        let who = |v: &Value| v.as_str().filter(|s| is_label(s)).map(String::from);
        let levels = |v: &Value| {
            let names = names(v, |s| Level::parse(s).is_some())?;
            names.iter().map(|l| Level::parse(l)).collect()
        };
        Ok(Allows {
            who: needed("who", t.take("who", who)?)?,
            servers: needed("servers", t.take("servers", |v| names(v, is_name))?)?,
            levels: needed("levels", t.take("levels", levels)?)?,
            workflows: t.take("workflows", |v| names(v, is_name))?,
            limits: t.take("limits", limits)?.unwrap_or_default(),
        })
    }

    fn ask(&self, action: &Action) -> Result<Ask> {
        // Of the kind it takes: the rules name no other.
        match self.takes {
            Kind::Workflow => {
                let name = action.body.get("name").and_then(Value::as_str);
                return match name.filter(|n| is_name(n)) {
                    Some(name) => Ok(Ask::Workflow(name.into())),
                    None => refuse(Code::Malformed, "a workflow has a name"),
                };
            }
            Kind::Secret => {
                return SealedSecret::from_body(&self.server, &action.body).map(Ask::Secret);
            }
            Kind::Macs => return Macs::from_body(&action.body).map(Ask::Macs),
            Kind::Request => {}
        }
        let draft = Draft::of(action)?;
        let Some(workflow) = self.workflows.get(&draft.workflow) else {
            return refuse(Code::UnknownWorkflow, "this server has no such workflow");
        };
        draft.check_version(workflow)?;
        Ok(Ask::Request {
            workflow: workflow.clone(),
            input: draft.input,
        })
    }

    fn judge(&self, layer: &OneLayer<Allows>, ask: &Ask) -> Result<()> {
        let (level, workflow) = match ask {
            Ask::Request { workflow, .. } => (workflow.manifest.level, Some(&workflow.name)),
            Ask::Workflow(name) => (Level::Author, Some(name)),
            Ask::Secret(_) | Ask::Macs(_) => (Level::Author, None),
        };
        let Allows {
            who,
            servers,
            levels,
            workflows,
            ..
        } = &layer.terms;
        if !servers.contains(&self.server) {
            let detail = format!("the permission of {who} doesn't cover this server");
            return refuse(Code::WrongServer, detail);
        }
        if !levels.contains(&level) {
            let detail = format!("{who} may not {}", level.as_str());
            return refuse(Code::LevelNotAllowed, detail);
        }
        // Nothing else is about one workflow, so a list of them can't allow it.
        if let Some(only) = workflows
            && !workflow.is_some_and(|w| only.contains(w))
        {
            let detail = format!("{who} is limited to other workflows");
            return refuse(Code::WorkflowNotAllowed, detail);
        }
        Ok(())
    }
}

fn needed<T>(name: &str, term: Option<T>) -> baklava::Result<T> {
    term.ok_or_else(|| {
        baklava::Refusal::new(baklava::Code::Malformed, format!("a layer lacks {name}"))
    })
}

/// A list that isn't empty, of names `ok` accepts, with no repeats.
fn names(value: &Value, ok: fn(&str) -> bool) -> Option<Vec<String>> {
    let mut seen = BTreeSet::new();
    let one = |v: &Value| {
        let name = v.as_str().filter(|s| ok(s))?.to_string();
        seen.insert(name.clone()).then_some(name)
    };
    let all: Vec<_> = value.as_array()?.iter().map(one).collect::<Option<_>>()?;
    (!all.is_empty()).then_some(all)
}

/// `{ "sats": 50000 }`: at least one unit, each above 0.
fn limits(value: &Value) -> Option<Limits> {
    let one = |(unit, most): (&String, &Value)| {
        let most = most.as_u64().filter(|m| *m > 0 && is_field_name(unit))?;
        Some((unit.clone(), most))
    };
    let all: Limits = value.as_object()?.iter().map(one).collect::<Option<_>>()?;
    (!all.is_empty()).then_some(all)
}
