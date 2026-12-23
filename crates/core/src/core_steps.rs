//! strut's own small steps (`if`, `wait`, `log`), and our `state/*`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Map, Value};

use crate::step::{Step, StepCtx, StepError};
use crate::val::{Map as Fields, Val};

pub(crate) const KINDS: &[&str] = &["if", "foreach", "wait", "log"];

/// The config fields of the steps the engine runs itself.
pub(crate) fn fields(kind: &str) -> Option<&'static [&'static str]> {
    Some(match kind {
        "if" => &["cond"],
        "foreach" => &["items", "body", "maxIterations", "concurrency"],
        "wait" => &["durationMs", "message"],
        "log" => &["message", "level"],
        _ => return None,
    })
}

/// strut's schemas for these steps. A field that came out undefined counts
/// as not there.
pub(crate) fn check(kind: &str, config: &Fields) -> Result<(), String> {
    let get = |k: &str| config.get(k).filter(|v| !matches!(v, Val::Undef));
    match kind {
        // One that came out undefined is false; one never written is a mistake.
        "if" if config.get("cond").is_none() => Err("if needs a `cond`".into()),
        "wait" => {
            let whole = |n: f64| n.fract() == 0.0 && (0.0..=9_007_199_254_740_991.0).contains(&n);
            if !matches!(get("durationMs"), None | Some(Val::Num(_)))
                || matches!(get("durationMs"), Some(Val::Num(n)) if !whole(*n))
            {
                return Err("wait: `durationMs` must be a whole number, 0 or more".into());
            }
            match get("message") {
                None | Some(Val::Str(_)) => Ok(()),
                _ => Err("wait: `message` must be text".into()),
            }
        }
        "log" => match (get("message"), get("level")) {
            (Some(Val::Str(_)), None) => Ok(()),
            (Some(Val::Str(_)), Some(Val::Str(l))) if matches!(&**l, "info" | "warn" | "error") => {
                Ok(())
            }
            (Some(Val::Str(_)), _) => Err("log: `level` must be info, warn or error".into()),
            _ => Err("log: `message` must be text".into()),
        },
        _ => Ok(()),
    }
}

/// Runs `if`, `wait` or `log`.
pub(crate) async fn run(kind: &str, config: &Fields) -> Result<Val, StepError> {
    check(kind, config).map_err(|e| StepError::new("bad_config", e))?;
    let get = |k: &str| config.get(k).cloned().unwrap_or(Val::Undef);
    Ok(match kind {
        "if" => Val::Bool(get("cond").truthy()),
        "wait" => {
            let ms = match get("durationMs") {
                Val::Num(n) => n,
                _ => 1000.0,
            };
            tokio::time::sleep(Duration::from_millis(ms as u64)).await;
            let out = [
                ("waited".into(), Val::Num(ms)),
                ("message".into(), get("message")),
            ];
            Val::Obj(Arc::new(out.into_iter().collect()))
        }
        // The run log keeps every output, so this is all there is to do.
        _ => get("message"),
    })
}

/// Values a workflow keeps between its runs.
pub trait StateStore: Send + Sync {
    fn get(&self, workflow: &str, key: &str) -> Result<Option<Value>, StepError>;
    fn set(&self, workflow: &str, key: &str, value: &Value) -> Result<(), StepError>;
}

/// `state/get`: the value, or null before the first `state/set`. With
/// `workflow`, another workflow's value, to read only.
pub struct StateGet(pub Arc<dyn StateStore>);
/// `state/set`: keeps the value and returns it.
pub struct StateSet(pub Arc<dyn StateStore>);

fn bad(message: &str) -> StepError {
    StepError::new("bad_config", message)
}

/// A step's config, which must have a good `key` and no field but these.
fn state_config(config: Value, known: &[&str]) -> Result<(String, Map<String, Value>), StepError> {
    let Value::Object(mut o) = config else {
        return Err(bad("the config must be a mapping"));
    };
    let key = match o.remove("key") {
        Some(Value::String(k)) if is_state_key(&k) => k,
        _ => return Err(bad("`key` must be 1 to 64 of a-z, 0-9, _ and -")),
    };
    match o.keys().find(|k| !known.contains(&k.as_str())) {
        Some(k) => Err(bad(&format!("`{k}` is not supported"))),
        None => Ok((key, o)),
    }
}

/// A workflow's name, as docs/FORMATS.md has it. It may become a file's name.
pub(crate) fn is_workflow_name(s: &str) -> bool {
    (1..=40).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// A key may become a file's name.
fn is_state_key(k: &str) -> bool {
    (1..=64).contains(&k.len())
        && k.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

#[async_trait]
impl Step for StateGet {
    fn kind(&self) -> &'static str {
        "state/get"
    }

    fn looks(&self) -> bool {
        true
    }

    async fn run(&self, ctx: &StepCtx, config: Value) -> Result<Value, StepError> {
        let (key, rest) = state_config(config, &["workflow"])?;
        // `flow.rs` has checked that the YAML spells the name out.
        let workflow = match rest.get("workflow") {
            None => &ctx.workflow,
            Some(Value::String(w)) if is_workflow_name(w) => w,
            Some(_) => return Err(bad("`workflow` must be a workflow's name")),
        };
        Ok(self.0.get(workflow, &key)?.unwrap_or(Value::Null))
    }
}

#[async_trait]
impl Step for StateSet {
    fn kind(&self) -> &'static str {
        "state/set"
    }

    fn looks(&self) -> bool {
        true
    }

    async fn run(&self, ctx: &StepCtx, config: Value) -> Result<Value, StepError> {
        let (key, mut rest) = state_config(config, &["value"])?;
        let value = rest
            .remove("value")
            .ok_or_else(|| bad("state/set needs a `value`"))?;
        self.0.set(&ctx.workflow, &key, &value)?;
        Ok(value)
    }
}
