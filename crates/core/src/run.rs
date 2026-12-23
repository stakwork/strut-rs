//! Runs a workflow: each step once those it depends on are over, `when` and
//! skipping as in strut's `src/runner.ts`, inside fixed bounds.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use tokio::task::{Id, JoinError, JoinSet};

use crate::core_steps::{self, KINDS};
use crate::expr::{self, Budget, Scope};
use crate::flow::{self, Call, Workflow};
use crate::step::{Grant, Secret, Secrets, Step, StepCtx, StepError};
use crate::val::Val;

#[derive(Clone, Debug)]
pub struct Limits {
    pub run_time: Duration,
    /// One step's output, or the run's, as JSON.
    pub output_bytes: usize,
    pub loop_items: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            run_time: Duration::from_secs(300),
            // A step may give what it saw twice, each up to 1 MiB.
            output_bytes: 2 * 1024 * 1024,
            loop_items: 1000,
        }
    }
}

const MAX_CONCURRENCY: usize = 16;

/// One line of the run log. The engine has checked that `output` and `error`
/// hold no secret the run opened.
#[derive(Clone, Debug, Serialize)]
pub struct Event {
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// `workflow`, `workflow/step` or `workflow/step#2`.
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub trait RunLog: Send + Sync {
    fn event(&self, event: &Event);
}

/// Who a run is for and what it may reach.
pub struct RunOptions {
    pub run_id: String,
    pub grant: Grant,
    pub secrets: Arc<dyn Secrets>,
    pub log: Arc<dyn RunLog>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunError {
    /// Where it failed, as in the run log.
    pub path: String,
    pub error: StepError,
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.error)
    }
}

impl std::error::Error for RunError {}

/// The step types this program has, and the bounds on a run.
pub struct Engine {
    steps: HashMap<&'static str, Arc<dyn Step>>,
    limits: Limits,
}

impl Engine {
    /// Panics on two steps of one type: that is a mistake in the program.
    pub fn new(steps: Vec<Arc<dyn Step>>, limits: Limits) -> Self {
        let mut map = HashMap::new();
        for s in steps {
            let kind = s.kind();
            assert!(
                !KINDS.contains(&kind) && map.insert(kind, s).is_none(),
                "two steps are of type {kind}"
            );
        }
        Self { steps: map, limits }
    }

    /// Whether a step type is here and changes nothing (`Step::looks`).
    pub fn looks(&self, kind: &str) -> bool {
        KINDS.contains(&kind) || self.steps.get(kind).is_some_and(|s| s.looks())
    }

    /// Whether a step here counts `unit` (`Step::counts`).
    pub fn counts(&self, unit: &str) -> bool {
        self.steps.values().any(|s| s.counts().contains(&unit))
    }

    /// Reads a workflow's YAML, or says what in it can't run here.
    pub fn load(&self, yaml: &str) -> Result<Workflow, String> {
        flow::load(yaml, &|kind| {
            KINDS.contains(&kind) || self.steps.contains_key(kind)
        })
    }

    /// Runs it to the end and gives the last step's output; null when that
    /// step was skipped.
    pub async fn run(
        self: &Arc<Self>,
        workflow: &Arc<Workflow>,
        input: &Value,
        options: RunOptions,
    ) -> Result<Value, RunError> {
        let secrets = Arc::new(Watched {
            inner: options.secrets,
            opened: Mutex::default(),
        });
        let exec = Arc::new(Exec {
            engine: self.clone(),
            workflow: workflow.clone(),
            input: input.into(),
            run_id: options.run_id,
            grant: options.grant,
            secrets,
            log: options.log,
        });
        let name = &workflow.name;
        let started = Instant::now();
        exec.log(Event::new("run.start", name));
        // Dropping the future stops every step still going.
        let result = match tokio::time::timeout(self.limits.run_time, exec.steps()).await {
            Ok(r) => r.and_then(|v| {
                exec.checked(&v)
                    .map_err(|error| RunError::new(name.as_str(), error))
            }),
            Err(_) => Err(RunError::new(
                name.as_str(),
                StepError::new(
                    "timeout",
                    format!(
                        "The run took over {} s and was stopped; what it had begun may still happen",
                        self.limits.run_time.as_secs()
                    ),
                ),
            )),
        };
        exec.log(match &result {
            Ok(_) => Event::new("run.end", name).took(started),
            Err(e) => Event::new("run.error", name).took(started).failed(&e.error),
        });
        result
    }
}

impl RunError {
    fn new(path: impl Into<String>, error: StepError) -> Self {
        Self {
            path: path.into(),
            error,
        }
    }
}

impl Event {
    fn new(kind: &'static str, path: &str) -> Self {
        Self {
            kind,
            path: path.into(),
            step_type: None,
            duration_ms: None,
            output: None,
            error: None,
        }
    }

    fn of(kind: &'static str, path: &str, step_type: &str) -> Self {
        Self {
            step_type: Some(step_type.into()),
            ..Self::new(kind, path)
        }
    }

    fn took(mut self, since: Instant) -> Self {
        self.duration_ms = Some(since.elapsed().as_millis() as u64);
        self
    }

    fn failed(mut self, e: &StepError) -> Self {
        self.error = Some(e.to_string());
        self
    }
}

/// Remembers which secrets a run opened, so none can leave in an output or
/// an error: a step's mistake then fails the step instead.
struct Watched {
    inner: Arc<dyn Secrets>,
    opened: Mutex<Vec<String>>,
}

impl Secrets for Watched {
    fn open(&self, name: &str, step_kind: &str) -> Result<Secret, StepError> {
        let secret = self.inner.open(name, step_kind)?;
        let mut opened = self.opened.lock().unwrap_or_else(PoisonError::into_inner);
        let value = secret.expose();
        if !value.is_empty() && !opened.iter().any(|v| v == value) {
            opened.push(value.into());
        }
        Ok(secret)
    }
}

impl Watched {
    fn in_text(&self, s: &str) -> bool {
        let opened = self.opened.lock().unwrap_or_else(PoisonError::into_inner);
        opened.iter().any(|secret| s.contains(secret.as_str()))
    }

    fn in_json(&self, v: &Value) -> bool {
        match v {
            Value::String(s) => self.in_text(s),
            Value::Array(a) => a.iter().any(|v| self.in_json(v)),
            Value::Object(o) => o.iter().any(|(k, v)| self.in_text(k) || self.in_json(v)),
            Value::Number(n) => self.in_text(&n.to_string()),
            _ => false,
        }
    }
}

/// One run.
struct Exec {
    engine: Arc<Engine>,
    workflow: Arc<Workflow>,
    input: Val,
    run_id: String,
    grant: Grant,
    secrets: Arc<Watched>,
    log: Arc<dyn RunLog>,
}

enum State {
    Waiting,
    Running,
    Skipped,
    Done(Val),
    Failed(RunError),
}

impl Exec {
    fn log(&self, event: Event) {
        self.log.event(&event);
    }

    /// Runs every step. As in strut, one that fails stops only those that
    /// wait for it; the run then fails with the first in the file's order.
    async fn steps(self: &Arc<Self>) -> Result<Val, RunError> {
        let steps = &self.workflow.steps;
        let mut states: Vec<State> = steps.iter().map(|_| State::Waiting).collect();
        let mut running = JoinSet::new();
        let mut ids: HashMap<Id, usize> = HashMap::new();
        loop {
            // Skipping or failing one step can settle others, so go round
            // until nothing changes.
            let mut changed = true;
            while std::mem::take(&mut changed) {
                for (i, step) in steps.iter().enumerate() {
                    if !matches!(states[i], State::Waiting) {
                        continue;
                    }
                    let Some(next) = ready(&states, &step.depends, step.when) else {
                        continue;
                    };
                    changed = true;
                    if matches!(next, State::Running) {
                        let scope = self.scope(&states, &step.upstream);
                        let task = self.clone().step(i, scope);
                        ids.insert(running.spawn(task).id(), i);
                    } else if matches!(next, State::Skipped) {
                        let path = self.path(i);
                        self.log(Event::of("step.skipped", &path, &step.call.kind));
                    }
                    states[i] = next;
                }
            }
            let Some(done) = running.join_next_with_id().await else {
                break;
            };
            let (id, result) = match done {
                Ok((id, r)) => (id, r),
                Err(e) => (e.id(), Err(crashed(&e))),
            };
            let Some(i) = ids.remove(&id) else { continue };
            states[i] = match result {
                Ok(v) => State::Done(v),
                Err(e) => State::Failed(RunError::new(self.path(i), e)),
            };
        }
        let mut last = Val::Undef;
        for state in states {
            match state {
                State::Failed(e) => return Err(e),
                State::Done(v) => last = v,
                _ => last = Val::Undef,
            }
        }
        Ok(last)
    }

    fn path(&self, i: usize) -> String {
        format!("{}/{}", self.workflow.name, self.workflow.steps[i].id)
    }

    fn scope(&self, states: &[State], upstream: &[usize]) -> HashMap<String, Val> {
        let mut scope = HashMap::from([
            ("input".into(), self.input.clone()),
            ("params".into(), self.workflow.params.clone()),
            ("$runId".into(), Val::from(self.run_id.as_str())),
        ]);
        for d in upstream {
            let v = match &states[*d] {
                State::Done(v) => v.clone(),
                _ => Val::Undef,
            };
            scope.insert(self.workflow.steps[*d].id.clone(), v);
        }
        scope
    }

    async fn step(
        self: Arc<Self>,
        i: usize,
        scope: HashMap<String, Val>,
    ) -> Result<Val, StepError> {
        let def = &self.workflow.steps[i];
        let path = self.path(i);
        let started = Instant::now();
        self.log(Event::of("step.start", &path, &def.call.kind));
        let result = match &def.call.body {
            Some(body) => self.foreach(&def.id, &def.call, body, scope).await,
            None => {
                let config = resolve(&def.call.config, &Scope::Root(&scope));
                match config {
                    Ok(config) => self.call(&def.call.kind, config, def.id.clone()).await,
                    Err(e) => Err(e),
                }
            }
        };
        self.finish(&path, &def.call.kind, started, result)
    }

    /// Checks a step's outcome and logs it.
    fn finish(
        &self,
        path: &str,
        kind: &str,
        started: Instant,
        result: Result<Val, StepError>,
    ) -> Result<Val, StepError> {
        let result = result.and_then(|v| Ok((self.checked(&v)?, v)));
        match result {
            Ok((json, v)) => {
                let mut event = Event::of("step.end", path, kind).took(started);
                event.output = Some(json);
                self.log(event);
                Ok(v)
            }
            Err(mut e) => {
                if self.secrets.in_text(&e.message) {
                    e.message = "The step failed, and its error held a secret".into();
                }
                self.log(Event::of("step.error", path, kind).took(started).failed(&e));
                Err(e)
            }
        }
    }

    /// An output as JSON, if it is small enough and holds no secret.
    fn checked(&self, v: &Val) -> Result<Value, StepError> {
        let json = v.to_json().map_err(|e| {
            StepError::new(
                "bad_output",
                format!("The output has a value JSON can't hold: {e}"),
            )
        })?;
        let cap = self.engine.limits.output_bytes;
        if json.to_string().len() > cap {
            return Err(StepError::new(
                "output_too_large",
                format!("The output is over {cap} bytes"),
            ));
        }
        if self.secrets.in_json(&json) {
            return Err(StepError::new(
                "secret_in_output",
                "The output held a secret",
            ));
        }
        Ok(json)
    }

    async fn call(&self, kind: &str, config: Val, step_id: String) -> Result<Val, StepError> {
        let Val::Obj(fields) = &config else {
            return Err(StepError::new("bad_config", "the config must be a mapping"));
        };
        let Some(step) = self.engine.steps.get(kind) else {
            return core_steps::run(kind, fields).await;
        };
        let ctx = StepCtx {
            workflow: self.workflow.name.clone(),
            run_id: self.run_id.clone(),
            step_id,
            grant: self.grant.clone(),
            secrets: self.secrets.clone(),
        };
        let config = config.to_json().map_err(expression)?;
        Ok((&step.run(&ctx, config).await?).into())
    }

    /// Runs the body for each item, `concurrency` at a time, and gives the
    /// outputs in the items' order. After a failure no more are started.
    async fn foreach(
        self: &Arc<Self>,
        id: &str,
        call: &Call,
        body: &Arc<Call>,
        scope: HashMap<String, Val>,
    ) -> Result<Val, StepError> {
        let Val::Obj(config) = &call.config else {
            return Err(StepError::new("bad_config", "the config must be a mapping"));
        };
        let get = |key: &str| match config.get(key) {
            Some(v) => resolve(v, &Scope::Root(&scope)),
            None => Ok(Val::Null),
        };
        let number = |v: Val| v.to_num(&Budget::new()).map_err(expression);
        let most = self.engine.limits.loop_items;
        let too_many = |n: f64, max: f64| {
            StepError::new(
                "too_many_items",
                format!("{n} items is over the limit of {max}"),
            )
        };
        let items = match get("items")? {
            Val::Arr(a) if a.len() <= most => a,
            Val::Arr(a) => return Err(too_many(a.len() as f64, most as f64)),
            Val::Num(n) if n >= 0.0 && n.fract() == 0.0 => {
                if n > most as f64 {
                    return Err(too_many(n, most as f64));
                }
                Arc::new((0..n as usize).map(|i| Val::Num(i as f64)).collect())
            }
            v => {
                return Err(StepError::new(
                    "bad_config",
                    format!(
                        "foreach needs `items` to be a list or a whole number, got {}",
                        v.type_of()
                    ),
                ));
            }
        };
        if config.get("maxIterations").is_some_and(|v| !v.is_nullish()) {
            let max = number(get("maxIterations")?)?;
            if items.len() as f64 > max {
                return Err(too_many(items.len() as f64, max));
            }
        }
        // As in strut: what isn't a number of 1 or more means one at a time.
        let width = number(get("concurrency")?)?.floor().max(1.0) as usize;
        let width = width.min(MAX_CONCURRENCY);

        let scope = Arc::new(scope);
        let mut results = vec![Val::Undef; items.len()];
        let mut failed: Option<(usize, StepError)> = None;
        let mut size = 0;
        let mut next = 0;
        let mut running = JoinSet::new();
        let mut ids: HashMap<Id, usize> = HashMap::new();
        loop {
            while failed.is_none() && running.len() < width && next < items.len() {
                let (exec, body, scope) = (self.clone(), body.clone(), scope.clone());
                let (i, item, step_id) = (next, items[next].clone(), format!("{id}#{next}"));
                let task = running.spawn(async move {
                    let path = format!("{}/{step_id}", exec.workflow.name);
                    let started = Instant::now();
                    exec.log(Event::of("step.start", &path, &body.kind));
                    let config = {
                        let root = Scope::Root(&scope);
                        let with_item = Scope::Bind("$current", item, &root);
                        let with_index = Scope::Bind("$index", Val::Num(i as f64), &with_item);
                        resolve(&body.config, &with_index)
                    };
                    let result = match config {
                        Ok(config) => exec.call(&body.kind, config, step_id).await,
                        Err(e) => Err(e),
                    };
                    let out = exec.finish(&path, &body.kind, started, result)?;
                    let size = exec.checked(&out)?.to_string().len();
                    Ok((out, size))
                });
                ids.insert(task.id(), i);
                next += 1;
            }
            let Some(done) = running.join_next_with_id().await else {
                break;
            };
            let (task, result) = match done {
                Ok((task, r)) => (task, r),
                Err(e) => (e.id(), Err(crashed(&e))),
            };
            let Some(i) = ids.remove(&task) else { continue };
            let result = result.and_then(|(v, bytes)| {
                size += bytes;
                // Checked as it grows, not once it is all in memory.
                if size > self.engine.limits.output_bytes {
                    return Err(StepError::new(
                        "output_too_large",
                        "The list of outputs is too large",
                    ));
                }
                results[i] = v;
                Ok(())
            });
            if let Err(e) = result
                && failed.as_ref().is_none_or(|(at, _)| i < *at)
            {
                failed = Some((i, e));
            }
        }
        match failed {
            Some((_, e)) => Err(e),
            None => Ok(Val::Arr(Arc::new(results))),
        }
    }
}

/// What a waiting step does next, or None while it must go on waiting.
fn ready(states: &[State], depends: &[usize], when: Option<bool>) -> Option<State> {
    let deps = || depends.iter().map(|d| &states[*d]);
    if let Some(e) = deps().find_map(|s| match s {
        State::Failed(e) => Some(e.clone()),
        _ => None,
    }) {
        return Some(State::Failed(e));
    }
    if deps().any(|s| matches!(s, State::Waiting | State::Running)) {
        return None;
    }
    let run = match when {
        // A skipped gate matches neither true nor false.
        Some(want) => deps().any(|s| matches!(s, State::Done(Val::Bool(b)) if *b == want)),
        None => depends.is_empty() || !deps().all(|s| matches!(s, State::Skipped)),
    };
    Some(if run { State::Running } else { State::Skipped })
}

fn resolve(config: &Val, scope: &Scope<'_>) -> Result<Val, StepError> {
    expr::resolve(config, scope, &Budget::new()).map_err(expression)
}

fn expression(e: expr::ExprError) -> StepError {
    StepError::new("expression", e.0)
}

/// A step that panicked. What it said is left out: it could hold anything.
fn crashed(_: &JoinError) -> StepError {
    StepError::new("crashed", "The step crashed")
}
