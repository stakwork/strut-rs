//! What the engine adds to strut's rules: refusals at load, bounds, secrets.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::{Value, json};
use sr_core::*;

/// Does what its config says, to stand in for any step.
#[derive(Default)]
struct Probe {
    now: AtomicUsize,
    most: AtomicUsize,
}

#[async_trait]
impl Step for Probe {
    fn kind(&self) -> &'static str {
        "test/probe"
    }

    async fn run(&self, ctx: &StepCtx, config: Value) -> Result<Value, StepError> {
        match config["do"].as_str().unwrap_or_default() {
            "leak" => {
                Ok(json!({ "a": [format!("x{}y", ctx.secrets.open("s", self.kind())?.expose())] }))
            }
            "leak key" => Ok(json!({ ctx.secrets.open("s", self.kind())?.expose(): 1 })),
            "leak error" => {
                let s = ctx.secrets.open("s", self.kind())?;
                Err(StepError::new("node", format!("bad rune {}", s.expose())))
            }
            "use" => Ok(json!(ctx.secrets.open("s", self.kind())?.expose().len())),
            "panic" => panic!("on purpose"),
            "big" => Ok(json!("x".repeat(600))),
            "ctx" => Ok(json!([
                ctx.workflow,
                ctx.run_id,
                ctx.step_id,
                ctx.grant.limit("sats")
            ])),
            "count" => {
                let now = self.now.fetch_add(1, Ordering::SeqCst) + 1;
                self.most.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(5)).await;
                self.now.fetch_sub(1, Ordering::SeqCst);
                Ok(Value::Null)
            }
            _ => Ok(config["value"].clone()),
        }
    }
}

struct OneSecret;
impl Secrets for OneSecret {
    fn open(&self, name: &str, kind: &str) -> Result<Secret, StepError> {
        if (name, kind) != ("s", "test/probe") {
            return Err(StepError::new("secret_refused", "Not yours"));
        }
        Ok(Secret::new("hunter2".into(), Value::Null))
    }
}

#[derive(Default)]
struct Memory(Mutex<HashMap<(String, String), Value>>);
impl StateStore for Memory {
    fn get(&self, workflow: &str, key: &str) -> Result<Option<Value>, StepError> {
        let all = self.0.lock().unwrap();
        Ok(all.get(&(workflow.into(), key.into())).cloned())
    }
    fn set(&self, workflow: &str, key: &str, value: &Value) -> Result<(), StepError> {
        let mut all = self.0.lock().unwrap();
        all.insert((workflow.into(), key.into()), value.clone());
        Ok(())
    }
}

#[derive(Default)]
struct Log(Mutex<String>);
impl RunLog for Log {
    fn event(&self, event: &Event) {
        let mut all = self.0.lock().unwrap();
        all.push_str(&(serde_json::to_string(event).unwrap() + "\n"));
    }
}

struct Rig {
    engine: Arc<Engine>,
    probe: Arc<Probe>,
    log: Arc<Log>,
}

fn rig() -> Rig {
    let state = Arc::new(Memory::default());
    let probe = Arc::new(Probe::default());
    let limits = Limits {
        run_time: Duration::from_millis(500),
        output_bytes: 1000,
        loop_items: 50,
    };
    let steps: Vec<Arc<dyn Step>> = vec![
        probe.clone(),
        Arc::new(StateGet(state.clone())),
        Arc::new(StateSet(state)),
    ];
    Rig {
        engine: Arc::new(Engine::new(steps, limits)),
        probe,
        log: Arc::default(),
    }
}

impl Rig {
    async fn run(&self, steps: &str) -> Result<Value, RunError> {
        self.run_as("w", steps).await
    }

    async fn run_as(&self, name: &str, steps: &str) -> Result<Value, RunError> {
        let workflow = self.engine.load(&format!("name: {name}\nsteps:\n{steps}"));
        let options = RunOptions {
            run_id: "r1".into(),
            grant: Grant::new([("sats".into(), 5)].into()),
            secrets: Arc::new(OneSecret),
            log: self.log.clone(),
        };
        let input = json!({ "n": 7 });
        self.engine
            .run(&Arc::new(workflow.unwrap()), &input, options)
            .await
    }

    async fn fails(&self, steps: &str) -> &'static str {
        self.run(steps).await.unwrap_err().error.code
    }
}

fn probe(what: &str) -> String {
    format!("  - {{ id: p, type: test/probe, config: {{ do: {what} }} }}\n")
}

#[test]
fn refuses_what_it_does_not_run() {
    let engine = rig().engine;
    let step = |s: &str| {
        format!("name: w\nsteps:\n  - {{ id: a, type: log, config: {{ message: x }} }}\n  - {s}\n")
    };
    for (yaml, why) in [
        ("steps: [{ id: a, type: log }]".into(), "needs a `name`"),
        ("name: w".into(), "`steps` must be a list"),
        ("name: w\nsteps: []".into(), "1 to 100 steps"),
        (
            "name: w\ninput: {}\nsteps: []".into(),
            "`input` is not supported",
        ),
        (
            "name: w\nsealed: true\nsteps: []".into(),
            "`sealed` is not supported",
        ),
        (
            "name: w\nparams: [1]\nsteps: []".into(),
            "`params` must be a mapping",
        ),
        ("name: w\nsteps:\n  - &x { id: a }".into(), "anchors"),
        ("name: w\nsteps: !!seq []".into(), "tags"),
        (
            format!("name: w\nsteps: {}{}", "[".repeat(99), "]".repeat(99)),
            "nested too deeply",
        ),
        (step("{ id: b, type: exec }"), "`exec` is not supported"),
        (step("{ id: b, type: http }"), "`http` is not supported"),
        (
            step("{ id: b, type: subflow }"),
            "`subflow` is not supported",
        ),
        (step("{ id: b, type: loop }"), "`loop` is not supported"),
        (step("{ id: b, type: log@v2 }"), "`log@v2` is not supported"),
        (
            step("{ id: b, type: log, options: { retry: { max: 1 } } }"),
            "`options` is not supported",
        ),
        (step("{ id: a, type: log }"), "Two steps"),
        (step("{ id: a-b, type: log }"), "letters, digits"),
        (step("{ id: input, type: log }"), "can't be a step's name"),
        (
            step("{ id: __proto__, type: log }"),
            "can't be a step's name",
        ),
        (step("{ id: b, type: log, depends: z }"), "not a step"),
        (
            step("{ id: b, type: log, config: { message: x }, depends: b }"),
            "waits for itself",
        ),
        (
            step("{ id: b, type: log, config: { message: x }, depends: [], when: true }"),
            "needs a step to depend on",
        ),
        (step("{ id: b, type: log, when: 'yes' }"), "true or false"),
        (
            step("{ id: b, type: log, config: { message: x, to: y } }"),
            "`to` is not supported",
        ),
        (
            step("{ id: b, type: log, config: { message: 5 } }"),
            "must be text",
        ),
        (
            step("{ id: b, type: log, config: { message: x, level: loud } }"),
            "info, warn or error",
        ),
        (
            step("{ id: b, type: wait, config: { durationMs: 1.5 } }"),
            "whole number",
        ),
        (step("{ id: b, type: if }"), "needs a `cond`"),
        (
            step("{ id: b, type: foreach, config: { items: 1 } }"),
            "needs a `body`",
        ),
        (
            step("{ id: b, type: foreach, config: { items: 1, body: { type: exec } } }"),
            "`exec`",
        ),
        (
            step("{ id: b, type: foreach, config: { items: 1, body: { type: log, when: true } } }"),
            "`when`",
        ),
        (
            step("{ id: b, type: foreach, config: { items: 1, body: { type: foreach } } }"),
            "inside a `foreach`",
        ),
        (
            step("{ id: b, type: if, config: { cond: \"{{ a + }}\" } }"),
            "Unexpected token",
        ),
        (
            step("{ id: b, type: if, config: { cond: \"{{ a.map(x => x +) }}\" } }"),
            "Unexpected token",
        ),
        (
            step("{ id: b, type: if, config: { cond: \"{{ a.reverse() }}\" } }"),
            "Unknown method",
        ),
        (
            step("{ id: b, type: if, config: { cond: \"{{ $current }}\" } }"),
            "reads `$current`",
        ),
        (
            step("{ id: b, type: if, config: { cond: \"{{ $job }}\" } }"),
            "reads `$job`",
        ),
        (
            step("{ id: b, type: if, config: { cond: \"{{ a }}\" }, depends: [] }"),
            "reads `a`",
        ),
        (
            step("{ id: b, type: if, config: { cond: {{ a }} } }"),
            "not in quotes",
        ),
        (
            step("{ id: b, type: state/get, config: { key: k, workflow: \"{{ a }}\" } }"),
            "not a template",
        ),
        (
            step("{ id: b, type: state/get, config: { key: k, workflow: ../x } }"),
            "not a template",
        ),
    ] {
        let got = engine.load(&yaml).map(|_| ()).unwrap_err();
        assert!(got.contains(why), "{yaml}\n  want {why}\n  got {got}");
    }
}

#[test]
fn a_cycle_is_refused_and_types_are_listed() {
    let engine = rig().engine;
    let cycle = "name: w\nsteps:\n  - { id: a, type: if, config: { cond: 1 }, depends: b }\n  - { id: b, type: if, config: { cond: 1 }, depends: a }\n";
    assert!(engine.load(cycle).unwrap_err().contains("waits for itself"));
    let w = engine
        .load("name: w\nsteps:\n  - { id: a, type: foreach, config: { items: 2, body: { type: test/probe } } }\n")
        .unwrap();
    assert!(w.step_types().into_iter().eq(["foreach", "test/probe"]));
}

#[tokio::test]
async fn a_secret_never_gets_out() {
    let rig = rig();
    for what in ["leak", "leak key"] {
        assert_eq!(rig.fails(&probe(what)).await, "secret_in_output");
    }
    let e = rig.run(&probe("leak error")).await.unwrap_err();
    assert!(!e.to_string().contains("hunter2"));
    // A later step can't pass on what an earlier one opened, either.
    let late = probe("use") + "  - { id: l, type: log, config: { message: hunter2 } }\n";
    assert_eq!(rig.fails(&late).await, "secret_in_output");
    let each = "  - { id: e, type: foreach, config: { items: 1, body: { type: test/probe, config: { do: leak } } } }\n";
    assert_eq!(rig.fails(each).await, "secret_in_output");
    assert_eq!(rig.run(&probe("use")).await, Ok(json!(7)));
    let log = rig.log.0.lock().unwrap();
    assert!(
        log.contains("step.error") && !log.contains("hunter2"),
        "{log}"
    );
}

#[tokio::test]
async fn bounds_hold() {
    let rig = rig();
    let started = Instant::now();
    let wait = "  - { id: w, type: wait, config: { durationMs: 60000 } }\n";
    assert_eq!(rig.fails(wait).await, "timeout");
    assert!(started.elapsed() < Duration::from_secs(5));

    let value =
        |v: &str| format!("  - {{ id: v, type: test/probe, config: {{ value: \"{v}\" }} }}\n");
    assert_eq!(
        rig.fails(&value(&"x".repeat(1001))).await,
        "output_too_large"
    );
    let many = |items: &str, what: &str, more: &str| {
        format!(
            "  - {{ id: e, type: foreach, config: {{ items: {items}, body: {{ type: test/probe, config: {{ do: {what} }} }}{more} }} }}\n"
        )
    };
    assert_eq!(rig.fails(&many("2", "big", "")).await, "output_too_large");
    assert_eq!(rig.fails(&many("51", "none", "")).await, "too_many_items");
    assert_eq!(
        rig.fails(&many("3", "none", ", maxIterations: 2")).await,
        "too_many_items"
    );
    rig.run(&many("40", "count", ", concurrency: 99"))
        .await
        .unwrap();
    assert_eq!(rig.probe.most.load(Ordering::SeqCst), 16);

    // Neither deep nor explosive expressions can hold the program up.
    let list = "  - { id: l, type: foreach, config: { items: 50, body: { type: if, config: { cond: 1 } } } }\n";
    let boom = "l.map(a => l.map(b => l.map(c => l.map(d => l.map(e => 1)))))";
    let boom = format!("{list}{}", value(&format!("{{{{ {boom} }}}}")));
    assert_eq!(rig.fails(&boom).await, "expression");
    let engine = &rig.engine;
    let deep = format!("{}1{}", "(".repeat(5000), ")".repeat(5000));
    for e in [deep, "!".repeat(5000) + "1", "1 ? ".repeat(5000)] {
        let yaml = format!("name: w\nsteps:\n{}", value(&format!("{{{{ {e} }}}}")));
        assert!(engine.load(&yaml).unwrap_err().contains("too deeply"));
    }
}

#[tokio::test]
async fn a_crash_in_a_step_is_an_error() {
    let rig = rig();
    let e = rig.run(&probe("panic")).await.unwrap_err();
    assert_eq!((e.path.as_str(), e.error.code), ("w/p", "crashed"));
    assert!(!e.to_string().contains("on purpose"));
    let not_a_number = "  - { id: p, type: test/probe, config: { value: \"{{ 0 / 0 }}\" } }\n";
    assert_eq!(rig.fails(not_a_number).await, "expression");
}

#[tokio::test]
async fn state_lasts_between_runs() {
    let rig = rig();
    let steps = "  - { id: old, type: state/get, config: { key: seen } }\n  \
                 - { id: new, type: state/set, config: { key: seen, value: \"{{ (old ?? 0) + input.n }}\" } }\n";
    assert_eq!(rig.run(steps).await, Ok(json!(7)));
    assert_eq!(rig.run(steps).await, Ok(json!(14)));
    // Another workflow can look at it, and only that.
    let look =
        |of: &str| format!("  - {{ id: g, type: state/get, config: {{ key: seen{of} }} }}\n");
    assert_eq!(rig.run_as("v", &look("")).await, Ok(Value::Null));
    assert_eq!(rig.run_as("v", &look(", workflow: w")).await, Ok(json!(14)));
    let set = "  - { id: s, type: state/set, config: { key: seen, value: 1, workflow: w } }\n";
    assert_eq!(
        rig.run_as("v", set).await.unwrap_err().error.code,
        "bad_config"
    );
    for bad in ["{ key: ../x }", "{ key: A }", "{ key: a, value: 1 }", "{}"] {
        let get = format!("  - {{ id: g, type: state/get, config: {bad} }}\n");
        assert_eq!(rig.fails(&get).await, "bad_config", "{bad}");
    }
}

#[tokio::test]
async fn a_step_learns_who_it_runs_for() {
    let rig = rig();
    assert_eq!(rig.run(&probe("ctx")).await, Ok(json!(["w", "r1", "p", 5])));
    let each = "  - { id: e, type: foreach, config: { items: 2, body: { type: test/probe, config: { do: ctx } } } }\n";
    assert_eq!(
        rig.run(each).await,
        Ok(json!([["w", "r1", "e#0", 5], ["w", "r1", "e#1", 5]]))
    );
}
