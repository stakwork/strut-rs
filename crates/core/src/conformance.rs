//! Holds the engine to strut's own answers: `conformance/cases.json`, written
//! by `conformance/generate.mts`. `CASES=<file>` tests another set.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::expr::{Budget, Scope, resolve};
use crate::val::{Val, num_str};
use crate::*;

fn cases() -> Value {
    let text = match std::env::var("CASES") {
        Ok(path) => std::fs::read_to_string(path).unwrap(),
        Err(_) => include_str!("../conformance/cases.json").into(),
    };
    serde_json::from_str(&text).unwrap()
}

fn list<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
    v[key].as_array().unwrap()
}

/// Objects come as pairs, which keeps the order of their fields.
fn decode(v: &Value) -> Val {
    match v {
        Value::Array(a) => Val::Arr(Arc::new(a.iter().map(decode).collect())),
        Value::Object(o) => match o["$"].as_str().unwrap() {
            "undefined" => Val::Undef,
            "object" => Val::Obj(Arc::new(
                list(v, "fields")
                    .iter()
                    .map(|p| (p[0].as_str().unwrap().into(), decode(&p[1])))
                    .collect(),
            )),
            n => Val::Num(n.replace("Infinity", "inf").parse().unwrap()),
        },
        v => v.into(),
    }
}

fn encode(v: &Val) -> Value {
    match v {
        Val::Undef => json!({ "$": "undefined" }),
        Val::Num(n) if *n == 0.0 && n.is_sign_negative() => json!({ "$": "-0" }),
        Val::Num(n) if !n.is_finite() => json!({ "$": num_str(*n) }),
        Val::Num(n) => json!(n),
        Val::Arr(a) => a.iter().map(encode).collect(),
        Val::Obj(o) => {
            let fields: Vec<_> = o.iter().map(|(k, v)| json!([**k, encode(v)])).collect();
            json!({ "$": "object", "fields": fields })
        }
        v => v.to_json().unwrap(),
    }
}

/// One spelling for each number: `1` and `1.0` are the same here.
fn norm(v: &Value) -> Value {
    encode(&decode(v))
}

fn report(what: &str, bad: Vec<String>, all: usize) {
    assert!(all > 0, "no {what} cases");
    let shown = bad
        .iter()
        .take(12)
        .cloned()
        .collect::<Vec<_>>()
        .join("\n\n");
    assert!(bad.is_empty(), "{} of {all} {what}:\n{shown}", bad.len());
}

#[test]
fn expressions_match_strut() {
    let all = cases();
    let Val::Obj(vars) = decode(&all["scope"]) else {
        panic!("no scope")
    };
    let mut vars: HashMap<String, Val> = vars
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    // In the script these two hold one and the same object.
    let pair = vec![
        vars["shared"].clone(),
        decode(&json!({ "$": "object", "fields": [["id", 1]] })),
    ];
    vars.insert("pair".into(), Val::Arr(Arc::new(pair)));
    let mut bad = Vec::new();
    for case in list(&all, "exprs") {
        let got = resolve(
            &decode(&case["config"]),
            &Scope::Root(&vars),
            &Budget::new(),
        );
        let ok = match (&got, case.get("ok"), case.get("error")) {
            (Ok(v), Some(want), _) => encode(v) == norm(want),
            (Err(e), _, Some(want)) => e.0 == *want,
            (Err(_), None, None) => true,
            _ => false,
        };
        if !ok {
            let mut got = format!("{:?}", got.map(|v| encode(&v)));
            got.truncate(got.floor_char_boundary(600));
            let mut case = case.to_string();
            case.truncate(case.floor_char_boundary(600));
            bad.push(format!("{case}\n  got {got}"));
        }
    }
    report("expressions", bad, list(&all, "exprs").len());
}

#[test]
fn yaml_matches_strut() {
    let all = cases();
    let mut bad = Vec::new();
    for case in list(&all, "yaml") {
        let text = case["text"].as_str().unwrap();
        let got = yaml::parse(text);
        let ok = match (&got, case.get("ok")) {
            (Ok(v), Some(want)) => encode(v) == norm(want),
            // Refusing what strut reads is safe, but only on purpose.
            (Err(e), Some(_)) => {
                e.contains("not supported") || e.contains("not in quotes") || e.contains("is empty")
            }
            (got, None) => got.is_err(),
        };
        if !ok {
            bad.push(format!("{case}\n  got {:?}", got.map(|v| encode(&v))));
        }
    }
    report("YAML documents", bad, list(&all, "yaml").len());
}

struct ValueStep;
struct Fail;

#[async_trait]
impl Step for ValueStep {
    fn kind(&self) -> &'static str {
        "value"
    }
    async fn run(&self, _: &StepCtx, config: Value) -> Result<Value, StepError> {
        // JSON has no undefined, so one arrives as a field that isn't there.
        Ok(config["result"].clone())
    }
}

#[async_trait]
impl Step for Fail {
    fn kind(&self) -> &'static str {
        "fail"
    }
    async fn run(&self, _: &StepCtx, config: Value) -> Result<Value, StepError> {
        let message = config["message"].as_str().unwrap_or("step failed");
        Err(StepError::new("fail", message))
    }
}

struct NoSecrets;
impl Secrets for NoSecrets {
    fn open(&self, _: &str, _: &str) -> Result<Secret, StepError> {
        Err(StepError::new("no_secret", "none here"))
    }
}

#[derive(Default)]
struct Log(Mutex<Vec<Event>>);
impl RunLog for Log {
    fn event(&self, event: &Event) {
        self.0.lock().unwrap().push(event.clone());
    }
}

#[tokio::test]
async fn runs_match_strut() {
    let all = cases();
    let Value::Object(input) = decode(&all["input"]).to_json().unwrap() else {
        panic!("no input")
    };
    let input = Value::Object(input);
    // The steps hand on JSON objects, which don't keep an order here.
    let plain = |v: &Value| decode(v).to_json().unwrap();
    let engine = Arc::new(Engine::new(
        vec![Arc::new(ValueStep), Arc::new(Fail)],
        Limits::default(),
    ));
    let mut bad = Vec::new();
    for case in list(&all, "runs") {
        let text = case["text"].as_str().unwrap();
        let workflow = match engine.load(text) {
            Ok(w) => Arc::new(w),
            Err(e) => {
                // What can only fail in strut may fail sooner here.
                if case.get("error").is_none() {
                    bad.push(format!("{text}\n  refused: {e}"));
                }
                continue;
            }
        };
        let log = Arc::new(Log::default());
        let options = RunOptions {
            run_id: "r1".into(),
            grant: Grant::default(),
            secrets: Arc::new(NoSecrets),
            log: log.clone(),
        };
        let got = engine.run(&workflow, &input, options).await;
        let mut events: Vec<Value> = log
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| ["step.end", "step.skipped", "step.error"].contains(&e.kind))
            // strut writes no error for a single item of a foreach.
            .filter(|e| !(e.kind == "step.error" && e.path.contains('#')))
            .map(|e| json!([e.path, e.kind, e.output]))
            .collect();
        events.sort_by_key(|e| e[0].to_string());
        let mut want: Vec<Value> = list(case, "events")
            .iter()
            .map(|e| json!([e[0], e[1], plain(&e[2])]))
            .collect();
        want.sort_by_key(|e| e[0].to_string());
        let ok = match (&got, case.get("ok")) {
            (Ok(v), Some(want)) => *v == plain(want),
            (Err(_), None) => true,
            _ => false,
        };
        let same_error = match (&got, case["error"].as_str()) {
            (Err(e), Some(want)) if e.error.code == "expression" || e.error.code == "fail" => {
                e.error.message == want
            }
            _ => true,
        };
        if !ok || !same_error || events != want {
            bad.push(format!(
                "{case}\n  got {got:?}\n  {events:?}\n  not {want:?}"
            ));
        }
    }
    report("runs", bad, list(&all, "runs").len());
}
