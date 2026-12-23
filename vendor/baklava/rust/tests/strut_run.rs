//! strut-run's app, written against the crate: what it signs today
//! (docs/FORMATS.md there), as Baklava. It proves the fit, and is an example
//! of an app. The crate's own code knows none.

mod common;

use std::collections::BTreeMap;

use baklava::*;
use common::{Book, plain_layer, test_key};
use serde_json::{Map, Value, json};

const NOW: u64 = 1_798_000_200;
const DAY: u64 = 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    Look,
    Fix,
    Author,
}

impl Level {
    fn read(s: &str) -> Option<Self> {
        Some(match s {
            "look" => Level::Look,
            "fix" => Level::Fix,
            "author" => Level::Author,
            _ => return None,
        })
    }
}

/// `who`, `servers` and `levels` are in every layer: one without says nothing
/// is allowed. Without `workflows` or `limits` there is no such limit.
#[derive(Clone, Debug)]
struct StrutTerms {
    who: Option<String>,
    servers: Vec<String>,
    levels: Vec<Level>,
    workflows: Option<Vec<String>>,
    limits: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, PartialEq)]
struct Workflow {
    name: String,
    version: u64,
    level: Level,
    yaml: String,
}

/// What an action asks for, read from its body once.
#[derive(Clone, Debug, PartialEq)]
enum Ask {
    Run {
        workflow: String,
        level: Level,
        input: Map<String, Value>,
    },
    Workflow(Workflow),
    Secret {
        name: String,
        version: u64,
    },
}

#[derive(Clone, Debug, PartialEq)]
enum No {
    BadBody,
    UnknownWorkflow,
    WorkflowChanged,
    NotOnThisServer,
    Level,
    OtherWorkflows,
    UnknownLimit,
}

/// One runner, with the workflows it has: by name, what was signed and its id.
struct StrutRun {
    server: String,
    workflows: BTreeMap<String, (Id, Workflow)>,
}

fn names(v: &Value) -> Option<Vec<String>> {
    let list: Option<Vec<_>> = v
        .as_array()?
        .iter()
        .map(|s| Some(s.as_str()?.to_string()))
        .collect();
    list.filter(|l| !l.is_empty() && l.iter().all(|n| is_name(n)))
}

impl App for StrutRun {
    type Terms = StrutTerms;
    type Ask = Ask;
    type No = No;

    fn rules(&self) -> Rules<'_> {
        Rules {
            name: "strut-run",
            algs: Alg::ALL,
            types: &[
                ("request", Lasts::Once(600)),
                ("workflow", Lasts::Standing(365 * DAY)),
                ("secret", Lasts::Standing(365 * DAY)),
            ],
            list_bytes: 1024 * 1024,
            list_age: None,
        }
    }

    fn terms(&self, t: &mut Terms) -> Result<StrutTerms> {
        let levels = |v: &Value| {
            names(v)?
                .iter()
                .map(|l| Level::read(l))
                .collect::<Option<Vec<_>>>()
        };
        let limits = |v: &Value| {
            let one = |(k, v): (&String, &Value)| Some((k.clone(), v.as_u64().filter(|m| *m > 0)?));
            v.as_object()?
                .iter()
                .map(one)
                .collect::<Option<BTreeMap<_, _>>>()
        };
        Ok(StrutTerms {
            who: t.take("who", |v| v.as_str().map(Into::into))?,
            servers: t.take("servers", names)?.unwrap_or_default(),
            levels: t.take("levels", levels)?.unwrap_or_default(),
            workflows: t.take("workflows", names)?,
            limits: t.take("limits", limits)?.unwrap_or_default(),
        })
    }

    fn ask(&self, action: &Action) -> Result<Ask, No> {
        let text = |k: &str| action.body.get(k)?.as_str().map(str::to_string);
        let version = || action.body.get("version")?.as_u64().filter(|v| *v > 0);
        let read = || {
            Some(match action.type_name.as_str() {
                "request" => {
                    let workflow = text("workflow")?;
                    let Some((id, known)) = self.workflows.get(&workflow) else {
                        return Some(Err(No::UnknownWorkflow));
                    };
                    // What the person saw is what runs.
                    if text("workflow_id")? != id.to_string() {
                        return Some(Err(No::WorkflowChanged));
                    }
                    let input = action.body.get("input")?.as_object()?.clone();
                    Ok(Ask::Run {
                        workflow,
                        level: known.level,
                        input,
                    })
                }
                "workflow" => Ok(Ask::Workflow(Workflow {
                    name: text("name")?,
                    version: version()?,
                    level: Level::read(&text("level")?)?,
                    yaml: text("yaml")?,
                })),
                _ => Ok(Ask::Secret {
                    name: text("name")?,
                    version: version()?,
                }),
            })
        };
        read().unwrap_or(Err(No::BadBody))
    }

    fn judge(&self, layer: &OneLayer<StrutTerms>, ask: &Ask) -> Result<(), No> {
        let t = &layer.terms;
        let (level, workflow) = match ask {
            Ask::Run {
                workflow, level, ..
            } => (*level, Some(workflow)),
            Ask::Workflow(w) => (Level::Author, Some(&w.name)),
            Ask::Secret { .. } => (Level::Author, None),
        };
        // `at` may be a whole group. This server must be meant by name.
        if !t.servers.contains(&self.server) {
            return Err(No::NotOnThisServer);
        }
        if !t.levels.contains(&level) {
            return Err(No::Level);
        }
        if t.workflows
            .as_ref()
            .is_some_and(|only| !workflow.is_some_and(|w| only.contains(w)))
        {
            return Err(No::OtherWorkflows);
        }
        // A limit in something no step here counts would hold nobody back.
        if t.limits.keys().any(|unit| unit != "sats") {
            return Err(No::UnknownLimit);
        }
        Ok(())
    }
}

/// What a run may use: the least any layer says.
fn tightest(stack: &Stack<StrutTerms>) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for (unit, most) in stack.layers().iter().flat_map(|l| &l.terms.limits) {
        let least = out.entry(unit.clone()).or_insert(*most);
        *least = (*least).min(*most);
    }
    out
}

/// The highest version of each name, and what was signed.
#[derive(Default)]
struct Versions(BTreeMap<String, (u64, Id)>);

impl Versions {
    fn take(&mut self, name: &str, version: u64, id: Id) -> bool {
        match self.0.get(name) {
            Some((seen, other)) if version < *seen || (version == *seen && id != *other) => false,
            _ => {
                self.0.insert(name.into(), (version, id));
                true
            }
        }
    }
}

// ─── people, and what they make ───────────────────────────────────────

struct Org {
    a: SecretKey,
    b: SecretKey,
    alice: SecretKey,
    agent: SecretKey,
}

impl Org {
    fn new() -> Self {
        Self {
            a: test_key(Alg::Ed25519, "org a"),
            b: test_key(Alg::P256, "org b"),
            alice: test_key(Alg::P256, "alice's phone"),
            agent: test_key(Alg::Secp256k1, "agent"),
        }
    }

    /// Either of two people alone.
    fn trust(&self) -> Trust {
        let either = Signer::group(1, [self.a.public().into(), self.b.public().into()]).unwrap();
        let both = Signer::group(2, [self.a.public().into(), self.b.public().into()]).unwrap();
        Trust::first("acme", either, both).unwrap()
    }

    fn verifier(&self, server: &str, workflows: &[&Allowed<StrutRun>]) -> Verifier<StrutRun> {
        let one = |a: &&Allowed<StrutRun>| match a.ask() {
            Ask::Workflow(w) => (w.name.clone(), (a.signed_id(), w.clone())),
            other => panic!("not a workflow: {other:?}"),
        };
        let app = StrutRun {
            server: server.into(),
            workflows: workflows.iter().map(one).collect(),
        };
        Verifier::new(app, self.trust(), [server, "fleet"]).unwrap()
    }

    fn alice(&self, terms: Value) -> Grant {
        let layer = Layer {
            terms: terms.as_object().unwrap().clone(),
            ..plain_layer(1, self.alice.public().into(), 1)
        };
        let mut grant = Grant::first("acme", "strut-run", layer).unwrap();
        grant.add(self.b.sign(grant.message()));
        grant
    }

    fn agent(&self, terms: Value) -> Grant {
        let under = self.alice(all());
        let layer = Layer {
            terms: terms.as_object().unwrap().clone(),
            ..plain_layer(2, self.agent.public().into(), 0)
        };
        let mut grant = under.pass_on(layer).unwrap();
        grant.add(self.alice.sign(grant.message()));
        grant
    }
}

fn all() -> Value {
    json!({ "who": "Alice", "servers": ["lsp"], "levels": ["look", "fix", "author"], "limits": { "sats": 50_000 } })
}

fn send(grant: &Grant, key: &SecretKey, type_name: &str, lasts: u64, body: Value) -> Vec<u8> {
    let action = Action {
        grant: grant.id(),
        at: "lsp".into(),
        type_name: type_name.into(),
        id: Hex([9; 16]),
        from: NOW,
        until: NOW + lasts,
        body: body.as_object().unwrap().clone(),
    };
    let mut signed = Signed::new(action).unwrap();
    // As a phone would: the bytes go out, a bare signature comes back.
    let raw = key.sign(signed.message());
    signed.add(Sig::from_outside(&key.public(), signed.message(), raw.bytes()).unwrap());
    grant.with_action(&signed).unwrap()
}

fn workflow(version: u64, level: &str) -> Value {
    json!({ "name": "open-channel", "version": version, "level": level, "yaml": "steps: []\n" })
}

fn stands(end: Result<Checked<StrutRun>, Denied<No>>) -> Allowed<StrutRun> {
    match end.unwrap() {
        Checked::Standing(allowed) => allowed,
        Checked::Once(this) => panic!("used once: {this:?}"),
    }
}

/// What the runner does: publish a workflow, then run a request for it, once.
#[test]
fn a_request_runs_a_published_workflow_once() {
    let (org, none) = (Org::new(), Revoked::new("acme"));
    let grant = org.alice(all());
    let published = send(&grant, &org.alice, "workflow", 30 * DAY, workflow(1, "fix"));
    let runner = org.verifier("lsp", &[]);
    let found = stands(runner.action(&published, NOW, &none));
    // A scheduled run checks the same bytes again, each minute.
    assert_eq!(
        stands(runner.action(&published, NOW + DAY, &none)).signed_id(),
        found.signed_id()
    );

    let runner = org.verifier("lsp", &[&found]);
    let body = json!({ "workflow": "open-channel", "workflow_id": found.signed_id().to_string(), "input": { "sats": 20_000 } });
    let request = send(&grant, &org.alice, "request", 600, body.clone());
    let mut book = Book::default();
    let mut run = || match runner.action(&request, NOW, &none).unwrap() {
        Checked::Once(this) => this.record(NOW, &mut book),
        Checked::Standing(_) => panic!("a request is used once"),
    };
    let allowed = run().unwrap();
    assert_eq!(
        tightest(allowed.stack()),
        BTreeMap::from([("sats".to_string(), 50_000)])
    );
    assert_eq!(allowed.stack().first().terms.who.as_deref(), Some("Alice"));
    assert!(matches!(run(), Err(NotRecorded::Refused(r)) if r.code == Code::AlreadyUsed));

    let long = send(&grant, &org.alice, "request", 601, body.clone());
    assert_eq!(
        runner.action(&long, NOW, &none).unwrap_err().code(),
        Some(Code::LastsTooLong)
    );
    let late = runner.action(&request, NOW + 600, &none);
    assert_eq!(late.unwrap_err().code(), Some(Code::Expired));
    // Another version was published since it was signed.
    let newer = send(&grant, &org.alice, "workflow", 30 * DAY, workflow(2, "fix"));
    let newer = stands(runner.action(&newer, NOW, &none));
    let runner = org.verifier("lsp", &[&newer]);
    assert_eq!(
        runner.action(&request, NOW, &none).unwrap_err(),
        Denied::App(No::WorkflowChanged)
    );
}

/// An agent looks, and a person fixes.
#[test]
fn an_agent_may_do_what_every_layer_allows() {
    let (org, none) = (Org::new(), Revoked::new("acme"));
    let publish = |level: &str| {
        let bytes = send(
            &org.alice(all()),
            &org.alice,
            "workflow",
            DAY,
            workflow(1, level),
        );
        stands(org.verifier("lsp", &[]).action(&bytes, NOW, &none))
    };
    let ask = |grant: &Grant, key: &SecretKey, level: &str, server: &str| {
        let found = publish(level);
        let body = json!({ "workflow": "open-channel", "workflow_id": found.signed_id().to_string(), "input": {} });
        let end = org.verifier(server, &[&found]).action(
            &send(grant, key, "request", 600, body),
            NOW,
            &none,
        );
        end.map(|c| matches!(c, Checked::Once(_)))
    };
    let agent = |terms: Value| org.agent(terms);
    let looks = json!({ "who": "Watcher", "servers": ["lsp"], "levels": ["look"] });
    assert_eq!(
        ask(&agent(looks.clone()), &org.agent, "look", "lsp"),
        Ok(true)
    );
    assert_eq!(
        ask(&agent(looks.clone()), &org.agent, "fix", "lsp"),
        Err(Denied::App(No::Level))
    );

    let with = |k: &str, v: Value| {
        let mut terms = looks.clone();
        terms[k] = v;
        agent(terms)
    };
    let no = |grant: &Grant| ask(grant, &org.agent, "look", "lsp").unwrap_err();
    assert_eq!(
        no(&with("servers", json!(["other"]))),
        Denied::App(No::NotOnThisServer)
    );
    assert_eq!(
        no(&with("workflows", json!(["watch"]))),
        Denied::App(No::OtherWorkflows)
    );
    assert_eq!(
        no(&with("limits", json!({ "euros": 5 }))),
        Denied::App(No::UnknownLimit)
    );
    assert_eq!(no(&with("nodes", json!(5))).code(), Some(Code::UnknownTerm));
    assert_eq!(
        no(&with("levels", json!(["everything"]))).code(),
        Some(Code::UnknownTerm)
    );
    assert_eq!(
        no(&with("limits", json!({ "sats": 0 }))).code(),
        Some(Code::UnknownTerm)
    );
    // One server's request is no other's.
    let end = ask(&agent(looks.clone()), &org.agent, "look", "other").unwrap_err();
    assert_eq!(end.code(), Some(Code::WrongPlace));

    // More sats than the person above it has, and it gets no more.
    let grant = with("limits", json!({ "sats": 900_000 }));
    let bytes = send(&grant, &org.agent, "workflow", DAY, workflow(1, "look"));
    assert_eq!(
        org.verifier("lsp", &[])
            .action(&bytes, NOW, &none)
            .unwrap_err(),
        Denied::App(No::Level)
    );
    let stack = org
        .verifier("lsp", &[])
        .grant(&grant.to_bytes().unwrap(), NOW, &none)
        .unwrap();
    assert_eq!(
        tightest(&stack),
        BTreeMap::from([("sats".to_string(), 50_000)])
    );
}

#[test]
fn a_secret_stands_and_its_version_only_goes_up() {
    let (org, none) = (Org::new(), Revoked::new("acme"));
    let grant = org.alice(all());
    let v = org.verifier("lsp", &[]);
    let secret = |version: u64, sealed: &str| {
        let body =
            json!({ "name": "rune", "version": version, "steps": ["cln/open"], "sealed": sealed });
        stands(v.action(
            &send(&grant, &org.alice, "secret", 30 * DAY, body),
            NOW,
            &none,
        ))
    };
    let mut seen = Versions::default();
    let mut take = |a: &Allowed<StrutRun>| match a.ask() {
        Ask::Secret { name, version } => seen.take(name, *version, a.signed_id()),
        other => panic!("not a secret: {other:?}"),
    };
    let (one, two) = (secret(1, "AA"), secret(2, "BB"));
    assert!(take(&one) && take(&one) && take(&two));
    assert!(!take(&one), "an older one came back");
    assert!(
        !take(&secret(2, "CC")),
        "the same version, saying something else"
    );

    let only = org.alice(
        json!({ "who": "Alice", "servers": ["lsp"], "levels": ["author"], "workflows": ["watch"] }),
    );
    let body = json!({ "name": "rune", "version": 1 });
    let end = v.action(&send(&only, &org.alice, "secret", DAY, body), NOW, &none);
    assert_eq!(end.unwrap_err(), Denied::App(No::OtherWorkflows));
}

/// What Peel does before it shows an approval: it reads the workflow that a
/// server has, under that server's name, and runs and records nothing.
#[test]
fn a_reader_checks_a_workflow_it_does_not_run() {
    let (org, mut revoked) = (Org::new(), Revoked::new("acme"));
    let grant = org.alice(all());
    let published = send(&grant, &org.alice, "workflow", 30 * DAY, workflow(3, "fix"));
    let peel = org.verifier("lsp", &[]);
    let shown = stands(peel.action(&published, NOW, &revoked));
    let Ask::Workflow(w) = shown.ask() else {
        panic!("a workflow")
    };
    assert_eq!(
        (w.name.as_str(), w.version, w.level),
        ("open-channel", 3, Level::Fix)
    );
    assert_eq!(shown.signed_by(), [org.alice.public()]);

    // Then it makes the request for exactly that one, and the runner agrees.
    let body =
        json!({ "workflow": w.name, "workflow_id": shown.signed_id().to_string(), "input": {} });
    let request = send(&grant, &org.alice, "request", 300, body);
    let runner = org.verifier("lsp", &[&shown]);
    assert!(matches!(
        runner.action(&request, NOW, &revoked),
        Ok(Checked::Once(_))
    ));

    // Whoever granted it takes it back, and nothing of it holds any more.
    let mut revoke = Signed::new(Revoke {
        org: "acme".into(),
        id: grant.id(),
    })
    .unwrap();
    revoke.add(org.a.sign(revoke.message()));
    peel.revoke(&grant.with_revoke(&revoke).unwrap(), &mut revoked)
        .unwrap();
    for bytes in [&published, &request] {
        assert_eq!(
            runner.action(bytes, NOW, &revoked).unwrap_err().code(),
            Some(Code::Revoked)
        );
    }
}
