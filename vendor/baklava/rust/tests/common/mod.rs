//! The app the samples are for, and how to run one of them. What it all means
//! to another language is in `samples/README.md`.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use baklava::{
    Action, Alg, App, Checked, Code, Denied, Grant, Hex, Id, Lasts, Layer, Message, Nonce,
    NotRecorded, OneLayer, PublicKey, Recorded, Refusal, Revoke, Revoked, RevokedList, Rules,
    SecretKey, Signed, Sigs, Stack, Terms, Token, Trust, Use, Used, Verifier,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

pub const PAY_LASTS: u64 = 86_400;
pub const PUBLISH_LASTS: u64 = 31_536_000;
pub const LIST_BYTES: usize = 70_000;

/// The app named `demo`.
#[derive(Clone, Debug)]
pub struct Demo {
    pub algs: Vec<Alg>,
    pub list_age: Option<u64>,
    /// This verifier's own name.
    pub server: String,
}

#[derive(Clone, Debug)]
pub struct DemoTerms {
    all: Map<String, Value>,
    sats: Option<u64>,
    servers: Option<Vec<String>>,
}

impl App for Demo {
    type Terms = DemoTerms;
    /// The sats it would move.
    type Ask = u64;
    type No = &'static str;

    fn rules(&self) -> Rules<'_> {
        Rules {
            name: "demo",
            algs: &self.algs,
            types: &[
                ("pay", Lasts::Once(PAY_LASTS)),
                ("publish", Lasts::Standing(PUBLISH_LASTS)),
            ],
            list_bytes: LIST_BYTES,
            list_age: self.list_age,
        }
    }

    fn terms(&self, terms: &mut Terms) -> baklava::Result<DemoTerms> {
        let mut all = Map::new();
        let who = terms.take("who", |v| v.as_str().map(Value::from))?;
        let sats = terms.take("sats", Value::as_u64)?;
        let servers = terms.take("servers", |v| {
            let names = v.as_array()?.iter().map(|s| Some(s.as_str()?.to_string()));
            names.collect::<Option<Vec<_>>>()
        })?;
        let put = [
            ("who", who),
            ("sats", sats.map(Value::from)),
            ("servers", servers.clone().map(Value::from)),
        ];
        for (name, value) in put {
            if let Some(value) = value {
                all.insert(name.into(), value);
            }
        }
        Ok(DemoTerms { all, sats, servers })
    }

    fn ask(&self, action: &Action) -> Result<u64, &'static str> {
        match action.type_name.as_str() {
            "pay" => action.body.get("sats").and_then(Value::as_u64),
            _ => Some(0),
        }
        .ok_or("a payment has sats")
    }

    fn judge(&self, layer: &OneLayer<DemoTerms>, sats: &u64) -> Result<(), &'static str> {
        if layer.terms.sats.is_some_and(|most| *sats > most) {
            return Err("more sats than this layer allows");
        }
        match &layer.terms.servers {
            Some(names) if !names.contains(&self.server) => Err("not on this server"),
            _ => Ok(()),
        }
    }
}

/// What was used so far, by organization, app and `id`.
#[derive(Clone, Debug, Default)]
pub struct Book(pub BTreeSet<(String, String, Nonce)>);

impl Used for Book {
    type Error = std::convert::Infallible;

    fn record(&mut self, this: &Use<'_>) -> Result<Recorded, Self::Error> {
        Ok(
            match self.0.insert((this.org.into(), this.app.into(), this.id)) {
                true => Recorded::New,
                false => Recorded::Known,
            },
        )
    }
}

/// How a sample ended: what it gave, or the code, or the app's own no.
#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    Ok(Value),
    Refused(Code),
    AppSaysNo,
}

impl Outcome {
    pub fn text(&self) -> &str {
        match self {
            Outcome::Ok(_) => "ok",
            Outcome::Refused(code) => code.as_str(),
            Outcome::AppSaysNo => "app_says_no",
        }
    }
}

impl From<Refusal> for Outcome {
    fn from(refusal: Refusal) -> Self {
        Outcome::Refused(refusal.code)
    }
}

impl<N> From<Denied<N>> for Outcome {
    fn from(denied: Denied<N>) -> Self {
        match denied {
            Denied::Refused(refusal) => refusal.into(),
            Denied::App(_) => Outcome::AppSaysNo,
        }
    }
}

/// `given.name`, or what `setup.json` has for all.
fn given<'a>(setup: &'a Value, case: &'a Value, name: &str) -> &'a Value {
    case["given"].get(name).unwrap_or(&setup["given"][name])
}

fn id(v: &Value) -> Id {
    Hex::parse(v.as_str().expect("an id")).expect("64 hex characters")
}

pub fn verifier(setup: &Value, case: &Value) -> Result<Verifier<Demo>, Refusal> {
    let get = |name| given(setup, case, name);
    let names: Vec<_> = get("names")
        .as_array()
        .expect("names")
        .iter()
        .map(|n| n.as_str().expect("a name").to_string())
        .collect();
    let algs = get("algs").as_array().expect("algs");
    let app = Demo {
        algs: Alg::ALL
            .iter()
            .copied()
            .filter(|a| algs.contains(&a.as_str().into()))
            .collect(),
        list_age: get("list_age").as_u64(),
        server: names[0].clone(),
    };
    Verifier::new(app, Trust::from_value(get("trust"))?, names)
}

pub fn revoked(setup: &Value, case: &Value) -> Revoked {
    let r = given(setup, case, "revoked");
    let one = |e: &Value| (id(&e["id"]), e["until"].as_u64().expect("until"));
    Revoked {
        org: given(setup, case, "trust")["org"]
            .as_str()
            .expect("org")
            .into(),
        ids: r["ids"].as_array().expect("ids").iter().map(one).collect(),
        seq: r["seq"].as_u64().expect("seq"),
        from: r["from"].as_u64().expect("from"),
    }
}

pub fn sent(case: &Value) -> Vec<u8> {
    match case["sent_hex"].as_str() {
        Some(hex) => hex::decode(hex).expect("hex"),
        None => case["sent"].as_str().expect("sent").as_bytes().to_vec(),
    }
}

/// Does what the sample asks, with what it gives.
pub fn run(setup: &Value, case: &Value) -> Outcome {
    run_bytes(setup, case, &sent(case))
}

/// As [`run`], with other bytes than its own.
pub fn run_bytes(setup: &Value, case: &Value, sent: &[u8]) -> Outcome {
    run_or(setup, case, sent).unwrap_or_else(|refused| refused)
}

/// The samples whose trust record is what breaks the rule. In any other, what
/// is given is good, so that it is `sent` that is refused.
const WRONG_SETUP: &[&str] = &[
    "a trust record put there by hand with sigs",
    "a trust record with a kind of key this app does not take",
    "a first record that names one before it",
    "a second record that names none before it",
];

fn run_or(setup: &Value, case: &Value, sent: &[u8]) -> Result<Outcome, Outcome> {
    let now = given(setup, case, "now").as_u64().expect("now");
    let verifier = verifier(setup, case).inspect_err(|e| {
        let name = case["name"].as_str().expect("a name");
        assert!(WRONG_SETUP.contains(&name), "{name}: its own setup is {e}");
    })?;
    let mut revoked = revoked(setup, case);
    let text = || std::str::from_utf8(sent).map_err(|_| Outcome::Refused(Code::Malformed));
    Ok(Outcome::Ok(match case["check"].as_str().expect("check") {
        "json" => {
            baklava::parse(sent)?;
            json!({})
        }
        "grant" => stack(&verifier.grant(sent, now, &revoked)?),
        "token" => {
            let sats = given(setup, case, "asks").as_u64().expect("asks");
            stack(verifier.token(text()?, sats, now, &revoked)?.stack())
        }
        "action" => {
            let one = |u: &Value| {
                let text = |k: &str| u[k].as_str().expect(k).to_string();
                let id = Hex::parse(&text("id")).expect("an id");
                (text("org"), text("app"), id)
            };
            let used = given(setup, case, "used").as_array().expect("used");
            let mut book = Seen {
                book: Book(used.iter().map(one).collect()),
                last: json!("nothing"),
            };
            let allowed = match verifier.action(sent, now, &revoked)? {
                Checked::Standing(allowed) => allowed,
                Checked::Once(this) => match this.record(now, &mut book) {
                    Ok(allowed) => allowed,
                    Err(NotRecorded::Refused(refusal)) => return Err(refusal.into()),
                    Err(NotRecorded::Failed(never)) => match never {},
                },
            };
            let mut out = stack(allowed.stack());
            out["signed_by"] = allowed
                .signed_by()
                .iter()
                .map(PublicKey::to_value)
                .collect();
            out["type"] = json!(allowed.action().type_name);
            out["body"] = json!(allowed.action().body);
            out["records"] = book.last;
            out
        }
        "revoke" => {
            let before = revoked.clone();
            let end = verifier.revoke(sent, &mut revoked);
            end.inspect_err(|_| assert_eq!(revoked, before, "a refused one changes nothing"))?;
            json!({ "revoked": revoked_value(&revoked) })
        }
        "revoked" => {
            let before = revoked.clone();
            let end = verifier.revoked_list(sent, now, &mut revoked);
            end.inspect_err(|_| assert_eq!(revoked, before, "a refused one changes nothing"))?;
            json!({ "revoked": revoked_value(&revoked) })
        }
        "root" => {
            let trust = verifier.change(sent)?;
            json!({ "trust": trust.to_value(), "id": trust.id().to_string() })
        }
        other => panic!("no such check: {other}"),
    }))
}

/// A book that also says what was written in it.
struct Seen {
    book: Book,
    last: Value,
}

impl Used for Seen {
    type Error = std::convert::Infallible;

    fn record(&mut self, this: &Use<'_>) -> Result<Recorded, Self::Error> {
        self.last = json!({ "org": this.org, "app": this.app, "id": this.id.to_string(),
                            "keep_until": this.keep_until });
        self.book.record(this)
    }
}

fn revoked_value(r: &Revoked) -> Value {
    let one = |(id, until): (&Id, &u64)| json!({ "id": id.to_string(), "until": until });
    json!({ "seq": r.seq, "from": r.from, "ids": r.ids.iter().map(one).collect::<Vec<_>>() })
}

fn stack(stack: &Stack<DemoTerms>) -> Value {
    let one = |l: &OneLayer<DemoTerms>| {
        json!({ "id": l.id.to_string(), "holder": l.holder.to_value(), "from": l.from,
                "until": l.until, "terms": l.terms.all })
    };
    let layers: Vec<_> = stack.layers().iter().map(one).collect();
    json!({ "org": stack.org(), "app": stack.app(), "layers": layers })
}

// ─── what is signed in a good sample ──────────────────────────────────

/// Every signed thing in what a good sample sends: its kind, the exact bytes,
/// its id, and who signed.
pub fn signed_things(case: &Value) -> Vec<Value> {
    let bytes = sent(case);
    if case["check"] == "json" {
        return Vec::new();
    }
    if case["check"] == "token" {
        let token = Token::parse(std::str::from_utf8(&bytes).unwrap(), Alg::ALL).unwrap();
        return grant_things(token.grant());
    }
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let mut out = Vec::new();
    match case["check"].as_str().unwrap() {
        "grant" => out = grant_things(&Grant::read(&v, Alg::ALL).unwrap()),
        "action" => {
            out = grant_things(&Grant::read(&v["grant"], Alg::ALL).unwrap());
            let action = Signed::<Action>::read(&v["action"], Alg::ALL).unwrap();
            out.push(thing("action", action.message(), action.sigs()));
        }
        "revoke" => {
            out = grant_things(&Grant::read(&v["grant"], Alg::ALL).unwrap());
            let revoke = Signed::<Revoke>::read(&v["revoke"], Alg::ALL).unwrap();
            out.push(thing("revoke", revoke.message(), revoke.sigs()));
        }
        "revoked" => {
            let list = Signed::<RevokedList>::read(&v, Alg::ALL).unwrap();
            out.push(thing("revoked", list.message(), list.sigs()));
        }
        _ => {
            let next = Signed::<Trust>::read(&v, Alg::ALL).unwrap();
            out.push(thing("root", next.message(), next.sigs()));
        }
    }
    out
}

fn grant_things(grant: &Grant) -> Vec<Value> {
    let ids: Vec<Id> = grant.layers().map(|(id, _)| id).collect();
    let up_to = |id: &Id| grant.up_to(*id).unwrap();
    let one = |g: Grant| thing("layer", g.message(), g.sigs());
    ids.iter().map(up_to).map(one).collect()
}

fn thing(kind: &str, message: &Message, sigs: &Sigs) -> Value {
    let text = std::str::from_utf8(message.bytes()).unwrap();
    json!({ "kind": kind, "bytes": text, "id": message.id().to_string(), "sigs": sigs.to_value() })
}

// ─── test keys, and making things with the crate ──────────────────────

/// A key made from public text, as `examples/payment.mjs` makes them. Never
/// use one for anything.
pub fn test_key(alg: Alg, label: &str) -> SecretKey {
    let secret = Sha256::digest(format!("baklava test key: {label}"));
    SecretKey::from_bytes(alg, &secret.into()).expect("a hash is in range about always")
}

pub fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(path)
}

pub fn read_json(path: &str) -> Value {
    let path = repo(path);
    let text = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_slice(&text).expect("JSON")
}

pub const FILES: &[&str] = &[
    "encoding",
    "keys",
    "signers",
    "grants",
    "actions",
    "tokens",
    "organization",
    "revoking",
    "large",
];

/// Every committed sample.
pub fn samples() -> Vec<Value> {
    let read = |f: &&str| read_json(&format!("samples/{f}.json"))["samples"].take();
    let list = |v: Value| match v {
        Value::Array(a) => a,
        _ => panic!("no samples"),
    };
    FILES.iter().map(read).flat_map(list).collect()
}

pub fn plain_layer(nonce: u8, holder: baklava::Signer, pass: u8) -> Layer {
    Layer {
        nonce: Hex([nonce; 16]),
        from: 1_798_000_000,
        until: 1_798_600_000,
        holder,
        proof: baklava::Proof::Sign,
        pass,
        terms: Map::new(),
    }
}
