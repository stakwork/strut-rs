//! `docs/fixtures/`: what every implementation of docs/FORMATS.md is tested
//! against. Fixed keys and a fixed clock, so the files come out the same.
//!
//! Baklava has its own, for what is the same in every app
//! (`vendor/baklava/examples`). These are about strut-run.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use baklava::{
    Action, Alg, Content, Grant, Hex, Id, Layer, Nonce, Proof, Revoke, RevokedList, SecretKey,
    Signed, Signer, Trust,
};
use serde_json::{Map, Value, json};
use sr_trust::json::{hash, jcs};
use sr_trust::runner::{self, RunnerKind, report_key};
use sr_trust::{APP, Draft, Kind, RunnerKeys, seal, time};

fn main() -> Result<()> {
    let dir = std::env::args().nth(1);
    write(Path::new(&dir.context("which folder? docs/fixtures")?))
}

const ORG: &str = "demo";
const SERVER: &str = "lsp";
const NOW: &str = "2026-12-21T12:00:00Z";
const RUNE: &str = "a-rune-that-is-not-real";
const MINUTE: u64 = 60;
const DAY: u64 = 86_400;

struct Keys {
    org_a: SecretKey,
    org_b: SecretKey,
    alice: SecretKey,
    bob: SecretKey,
    agent: SecretKey,
    carol: SecretKey,
    dave: SecretKey,
    intruder: SecretKey,
}

fn key(alg: Alg, byte: u8) -> SecretKey {
    SecretKey::from_bytes(alg, &[byte; 32]).expect("a fixed key")
}

fn keys() -> Keys {
    Keys {
        org_a: key(Alg::Ed25519, 0x31),
        org_b: key(Alg::Ed25519, 0x32),
        alice: key(Alg::Ed25519, 0x11),
        bob: key(Alg::Ed25519, 0x12),
        agent: key(Alg::Ed25519, 0x21),
        carol: key(Alg::Secp256k1, 0x13),
        dave: key(Alg::P256, 0x14),
        intruder: key(Alg::Ed25519, 0x99),
    }
}

fn runner_keys() -> Result<RunnerKeys> {
    Ok(RunnerKeys::from_hex(
        &"41".repeat(32),
        &"42".repeat(32),
        &"43".repeat(32),
    )?)
}

/// The fixed clock, in unix seconds.
fn now() -> u64 {
    let now = time::parse(NOW).expect("a fixed time");
    now.unix_timestamp().unsigned_abs()
}

fn nonce(n: u8) -> Nonce {
    Hex([n; 16])
}

/// From three weeks ago, for a year less a day.
fn layer(n: u8, holder: impl Into<Signer>, who: &str, levels: &[&str], pass: u8) -> Layer {
    let terms = json!({ "who": who, "servers": [SERVER], "levels": levels });
    Layer {
        nonce: nonce(n),
        from: now() - 21 * DAY,
        until: now() + 343 * DAY,
        holder: holder.into(),
        proof: Proof::Sign,
        pass,
        terms: object(terms),
    }
}

fn object(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

fn with(mut v: Value, path: &str, to: Value) -> Value {
    let (parent, name) = path.rsplit_once('/').expect("a pointer");
    let parent = v.pointer_mut(parent).expect("the parent is there");
    match parent.as_array_mut() {
        Some(list) => list[name.parse::<usize>().expect("a place in a list")] = to,
        None => parent[name] = to,
    }
    v
}

fn text(bytes: Vec<u8>) -> Result<String> {
    Ok(String::from_utf8(bytes)?)
}

const ALL: &[&str] = &["look", "fix", "author"];

/// Every grant the fixtures use, by name.
struct Grants {
    keys: Keys,
}

impl Grants {
    fn trust(&self) -> Result<Trust> {
        let org = [&self.keys.org_a, &self.keys.org_b];
        let of = |need| Signer::group(need, org.iter().map(|k| k.public().into()));
        Ok(Trust::first(ORG, of(1)?, of(2)?)?)
    }

    /// Signed by the first of the org's two keys.
    fn one(&self, layer: Layer) -> Result<Grant> {
        first(APP, layer, &self.keys.org_a)
    }

    fn alice(&self) -> Result<Grant> {
        self.one(layer(1, self.keys.alice.public(), "Alice", ALL, 2))
    }

    fn bob(&self) -> Result<Grant> {
        let layer = layer(2, self.keys.bob.public(), "Bob", ALL, 1);
        first(APP, layer, &self.keys.org_b)
    }

    fn agent(&self) -> Result<Grant> {
        self.one(layer(3, self.keys.agent.public(), "Watcher", &["look"], 0))
    }

    /// Two of these three.
    fn group(&self) -> Result<Grant> {
        self.group_of(10, 0)
    }

    fn group_of(&self, n: u8, pass: u8) -> Result<Grant> {
        let k = &self.keys;
        let of = [&k.alice, &k.carol, &k.dave].map(|k| k.public().into());
        self.one(layer(n, Signer::group(2, of)?, "Two of three", ALL, pass))
    }

    /// Alice passes this on, on top of her own.
    fn alice_passes(&self, layer: Layer) -> Result<Grant> {
        pass_on(&self.alice()?, layer, &self.keys.alice)
    }
}

fn first(app: &str, layer: Layer, by: &SecretKey) -> Result<Grant> {
    let mut grant = Grant::first(ORG, app, layer)?;
    grant.add(by.sign(grant.message()));
    Ok(grant)
}

fn pass_on(under: &Grant, layer: Layer, by: &SecretKey) -> Result<Grant> {
    let mut grant = under.pass_on(layer)?;
    grant.add(by.sign(grant.message()));
    Ok(grant)
}

fn open_channel(version: u64) -> Value {
    json!({
        "name": "open-channel", "version": version,
        "yaml": "name: open-channel\nsteps:\n  - id: open\n    type: cln/open\n    config:\n      rune: channels\n      id: \"{{ input.id }}\"\n      sats: \"{{ input.sats }}\"\n      feerate: \"{{ input.feerate }}\"\n",
        "manifest": {
            "level": "fix", "steps": ["cln/open"], "secrets": ["channels"],
            "input": {
                "id": { "type": "string", "pattern": "0[23][0-9a-f]{64}", "label": "Node" },
                "sats": { "type": "int", "min": 20000, "max": 1000000, "label": "Size in sats" },
                "feerate": { "type": "string", "enum": ["slow", "normal", "urgent"], "label": "Fee rate" },
                "private": { "type": "bool", "label": "Private" },
            },
            "does": { "cln/open": "Opens a channel" },
            "title": "Open a {sats} sat channel to {id}",
        },
    })
}

fn watch() -> Value {
    json!({
        "name": "watch", "version": 1,
        "yaml": "name: watch\nsteps:\n  - id: state\n    type: cln/state\n    config:\n      rune: read\n",
        "manifest": { "level": "look", "every": 60, "steps": ["cln/state", "report"],
                      "secrets": ["read"], "input": {}, "title": "Check the node" },
    })
}

fn open_input() -> Value {
    json!({ "id": format!("02{}", "ab".repeat(32)), "sats": 100000,
            "feerate": "normal", "private": false })
}

/// From a minute ago, for ten.
fn proposal(id: u8, workflow: &Value, input: Value) -> Result<Draft> {
    let from = now() - MINUTE;
    Ok(Draft {
        id: nonce(id),
        workflow: workflow["name"].as_str().context("no name")?.into(),
        workflow_hash: hash(workflow)?,
        input: object(input),
        from,
        until: from + 10 * MINUTE,
    })
}

/// A workflow or a secret, for as long as the grant it is signed under.
fn standing(kind: Kind, id: u8, body: &Value, grant: &Grant) -> Action {
    Action {
        grant: grant.id(),
        at: SERVER.into(),
        type_name: kind.as_str().into(),
        id: nonce(id),
        from: now() - MINUTE,
        until: grant.last().until,
        body: object(body.clone()),
    }
}

fn sign<T: Content>(content: T, by: &[&SecretKey]) -> Result<Signed<T>> {
    let mut signed = Signed::new(content)?;
    for key in by {
        signed.add(key.sign(signed.message()));
    }
    Ok(signed)
}

/// `{ action, grant }`, as the store holds it.
fn sent(action: Action, grant: &Grant, by: &[&SecretKey]) -> Result<Value> {
    let bytes = grant.with_action(&sign(action, by)?)?;
    Ok(baklava::parse(&bytes)?)
}

fn at(place: &str) -> String {
    format!("servers/{SERVER}/{place}.json")
}

fn request_key(id: u8) -> String {
    at(&format!("requests/{}", nonce(id)))
}

/// All the files. `old` is the folder as it is, for the one part that can't
/// be made again byte for byte: sealing picks a random key each time.
fn build(old: &Path) -> Result<BTreeMap<&'static str, Value>> {
    let g = Grants { keys: keys() };
    let runner = runner_keys()?;
    let mut out = BTreeMap::new();
    out.insert("keys.json", keys_file(&g.keys, &runner));
    let trust = json!({ "server": SERVER, "now": now(), "trust": g.trust()?.to_value() });
    out.insert("trust.json", trust);
    out.insert("json.json", json_file()?);
    out.insert("grants.json", grants_file(&g)?);
    out.insert("inputs.json", inputs_file());
    let secret = secret_body(&runner, old)?;
    out.insert("runner.json", runner_file(&runner, &g, &secret)?);
    out.insert("secret.json", secret_file(&runner, &secret)?);
    out.insert("signed.json", signed_file(&g, &secret)?);
    out.insert("refused.json", refused_file(&g, &secret)?);
    Ok(out)
}

/// Writes the files.
fn write(dir: &Path) -> Result<()> {
    let files = build(dir)?;
    std::fs::create_dir_all(dir)?;
    for (name, value) in files {
        let path = dir.join(name);
        std::fs::write(&path, pretty(&value)?).with_context(|| path.display().to_string())?;
    }
    Ok(())
}

fn pretty(value: &Value) -> Result<String> {
    Ok(serde_json::to_string_pretty(value)? + "\n")
}

fn keys_file(k: &Keys, runner: &RunnerKeys) -> Value {
    let one = |k: &SecretKey| {
        let public = k.public();
        json!({ "alg": public.alg().as_str(), "private": *k.expose_hex(), "public": public.hex() })
    };
    json!({
        "about": "TEST KEYS, published here. Never trust them with anything.",
        "org_a": one(&k.org_a), "org_b": one(&k.org_b), "alice": one(&k.alice), "bob": one(&k.bob),
        "agent": one(&k.agent), "carol": one(&k.carol), "dave": one(&k.dave),
        "intruder": one(&k.intruder),
        "runner": { "sign": "41".repeat(32), "sign_key": runner.sign_key(),
                    "seal": "42".repeat(32), "seal_key": runner.seal_key(),
                    "packages": "43".repeat(32),
                    "package_key": { "name": "cln", "key": hex::encode(*runner.package_key("cln")) } },
    })
}

fn json_file() -> Result<Value> {
    let good = [
        (
            "key order is by UTF-16",
            "{\"\u{fb33}\":1,\"\u{1f600}\":2,\"b\":3,\"a\":4,\"B\":5,\"\":6}",
        ),
        (
            "spaces go",
            " { \"b\" : [ 1 , true , \"x y\" ] , \"a\" : { } } ",
        ),
        (
            "escapes",
            r#"{"s":"\u0001\b\t\n\f\r\"\\\/\u007f\u00e9\ud83d\ude00\u2028"}"#,
        ),
        (
            "the ends of the numbers",
            "[9007199254740991,-9007199254740991,0,-1]",
        ),
    ];
    let bad = [
        ("a duplicate key", r#"{"a":1,"a":1}"#, "duplicate_key"),
        (
            "a duplicate key, escaped",
            r#"{"a":1,"\u0061":2}"#,
            "duplicate_key",
        ),
        (
            "a duplicate key, deep",
            r#"{"x":[{"a":1,"b":2,"a":3}]}"#,
            "duplicate_key",
        ),
        ("a null", r#"{"a":null}"#, "null_value"),
        ("a fraction", r#"{"a":1.5}"#, "bad_number"),
        ("a whole number with a point", r#"{"a":1.0}"#, "bad_number"),
        ("an exponent", r#"{"a":1e3}"#, "bad_number"),
        ("minus zero", r#"{"a":-0}"#, "bad_number"),
        ("2^53", r#"{"a":9007199254740992}"#, "bad_number"),
        ("-2^53", r#"{"a":-9007199254740992}"#, "bad_number"),
        (
            "more than 64 bits",
            r#"{"a":100000000000000000000}"#,
            "bad_number",
        ),
        ("a leading zero", r#"{"a":01}"#, "malformed"),
        ("something after the end", "{} {}", "malformed"),
        ("a trailing comma", r#"{"a":1,}"#, "malformed"),
        ("half a surrogate pair", r#"{"a":"\ud83d"}"#, "malformed"),
        ("a raw control character", "{\"a\":\"\u{1}\"}", "malformed"),
        ("nothing", "", "malformed"),
    ];
    let mut canonical = Vec::new();
    for (name, raw) in good {
        let value = sr_trust::json::parse(raw.as_bytes())?;
        canonical.push(
            json!({ "name": name, "json": raw, "canonical": text(jcs(&value)?)?,
                               "sha256": hash(&value)? }),
        );
    }
    let bad = bad.map(|(name, raw, code)| json!({ "name": name, "json": raw, "code": code }));
    Ok(json!({ "canonical": canonical, "refused": bad }))
}

fn grants_file(g: &Grants) -> Result<Value> {
    let k = &g.keys;
    let mut night = layer(4, k.agent.public(), "Night shift", &["look", "fix"], 0);
    night
        .terms
        .insert("workflows".into(), json!(["open-channel"]));
    night
        .terms
        .insert("limits".into(), json!({ "sats": 50000 }));
    let carol = g.one(layer(5, k.carol.public(), "Carol", &["look", "fix"], 1))?;
    let agent = layer(6, k.agent.public(), "Carol's agent", &["look"], 0);
    let carols = pass_on(&carol, agent, &k.carol)?;
    let dave = g.one(layer(7, k.dave.public(), "Dave", &["look", "fix"], 0))?;
    let mut out = Vec::new();
    for (name, holders, grant) in [
        ("a person", &["alice"][..], g.alice()?),
        ("the other person", &["bob"], g.bob()?),
        ("an agent that may look", &["agent"], g.agent()?),
        (
            "a person passes less on to an agent",
            &["agent"],
            g.alice_passes(night)?,
        ),
        ("a secp256k1 key", &["carol"], carol),
        ("a layer signed by a secp256k1 key", &["agent"], carols),
        ("a P-256 key", &["dave"], dave),
        ("two of three together", &["alice", "dave"], g.group()?),
    ] {
        let layers = grant.layers().map(|(id, _)| {
            let up_to = grant.up_to(id).context("a layer of its own")?;
            let signed = text(up_to.message().bytes().to_vec())?;
            Ok(json!({ "id": id.to_string(), "signing_text": signed }))
        });
        let layers = layers.collect::<Result<Vec<_>>>()?;
        out.push(
            json!({ "name": name, "signers": holders, "grant": grant.to_value(),
                         "layers": layers }),
        );
    }
    Ok(Value::Array(out))
}

fn macs(host: u64) -> Value {
    let key = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=";
    json!({ "version": 1, "macs": [{ "name": "bobs-mac", "key": key, "host": host }] })
}

fn secret_body(runner: &RunnerKeys, old: &Path) -> Result<Value> {
    let binding = json!({ "node_id": format!("03{}", "cd".repeat(32)), "address": "cln:9735" });
    let mut body = json!({ "name": "channels", "version": 1, "steps": ["cln/open"],
                              "binding": binding });
    let aad = seal::aad(SERVER, "channels", 1, &["cln/open".into()], &binding)?;
    let kept = std::fs::read(old.join("secret.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .filter(|v| {
            v["seal_key"] == runner.seal_key()
                && v["aad"].as_str().map(str::as_bytes) == Some(&aad[..])
        });
    body["sealed"] = match kept {
        Some(v) => v["sealed"].clone(),
        None => seal::seal(&runner.seal_key(), &aad, RUNE.as_bytes())?.into(),
    };
    Ok(body)
}

fn secret_file(runner: &RunnerKeys, body: &Value) -> Result<Value> {
    let aad = seal::aad(
        SERVER,
        "channels",
        1,
        &["cln/open".into()],
        &body["binding"],
    )?;
    Ok(
        json!({ "seal_key": runner.seal_key(), "info": "strut-run/v1/seal", "aad": text(aad)?,
               "sealed": body["sealed"], "plaintext": RUNE, "body": body }),
    )
}

fn signed_file(g: &Grants, secret: &Value) -> Result<Value> {
    let k = &g.keys;
    let (alice, bob, agent, group) = (g.alice()?, g.bob()?, g.agent()?, g.group()?);
    let handed = g.alice_passes(layer(
        8,
        k.agent.public(),
        "Alice's agent",
        &["look", "fix"],
        0,
    ))?;
    let mut out = Vec::new();
    let mut add = |name: &str, kind: &str, key: String, signed: &baklava::Message, message| {
        let signing = text(signed.bytes().to_vec())?;
        out.push(
            json!({ "name": name, "kind": kind, "key": key, "id": signed.id().to_string(),
                         "signing_text": signing, "message": message }),
        );
        anyhow::Ok(())
    };
    for (name, kind, key, body, grant, signer) in [
        (
            "a look workflow",
            Kind::Workflow,
            "workflows/watch",
            watch(),
            &alice,
            &k.alice,
        ),
        (
            "a fix workflow",
            Kind::Workflow,
            "workflows/open-channel",
            open_channel(2),
            &bob,
            &k.bob,
        ),
        (
            "a secret",
            Kind::Secret,
            "secrets/channels",
            secret.clone(),
            &alice,
            &k.alice,
        ),
        (
            "who may use the tunnel",
            Kind::Macs,
            "macs",
            macs(100),
            &alice,
            &k.alice,
        ),
    ] {
        let id = 0xc0 + body["name"].as_str().map_or(0, |n| n.len() as u8);
        let signed = sign(standing(kind, id, &body, grant), &[signer])?;
        let message = baklava::parse(&grant.with_action(&signed)?)?;
        add(name, kind.as_str(), at(key), signed.message(), message)?;
    }
    let fix = |id| proposal(id, &open_channel(2), open_input());
    let look = |id| proposal(id, &watch(), json!({}));
    let mut proposals = Vec::new();
    for (name, id, draft, grant, signers) in [
        (
            "a person asks for a fix",
            0xa1,
            fix(0xa1)?,
            &alice,
            &[&k.alice][..],
        ),
        (
            "an agent asks to look",
            0xa2,
            look(0xa2)?,
            &agent,
            &[&k.agent],
        ),
        (
            "a person's agent asks for a fix",
            0xa3,
            fix(0xa3)?,
            &handed,
            &[&k.agent],
        ),
        (
            "two of a group ask for a fix",
            0xa4,
            fix(0xa4)?,
            &group,
            &[&k.alice, &k.dave],
        ),
        (
            "a second approval of the first proposal",
            0xa1,
            fix(0xa1)?,
            &bob,
            &[&k.bob],
        ),
    ] {
        let signed = sign(draft.action(SERVER, grant.id()), signers)?;
        let message = baklava::parse(&grant.with_action(&signed)?)?;
        add(name, "request", request_key(id), signed.message(), message)?;
        let proposal = draft.to_json();
        if !proposals.contains(&proposal) {
            proposals.push(proposal);
        }
    }
    let list = sign(
        revoked_list(4, &[(g.agent()?.id(), agent.last().until)]),
        &[&k.org_a],
    )?;
    add(
        "the organization's list",
        "revoked",
        at("revoked"),
        list.message(),
        list.to_value(),
    )?;
    let (key, revoke) = (
        at(&format!("revokes/{}", handed.id())),
        revoke(ORG, handed.id()),
    );
    let revoke = sign(revoke, &[&k.alice])?;
    let message = baklava::parse(&handed.with_revoke(&revoke)?)?;
    add(
        "a person takes back what they passed on",
        "revoke",
        key,
        revoke.message(),
        message,
    )?;
    Ok(json!({ "proposals": proposals, "signed": out }))
}

fn revoked_list(seq: u64, layers: &[(Id, u64)]) -> RevokedList {
    RevokedList {
        org: ORG.into(),
        seq,
        from: now() - MINUTE,
        ids: layers.iter().copied().collect(),
    }
}

fn revoke(org: &str, id: Id) -> Revoke {
    Revoke {
        org: org.into(),
        id,
    }
}

/// What must be refused, each with its code. The workflows the server has are
/// the two in `signed.json`.
fn refused_file(g: &Grants, secret: &Value) -> Result<Value> {
    let k = &g.keys;
    let (alice, bob, agent) = (g.alice()?, g.bob()?, g.agent()?);
    let mut out = Vec::new();
    let mut add = |name: &str, kind: &str, key: String, raw: String, code: &str| {
        out.push(json!({ "name": name, "kind": kind, "key": key, "json": raw, "code": code }));
    };
    let ours = |name: &str| ("request", name.to_string(), request_key(0xb1));
    let draft = proposal(0xb1, &open_channel(2), open_input())?;
    let ask = |draft: &Draft, grant: &Grant, by: &[&SecretKey]| {
        sent(draft.action(SERVER, grant.id()), grant, by)
    };
    let good = ask(&draft, &alice, &[&k.alice])?;

    // Changed after signing.
    let sig = good["action"]["sigs"][0]["sig"].as_str().context("sig")?;
    let last = if sig.ends_with("00") { "01" } else { "00" };
    let other_sig = format!("{}{last}", &sig[..126]);
    let changed = [
        (
            "a changed amount",
            "/action/body/input/sats",
            900000.into(),
            "bad_signature",
        ),
        (
            "a changed id",
            "/action/id",
            nonce(0xb2).to_string().into(),
            "bad_signature",
        ),
        (
            "a changed end",
            "/action/until",
            (draft.until - 1).into(),
            "bad_signature",
        ),
        (
            "a changed signature",
            "/action/sigs/0/sig",
            other_sig.into(),
            "bad_signature",
        ),
        (
            "another person's grant",
            "/grant",
            bob.to_value(),
            "bad_signature",
        ),
        (
            "another server, not signed again",
            "/action/at",
            "other".into(),
            "wrong_place",
        ),
        (
            "another type",
            "/action/type",
            "workflow".into(),
            "unknown_type",
        ),
        ("another version", "/action/v", 2.into(), "wrong_version"),
        (
            "a longer grant",
            "/grant/layers/0/until",
            (now() + 900 * DAY).into(),
            "bad_signature",
        ),
        (
            "another holder",
            "/grant/layers/0/holder",
            k.intruder.public().to_value(),
            "bad_signature",
        ),
        (
            "a wider grant",
            "/grant/layers/0/terms/servers",
            json!([SERVER, "other"]),
            "bad_signature",
        ),
        (
            "another organization",
            "/grant/org",
            "other".into(),
            "wrong_org",
        ),
        (
            "a private key in the message",
            "/proof",
            (*k.alice.expose_hex()).as_str().into(),
            "malformed",
        ),
        (
            "a field that isn't there",
            "/action/note",
            "hi".into(),
            "malformed",
        ),
        (
            "a list for an object",
            "/action/body",
            json!([{}]),
            "malformed",
        ),
        (
            "a signature in capitals",
            "/action/sigs/0/sig",
            sig.to_uppercase().into(),
            "malformed",
        ),
        (
            "nobody's signature",
            "/action/sigs",
            json!([]),
            "not_enough",
        ),
        (
            "a null",
            "/action/body/input/note",
            Value::Null,
            "malformed",
        ),
        (
            "an end before its start",
            "/action/until",
            (draft.from - 1).into(),
            "malformed",
        ),
        (
            "a time as text",
            "/action/until",
            "2026-12-21T12:09:00Z".into(),
            "malformed",
        ),
        ("no layers", "/grant/layers", json!([]), "malformed"),
    ];
    for (name, place, to, code) in changed {
        let (kind, name, key) = ours(name);
        add(
            &name,
            kind,
            key,
            with(good.clone(), place, to).to_string(),
            code,
        );
    }
    let raw = good.to_string();
    for (name, from, to) in [
        (
            "a duplicate key",
            "{\"action\":{",
            "{\"action\":{\"at\":\"other\",",
        ),
        ("an amount with a point", "100000", "100000.0"),
        ("an amount with an exponent", "100000", "1e5"),
    ] {
        let (kind, name, key) = ours(name);
        let bad = raw.replacen(from, to, 1);
        anyhow::ensure!(bad != raw, "{name} is as it was");
        add(&name, kind, key, bad, "malformed");
    }
    let mut unsigned = good.clone();
    let action = unsigned["action"].as_object_mut().context("object")?;
    action.remove("sigs");
    add(
        "no signatures",
        "request",
        request_key(0xb1),
        unsigned.to_string(),
        "malformed",
    );
    let proposed = draft.to_json().to_string();
    add(
        "only the proposal",
        "request",
        request_key(0xb1),
        proposed,
        "malformed",
    );
    add(
        "another request's place",
        "request",
        request_key(0xb2),
        raw,
        "wrong_name",
    );

    // Signed properly, and not allowed.
    let id = |s: String| json!(s);
    let input = [
        ("too much", "sats", 1000001.into()),
        ("a number as text", "sats", "100000".into()),
        (
            "text around a match",
            "id",
            id(format!("x02{}", "ab".repeat(32))),
        ),
        (
            "a line after a match",
            "id",
            id(format!("02{}\n", "ab".repeat(32))),
        ),
        ("not one of the choices", "feerate", "free".into()),
        ("an input too many", "push_msat", 1.into()),
    ];
    let mut drafts = Vec::new();
    for (name, field, to) in input {
        let mut d = draft.clone();
        d.input.insert(field.into(), to);
        drafts.push((name, d, "bad_input"));
    }
    let d = |change: &dyn Fn(&mut Draft)| {
        let mut d = draft.clone();
        change(&mut d);
        d
    };
    let old = hash(&open_channel(1))?;
    let now = now();
    drafts.extend([
        ("an input too few", d(&|d| d.input.clear()), "bad_input"),
        (
            "ended",
            d(&|d| (d.from, d.until) = (now - 600, now)),
            "expired",
        ),
        (
            "dated in the future",
            d(&|d| (d.from, d.until) = (now + 61, now + 300)),
            "not_yet",
        ),
        (
            "over ten minutes long",
            d(&|d| d.until = d.from + 601),
            "lasts_too_long",
        ),
        (
            "an old version of the workflow",
            d(&|d| d.workflow_hash = old.clone()),
            "workflow_changed",
        ),
        (
            "a workflow the server lacks",
            d(&|d| d.workflow = "close-channel".into()),
            "unknown_workflow",
        ),
    ]);
    for (name, draft, code) in drafts {
        let v = ask(&draft, &alice, &[&k.alice])?.to_string();
        add(name, "request", request_key(0xb1), v, code);
    }
    let mut extra = draft.action(SERVER, alice.id());
    extra.body.insert("note".into(), "hi".into());
    let extra = sent(extra, &alice, &[&k.alice])?.to_string();
    add(
        "a body with an extra field",
        "request",
        request_key(0xb1),
        extra,
        "unknown_field",
    );

    // Permissions that don't allow it.
    let mine = |change: &dyn Fn(&mut Layer)| {
        let mut layer = layer(9, k.alice.public(), "Alice", &["fix"], 0);
        change(&mut layer);
        layer
    };
    let term = |name: &str, to: Value| mine(&|l| drop(l.terms.insert(name.into(), to.clone())));
    let lacks = |name: &str| mine(&|l| drop(l.terms.remove(name)));
    // Matching an input can take long, so only for who may use the workflow.
    let mut wrong = draft.clone();
    wrong.input.clear();
    let elsewhere = g.one(term("workflows", json!(["close-channel"])))?;
    let v = ask(&wrong, &elsewhere, &[&k.alice])?.to_string();
    let name = "a bad input to a workflow it may not use";
    add(
        name,
        "request",
        request_key(0xb1),
        v,
        "workflow_not_allowed",
    );
    let revoked = g.one(layer(0xee, k.alice.public(), "Mallory", &["fix"], 0))?;
    for (name, layer, code) in [
        ("an expired permission", mine(&|l| l.until = now), "expired"),
        (
            "a permission that hasn't started",
            mine(&|l| l.from = now + 61),
            "not_yet",
        ),
        (
            "a permission for another server",
            term("servers", json!(["other"])),
            "wrong_server",
        ),
        (
            "a permission for other workflows",
            term("workflows", json!(["close-channel"])),
            "workflow_not_allowed",
        ),
        (
            "a term that isn't there",
            term("max_btc", 1.into()),
            "unknown_term",
        ),
        (
            "a level that isn't there",
            term("levels", json!(["fix", "all"])),
            "unknown_term",
        ),
        (
            "a limit of nothing",
            term("limits", json!({ "sats": 0 })),
            "unknown_term",
        ),
        (
            "limits with no unit",
            term("limits", json!({})),
            "unknown_term",
        ),
        ("a wildcard", term("servers", json!(["*"])), "unknown_term"),
        ("no servers", term("servers", json!([])), "unknown_term"),
        (
            "a name that hides something",
            term("who", "Al\u{202e}ice".into()),
            "unknown_term",
        ),
        ("a layer without levels", lacks("levels"), "malformed"),
        ("a layer without servers", lacks("servers"), "malformed"),
        ("a layer without a name", lacks("who"), "malformed"),
    ] {
        let v = ask(&draft, &g.one(layer)?, &[&k.alice])?.to_string();
        add(name, "request", request_key(0xb1), v, code);
    }
    let wide = |n, holder: &SecretKey, pass| layer(n, holder.public(), "Watcher", ALL, pass);
    let looker = layer(0x0a, k.agent.public(), "Looker", &["look"], 1);
    let widened = pass_on(
        &g.alice_passes(looker)?,
        wide(0x0b, &k.intruder, 0),
        &k.agent,
    )?;
    let another = first("another-app", mine(&|_| {}), &k.org_a)?;
    let foreign = first(APP, wide(0x0c, &k.intruder, 0), &k.intruder)?;
    let stranger = pass_on(&alice, wide(0x0c, &k.intruder, 0), &k.intruder)?;
    // What the library would not make: put together from parts.
    let layers = |all: &[&Value]| with(alice.to_value(), "/layers", json!(all));
    let handed = g.alice_passes(layer(
        8,
        k.agent.public(),
        "Alice's agent",
        &["look", "fix"],
        0,
    ))?;
    let by_agent = ask(&draft, &handed, &[&k.agent])?;
    let (handed, bobs) = (handed.to_value(), bob.to_value());
    let moved = layers(&[&bobs["layers"][0], &handed["layers"][1]]);
    let seventeen = layers(&[&handed["layers"][0]; 17]);
    let mut out_of_turn = g.group()?;
    out_of_turn.add(k.intruder.sign(out_of_turn.message()));
    // More of the group could still sign the request, but not this.
    let too_few = pass_on(&g.group_of(0x0e, 1)?, wide(0x0c, &k.agent, 0), &k.alice)?;
    let elsewhere = draft.action("other", alice.id());
    let mut as_secret = draft.action(SERVER, alice.id());
    as_secret.type_name = "secret".into();
    let as_secret = sent(as_secret, &alice, &[&k.alice])?;
    for (name, v, code) in [
        (
            "a revoked permission",
            ask(&draft, &revoked, &[&k.alice])?,
            "revoked",
        ),
        (
            "another app's permission",
            ask(&draft, &another, &[&k.alice])?,
            "wrong_app",
        ),
        (
            "an agent asks for a fix",
            ask(&draft, &agent, &[&k.agent])?,
            "level_not_allowed",
        ),
        (
            "an agent grants itself more",
            ask(&draft, &widened, &[&k.intruder])?,
            "level_not_allowed",
        ),
        (
            "a grant with its last layer dropped",
            with(by_agent.clone(), "/grant", alice.to_value()),
            "bad_signature",
        ),
        (
            "a grant the organization didn't sign",
            ask(&draft, &foreign, &[&k.intruder])?,
            "bad_signature",
        ),
        (
            "a layer the holder didn't sign",
            ask(&draft, &stranger, &[&k.intruder])?,
            "bad_signature",
        ),
        (
            "a layer moved under another",
            with(by_agent.clone(), "/grant", moved),
            "bad_signature",
        ),
        (
            "seventeen layers",
            with(by_agent, "/grant", seventeen),
            "malformed",
        ),
        (
            "a grant that a stranger signed too",
            ask(&draft, &out_of_turn, &[&k.alice, &k.dave])?,
            "bad_signature",
        ),
        (
            "a group, and someone else",
            ask(&draft, &g.group()?, &[&k.alice, &k.bob])?,
            "bad_signature",
        ),
        (
            "a permission that too few of a group handed on",
            ask(&draft, &too_few, &[&k.agent])?,
            "not_enough",
        ),
        (
            "for another server",
            sent(elsewhere, &alice, &[&k.alice])?,
            "wrong_place",
        ),
        ("signed as another type", as_secret.clone(), "unknown_type"),
        (
            "signed as another type, and renamed",
            with(as_secret, "/action/type", "request".into()),
            "bad_signature",
        ),
    ] {
        add(name, "request", request_key(0xb1), v.to_string(), code);
    }

    // The other kinds.
    let fixer = g.one(layer(9, k.alice.public(), "Alice", &["look", "fix"], 0))?;
    let mut only = layer(9, k.alice.public(), "Alice", &["author"], 0);
    only.terms.insert("workflows".into(), json!(["watch"]));
    let only = g.one(only)?;
    let publish = |kind, body: &Value, grant: &Grant, by| {
        sent(standing(kind, 0xb1, body, grant), grant, &[by])
    };
    let mut elsewhere = standing(Kind::Secret, 0xb1, secret, &alice);
    elsewhere.at = "other".into();
    let mut long = standing(Kind::Workflow, 0xb1, &watch(), &alice);
    long.until = long.from + 366 * DAY;
    let kept = publish(Kind::Secret, secret, &alice, &k.alice)?;
    let (w, s) = (Kind::Workflow, Kind::Secret);
    for (name, kind, place, v, code) in [
        (
            "an agent signs a workflow",
            w,
            "workflows/watch",
            publish(w, &watch(), &agent, &k.agent)?,
            "level_not_allowed",
        ),
        (
            "a fixer signs a workflow",
            w,
            "workflows/watch",
            publish(w, &watch(), &fixer, &k.alice)?,
            "level_not_allowed",
        ),
        (
            "a workflow in another's place",
            w,
            "workflows/open-channel",
            publish(w, &watch(), &alice, &k.alice)?,
            "wrong_name",
        ),
        (
            "a workflow outside the permission",
            w,
            "workflows/open-channel",
            publish(w, &open_channel(2), &only, &k.alice)?,
            "workflow_not_allowed",
        ),
        (
            "a workflow for over a year",
            w,
            "workflows/watch",
            sent(long, &alice, &[&k.alice])?,
            "lasts_too_long",
        ),
        (
            "a request in a workflow's place",
            w,
            "workflows/open-channel",
            good,
            "unknown_type",
        ),
        (
            "a secret from a permission for some workflows",
            s,
            "secrets/channels",
            publish(s, secret, &only, &k.alice)?,
            "workflow_not_allowed",
        ),
        (
            "a secret for another server",
            s,
            "secrets/channels",
            sent(elsewhere, &alice, &[&k.alice])?,
            "wrong_place",
        ),
        (
            "a secret bound elsewhere",
            s,
            "secrets/channels",
            with(
                kept.clone(),
                "/action/body/binding/address",
                "evil:9735".into(),
            ),
            "bad_signature",
        ),
        (
            "a secret in another's place",
            s,
            "secrets/pay",
            kept,
            "wrong_name",
        ),
        (
            "Macs from a permission for some workflows",
            Kind::Macs,
            "macs",
            publish(Kind::Macs, &macs(100), &only, &k.alice)?,
            "workflow_not_allowed",
        ),
        (
            "a Mac with an address that isn't the list's to give",
            Kind::Macs,
            "macs",
            publish(Kind::Macs, &macs(2), &alice, &k.alice)?,
            "malformed",
        ),
    ] {
        add(name, kind.as_str(), at(place), v.to_string(), code);
    }

    // What takes permissions back.
    let list = |seq, by| -> Result<String> {
        let gone = [(alice.id(), alice.last().until)];
        Ok(sign(revoked_list(seq, &gone), &[by])?
            .to_value()
            .to_string())
    };
    add(
        "a person writes the organization's list",
        "revoked",
        at("revoked"),
        list(4, &k.alice)?,
        "bad_signature",
    );
    add(
        "an older list",
        "revoked",
        at("revoked"),
        list(2, &k.org_a)?,
        "list_too_old",
    );
    let gone = |org, by| -> Result<String> {
        let revoke = sign(revoke(org, bob.id()), &[by])?;
        text(bob.with_revoke(&revoke)?)
    };
    let key = at(&format!("revokes/{}", bob.id()));
    let elsewhere = at(&format!("revokes/{}", alice.id()));
    add(
        "a person takes back another's",
        "revoke",
        key.clone(),
        gone(ORG, &k.alice)?,
        "bad_signature",
    );
    add(
        "another organization's word",
        "revoke",
        key,
        gone("other", &k.org_a)?,
        "wrong_org",
    );
    add(
        "stored as if for another layer",
        "revoke",
        elsewhere,
        gone(ORG, &k.org_a)?,
        "wrong_name",
    );

    // Not refused, and not enough: it waits for one more of the group.
    let begun = ask(&draft, &g.group()?, &[&k.alice])?;
    let waiting = json!([{ "name": "one of two so far", "kind": "request",
                           "key": request_key(0xb1), "json": begun.to_string() }]);
    let gone = json!([{ "id": revoked.id().to_string(), "until": revoked.last().until }]);
    Ok(json!({ "revoked": { "seq": 3, "ids": gone }, "cases": out, "waiting": waiting }))
}

fn inputs_file() -> Value {
    let manifest = open_channel(2)["manifest"].clone();
    let id = format!("02{}", "ab".repeat(32));
    let m = |path: &str, to: Value| with(manifest.clone(), path, to);
    let pattern = |p: &str| m("/input/id/pattern", p.into());
    let look = watch()["manifest"].clone();
    json!({
        "manifest": manifest,
        "titles": [
            { "input": open_input(), "title": format!("Open a 100000 sat channel to {id}") },
        ],
        // Values of a string field whose pattern takes anything.
        "values": ["", "a b", "Zo\u{eb}", "\u{65e5}\u{672c}", "\u{1f44d}", "\u{5e9}\u{5dc}"],
        "values_refused": [
            { "name": "a line break", "value": "a\nb" },
            { "name": "a soft hyphen", "value": "a\u{ad}b" },
            { "name": "a joiner that shows nothing", "value": "a\u{34f}b" },
            { "name": "a Hangul filler", "value": "a\u{115f}b" },
            { "name": "a zero-width space", "value": "a\u{200b}b" },
            { "name": "a zero-width joiner", "value": "a\u{200d}b" },
            { "name": "a line separator", "value": "a\u{2028}b" },
            { "name": "text turned round", "value": "a\u{202e}b" },
            { "name": "an empty Braille pattern", "value": "a\u{2800}b" },
            { "name": "a blank Hangul letter", "value": "a\u{3164}b" },
            { "name": "a variation selector", "value": "\u{2764}\u{fe0f}" },
            { "name": "a byte order mark", "value": "a\u{feff}b" },
            { "name": "a half-width blank letter", "value": "a\u{ffa0}b" },
            { "name": "a tag", "value": "a\u{e0041}b" },
            { "name": "a late variation selector", "value": "a\u{e0100}b" },
        ],
        "manifests_refused": [
            { "name": "every on a fix", "manifest": m("/every", 60.into()) },
            { "name": "every under ten seconds", "manifest": with(look.clone(), "/every", 9.into()) },
            { "name": "every with input", "manifest": with(look.clone(), "/input",
                json!({ "x": { "type": "bool", "label": "X" } })) },
            { "name": "words for a step it doesn't list", "manifest": m("/does", json!({ "cln/pay": "Pays an invoice" })) },
            { "name": "a step's words with a hidden mark", "manifest": m("/does", json!({ "cln/open": "Opens\u{202e}" })) },
            { "name": "a step with empty words", "manifest": m("/does", json!({ "cln/open": "" })) },
            { "name": "a step twice", "manifest": m("/steps", json!(["cln/open", "cln/open"])) },
            { "name": "no steps", "manifest": m("/steps", json!([])) },
            { "name": "level author", "manifest": m("/level", "author".into()) },
            { "name": "a title with a field that isn't there", "manifest": m("/title", "Pay {who}".into()) },
            { "name": "a title with half a field", "manifest": m("/title", "Pay {id".into()) },
            { "name": "a title that turns the text round", "manifest": m("/title", "Pay \u{202e}".into()) },
            { "name": "a title with a blank letter", "manifest": m("/title", "Pay \u{3164}".into()) },
            { "name": "a label with a blank symbol", "manifest": m("/input/id/label", "Node\u{2800}".into()) },
            { "name": "an option with a hidden mark", "manifest": m("/input/id", json!({ "type": "string",
                "label": "Node", "enum": ["a\u{34f}"] })) },
            { "name": "a string with no rule", "manifest": m("/input/id", json!({ "type": "string", "label": "Node" })) },
            { "name": "a string with two rules", "manifest": m("/input/id/enum", json!(["a"])) },
            { "name": "an int with no max", "manifest": m("/input/sats", json!({ "type": "int", "min": 1, "label": "Size" })) },
            { "name": "min above max", "manifest": m("/input/sats/min", 2000000.into()) },
            { "name": "a field with no label", "manifest": m("/input/id", json!({ "type": "string", "pattern": "a" })) },
            { "name": "33 fields", "manifest": m("/input", (0..33).map(|i| (format!("f{i}"),
                json!({ "type": "bool", "label": "X" }))).collect::<Map<_, _>>().into()) },
            { "name": "a field named badly", "manifest": m("/input/Bad-Name", json!({ "type": "bool", "label": "X" })) },
            { "name": "a pattern with \\d", "manifest": pattern(r"\d+") },
            { "name": "a pattern with a word's start", "manifest": pattern(r"\<a") },
            { "name": "a pattern with a word's end", "manifest": pattern(r"a\>") },
            { "name": "a pattern that ignores case", "manifest": pattern("(?i)a") },
            { "name": "a pattern that looks ahead", "manifest": pattern("(?=a)a") },
            { "name": "a pattern with a named class", "manifest": pattern("[[:alpha:]]") },
            { "name": "a pattern that doesn't compile", "manifest": pattern("(a") },
            { "name": "a pattern that closes our group", "manifest": pattern("a)|(b") },
        ],
    })
}

fn runner_file(keys: &RunnerKeys, g: &Grants, secret: &Value) -> Result<Value> {
    let at = "2026-12-21T12:00:00Z";
    let hash_of = |w: Value| -> Result<Value> {
        Ok(
            json!({ "name": w["name"], "version": w["version"], "hash": hash(&w)?,
                   "level": w["manifest"]["level"] }),
        )
    };
    let info = json!({ "sign_key": keys.sign_key(), "seal_key": keys.seal_key(),
        "ids": { "cln": format!("02{}", "cd".repeat(32)) }, "at": at, "revocations": 1, "macs": 1,
        "workflows": [hash_of(open_channel(2))?, hash_of(watch())?] });
    let state = json!({ "seq": 1, "prev": "", "at": at, "type": "state",
        "data": { "node": { "alias": "lsp", "block_height": 120 }, "channels": [] } });
    let first = keys.sign(RunnerKind::Report, SERVER, &state)?;
    let alert = json!({ "seq": 2, "prev": hash(&first)?, "at": at, "type": "alert", "data": {
        "alerts": [{ "key": "peer-offline/02ab", "severity": "low", "title": "A peer is offline",
                     "detail": "Bob's node hasn't answered for 5 minutes" }], "cleared": [] } });
    let done = json!({ "id": nonce(0xa1).to_string(), "workflow": "open-channel", "status": "done", "at": at,
        "output": { "channel_id": "ef".repeat(32), "txid": "ab".repeat(32) } });
    let refused = json!({ "id": nonce(0xb1).to_string(), "status": "refused", "at": at,
        "error": { "code": "bad_signature", "message": "a signature is not good" } });
    let offer = json!({ "secret": secret, "limits": [["method=open"], ["rate=10"]],
        "trust": g.trust()?.id().to_string(), "at": at });
    let place = |p: String| format!("servers/{SERVER}/{p}.json");
    let mut objects = Vec::new();
    for (name, kind, key, body) in [
        ("info", RunnerKind::Info, place("info".into()), &info),
        (
            "the first report",
            RunnerKind::Report,
            report_key(SERVER, 1),
            &state,
        ),
        (
            "an alert",
            RunnerKind::Report,
            report_key(SERVER, 2),
            &alert,
        ),
        (
            "a result",
            RunnerKind::Result,
            place(format!("results/{}", nonce(0xa1))),
            &done,
        ),
        (
            "a refused request",
            RunnerKind::Result,
            place(format!("results/{}", nonce(0xb1))),
            &refused,
        ),
        (
            "a secret the server made",
            RunnerKind::Offer,
            place("offers/channels".into()),
            &offer,
        ),
    ] {
        let object = keys.sign(kind, SERVER, body)?;
        objects.push(
            json!({ "name": name, "kind": kind.as_str(), "key": key, "hash": hash(&object)?,
            "signing_text": text(runner::signing_bytes(kind, SERVER, body)?)?, "object": object }),
        );
    }
    let result = keys.sign(RunnerKind::Result, SERVER, &done)?;
    let other = runner_keys_of_another()?;
    let bad = [
        (
            "a changed body",
            "result",
            with(result.clone(), "/body/status", "failed".into()),
            "bad_signature",
        ),
        (
            "another server's",
            "result",
            keys.sign(RunnerKind::Result, "other", &done)?,
            "wrong_server",
        ),
        (
            "another server's, renamed",
            "result",
            with(
                keys.sign(RunnerKind::Result, "other", &done)?,
                "/server",
                SERVER.into(),
            ),
            "bad_signature",
        ),
        (
            "another runner's",
            "result",
            other.sign(RunnerKind::Result, SERVER, &done)?,
            "bad_signature",
        ),
        (
            "info from another runner",
            "info",
            other.sign(RunnerKind::Info, SERVER, &info)?,
            "bad_signature",
        ),
        (
            "a secret offered by another runner",
            "offer",
            other.sign(RunnerKind::Offer, SERVER, &offer)?,
            "bad_signature",
        ),
        ("another kind", "result", first, "wrong_kind"),
        (
            "another kind, renamed",
            "report",
            with(result.clone(), "/kind", "report".into()),
            "bad_signature",
        ),
        (
            "a field too many",
            "result",
            with(result, "/note", "hi".into()),
            "unknown_field",
        ),
    ];
    let bad = bad.map(|(name, kind, object, code)| {
        json!({ "name": name, "kind": kind, "object": object, "code": code })
    });
    Ok(json!({ "sign_key": keys.sign_key(), "server": SERVER, "objects": objects, "refused": bad }))
}

fn runner_keys_of_another() -> Result<RunnerKeys> {
    Ok(RunnerKeys::from_hex(
        &"51".repeat(32),
        &"52".repeat(32),
        &"53".repeat(32),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_files_are_the_ones_committed() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/fixtures");
        for (name, value) in build(&dir).unwrap() {
            let file = std::fs::read_to_string(dir.join(name)).unwrap();
            assert!(
                file == pretty(&value).unwrap(),
                "{name}: run `cargo run -p strut-run-fixtures -- docs/fixtures`"
            );
        }
    }
}
