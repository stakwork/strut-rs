//! `samples/`: what every implementation of SPEC.md is tested against.
//!
//! `UPDATE=1 cargo test --test samples` writes the files again. They come out
//! the same every time, or a test here fails.

mod cases;
#[path = "../common/mod.rs"]
mod common;
mod curves;
mod make;
mod rules;

use std::collections::{BTreeMap, BTreeSet};

use baklava::{
    Action, Alg, Code, Grant, Revoke, RevokedList, SecretKey, Signed, Sigs, Token, Trust,
};
use serde_json::{Value, json};

use cases::World;
use common::{FILES, Outcome, read_json, repo, run, samples, signed_things};
use rules::RULES;

fn setup(w: &World) -> Value {
    let keys: Vec<_> = w.p.all().iter()
        .map(|k| json!({ "label": k.label, "alg": k.alg.as_str(), "key": k.hex(), "secret": k.secret_hex() }))
        .collect();
    json!({
        "about": "What the samples share. README.md says how to read it. The keys are made from public text: never use them.",
        "given": {
            "now": make::NOW, "trust": w.p.trust(), "names": ["node-1", "fleet"],
            "revoked": { "seq": 0, "from": 0, "ids": [] }, "used": [], "asks": 1_000,
            "algs": Alg::ALL.iter().map(|a| a.as_str()).collect::<Vec<_>>(),
        },
        "app": {
            "name": "demo", "list_bytes": common::LIST_BYTES,
            "types": { "pay": { "used": "once", "lasts": common::PAY_LASTS },
                       "publish": { "used": "standing", "lasts": common::PUBLISH_LASTS } },
        },
        "keys": keys,
    })
}

/// Every file as it should be.
fn made() -> BTreeMap<String, Value> {
    let w = World::new();
    let setup = setup(&w);
    let mut out = BTreeMap::new();
    let all = cases::all(&w);
    let mut by_rule: BTreeMap<&str, [Vec<Value>; 2]> = BTreeMap::new();
    for (file, mut samples) in all.files {
        for s in &mut samples {
            if s["expect"] == "ok" {
                let Outcome::Ok(gives) = run(&setup, s) else {
                    panic!("{}: {:?}", s["name"], run(&setup, s));
                };
                // Those are long enough as they are.
                if file != "large" {
                    s["gives"] = gives;
                    s["signed"] = signed_things(s).into();
                }
            }
            let rule = RULES.iter().find(|r| r.id == s["rule"]);
            let rule = rule.unwrap_or_else(|| panic!("no rule {}", s["rule"])).id;
            let good = usize::from(s["expect"] == "ok");
            by_rule.entry(rule).or_default()[good].push(s["name"].clone());
        }
        out.insert(file.to_string(), json!({ "samples": samples }));
    }
    let rules: Vec<_> = RULES
        .iter()
        .map(|r| {
            let [refused, good] = by_rule.remove(r.id).unwrap_or_default();
            let mut one = json!({ "id": r.id, "says": r.says, "refused": refused, "good": good });
            if let Some(why) = r.unrefused {
                one["none_refused"] = why.into();
            }
            one
        })
        .collect();
    out.insert("rules".into(), json!({ "rules": rules }));
    out.insert("setup".into(), setup);
    out
}

#[test]
fn the_committed_files_are_what_this_makes() {
    let update = std::env::var_os("UPDATE").is_some();
    let made = made();
    let mut names: Vec<_> = made.keys().map(String::as_str).collect();
    names.retain(|n| !["rules", "setup"].contains(n));
    assert_eq!(
        names.into_iter().collect::<BTreeSet<_>>(),
        FILES.iter().copied().collect()
    );
    for (name, value) in made {
        let path = repo(&format!("samples/{name}.json"));
        let text = serde_json::to_string_pretty(&value).unwrap() + "\n";
        if update {
            std::fs::write(&path, &text).unwrap();
        }
        let there = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            there == text,
            "samples/{name}.json is not what this makes: UPDATE=1 cargo test --test samples"
        );
    }
}

#[test]
fn every_sample_ends_as_it_says() {
    let setup = read_json("samples/setup.json");
    let mut wrong = Vec::new();
    for s in samples() {
        let end = run(&setup, &s);
        let same = match &end {
            Outcome::Ok(gives) => s.get("gives").is_none_or(|g| g == gives),
            _ => true,
        };
        if s["expect"] != end.text() || !same {
            wrong.push(format!(
                "{}: {} expected, not {end:?}",
                s["name"], s["expect"]
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn every_rule_and_every_code_has_a_refused_sample() {
    let spec = std::fs::read_to_string(repo("SPEC.md")).unwrap();
    let flat = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let spec = flat(&spec);
    let rules = read_json("samples/rules.json");
    let mut ids = BTreeSet::new();
    for r in rules["rules"].as_array().unwrap() {
        assert!(ids.insert(r["id"].as_str().unwrap()), "{} twice", r["id"]);
        assert!(
            spec.contains(&flat(r["says"].as_str().unwrap())),
            "{} is not in the spec",
            r["id"]
        );
        let refused = !r["refused"].as_array().unwrap().is_empty();
        assert_ne!(refused, r.get("none_refused").is_some(), "{}", r["id"]);
    }
    let (mut names, mut codes) = (BTreeSet::new(), BTreeSet::new());
    for s in samples() {
        assert!(
            names.insert(s["name"].as_str().unwrap().to_string()),
            "{} twice",
            s["name"]
        );
        codes.insert(s["expect"].as_str().unwrap().to_string());
    }
    for code in Code::ALL {
        assert!(codes.contains(code.as_str()), "no sample has {code}");
    }
}

/// The crate makes every good sample again, byte for byte, from what it says
/// and the test keys.
#[test]
fn the_crate_makes_every_good_sample() {
    let keys = Secrets::new();
    let mut made = 0;
    for s in samples()
        .iter()
        .filter(|s| s["expect"] == "ok" && s["check"] != "json")
    {
        let sent = common::sent(s);
        let text = std::str::from_utf8(&sent).unwrap();
        let v: Value = serde_json::from_slice(&sent).unwrap_or_default();
        let again: Vec<u8> = match s["check"].as_str().unwrap() {
            "grant" => keys
                .grant(&Grant::parse(&sent, Alg::ALL).unwrap())
                .to_bytes()
                .unwrap(),
            "token" => {
                let token = Token::parse(text, Alg::ALL).unwrap();
                let last = token
                    .grant()
                    .last()
                    .holder
                    .single()
                    .unwrap()
                    .hex()
                    .to_string();
                let token = Token::new(keys.grant(token.grant()), keys.0[&last].clone()).unwrap();
                token.to_text().unwrap().as_bytes().to_vec()
            }
            "action" => {
                let action = Signed::<Action>::read(&v["action"], Alg::ALL).unwrap();
                let grant = keys.grant(&Grant::read(&v["grant"], Alg::ALL).unwrap());
                grant.with_action(&keys.signed(&action)).unwrap()
            }
            "revoke" => {
                let revoke = Signed::<Revoke>::read(&v["revoke"], Alg::ALL).unwrap();
                let grant = keys.grant(&Grant::read(&v["grant"], Alg::ALL).unwrap());
                grant.with_revoke(&keys.signed(&revoke)).unwrap()
            }
            "revoked" => keys
                .signed(&Signed::<RevokedList>::read(&v, Alg::ALL).unwrap())
                .to_bytes()
                .unwrap(),
            _ => keys
                .signed(&Signed::<Trust>::read(&v, Alg::ALL).unwrap())
                .to_bytes()
                .unwrap(),
        };
        assert!(again == sent, "{}", s["name"]);
        made += 1;
    }
    assert!(made > 75, "only {made}");
}

/// Every key the good samples sign with, by its public half.
struct Secrets(BTreeMap<String, SecretKey>);

impl Secrets {
    fn new() -> Self {
        let w = World::new();
        let mut all: Vec<SecretKey> = w.p.all().iter().map(|k| k.secret.clone()).collect();
        for i in 0..33 {
            for of in ["member", "floor"] {
                all.push(make::key(Alg::ALL[i % 3], &format!("{of} {i}")).secret);
            }
        }
        for alg in [Alg::P256, Alg::Secp256k1] {
            let secret = hex::decode(curves::small_scalar(alg).1).unwrap();
            all.push(SecretKey::from_bytes(alg, &secret.try_into().unwrap()).unwrap());
        }
        Self(
            all.into_iter()
                .map(|k| (k.public().hex().to_string(), k))
                .collect(),
        )
    }

    fn by<'a>(&'a self, sigs: &'a Sigs) -> impl Iterator<Item = &'a SecretKey> {
        sigs.iter().map(|s| &self.0[s.by()])
    }

    fn signed<T: baklava::Content + Clone>(&self, old: &Signed<T>) -> Signed<T> {
        let mut new = Signed::new(old.content().clone()).unwrap();
        for key in self.by(old.sigs()) {
            let sig = key.sign(new.message());
            new.add(sig);
        }
        new
    }

    fn grant(&self, old: &Grant) -> Grant {
        let mut new: Option<Grant> = None;
        for (id, layer) in old.layers() {
            let mut next = match &new {
                None => Grant::first(old.org(), old.app(), layer.clone()).unwrap(),
                Some(g) => g.pass_on(layer.clone()).unwrap(),
            };
            for key in self.by(old.up_to(id).unwrap().sigs()) {
                let sig = key.sign(next.message());
                next.add(sig);
            }
            new = Some(next);
        }
        new.unwrap()
    }
}

/// Section 5: the id does not say who signed.
#[test]
fn the_same_action_keeps_its_id_whoever_signs() {
    let ids: BTreeSet<String> = samples()
        .iter()
        .filter(|s| s["rule"] == "5.id" || s["rule"] == "7.anyone")
        .map(|s| s["signed"][1]["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids.len(), 1);
}
