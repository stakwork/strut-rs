//! `docs/fixtures/`: what is accepted, and why the rest is refused.

mod common;

use std::sync::Arc;

use baklava::{Action, Alg, Grant, Hex, Id, Layer, Proof, Revoked};
use common::{fixture, heard, key, list, none, now, reader, runner, s};
use serde_json::{Value, json};
use sr_trust::app::{APP, REQUEST_LASTS, STANDING_LASTS};
use sr_trust::json::{hash, jcs, parse};
use sr_trust::runner::{self, RunnerKind};
use sr_trust::{
    Code, Draft, Kind, Manifest, Refusal, Request, Workflows, check_version, seal, sign, tightest,
};

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap()
}

/// The good ones of one kind, or all.
fn signed(kind: &str) -> Vec<Value> {
    let f = fixture("signed.json");
    let all = list(&f["signed"]).iter();
    all.filter(|e| kind.is_empty() || e["kind"] == kind)
        .cloned()
        .collect()
}

fn workflows() -> Workflows {
    let one = |e: &Value| {
        let bytes = e["message"].to_string();
        let name = name_in(s(&e["key"]));
        let w = reader().workflow(name, bytes.as_bytes(), now(), &none());
        (name.to_string(), Arc::new(w.unwrap()))
    };
    signed("workflow").iter().map(one).collect()
}

fn name_in(key: &str) -> &str {
    let name = key.rsplit('/').next().unwrap();
    name.strip_suffix(".json").unwrap()
}

fn code(e: Refusal) -> &'static str {
    e.code.as_str()
}

/// Reads an object as the runner would, from the key it is stored under.
/// `Ok(false)`: a request that waits for more of a group.
fn read(kind: &str, key: &str, bytes: &[u8], revoked: &Revoked) -> Result<bool, Refusal> {
    let (r, name, mut heard) = (reader(), name_in(key), heard(revoked));
    match kind {
        "request" => r
            .request(name, bytes, now(), revoked, workflows())
            .map(|r| r.is_some()),
        "workflow" => r.workflow(name, bytes, now(), revoked).map(|_| true),
        "secret" => r.secret(name, bytes, now(), revoked).map(|_| true),
        "macs" => r.macs(bytes, now(), revoked).map(|_| true),
        "revoked" => heard.list(&r, bytes, now()).map(|_| true),
        "revoke" => heard.one(&r, name, bytes).map(|_| true),
        other => panic!("{other}"),
    }
}

/// The good request of this name.
fn request(name: &str, revoked: &Revoked) -> Result<Option<Request>, Refusal> {
    let e = signed("request").into_iter().find(|e| e["name"] == name);
    let e = e.unwrap();
    let bytes = e["message"].to_string();
    let id = name_in(s(&e["key"]));
    reader().request(id, bytes.as_bytes(), now(), revoked, workflows())
}

#[test]
fn json_is_strict_and_canonical() {
    let f = fixture("json.json");
    for c in list(&f["canonical"]) {
        let v = parse(s(&c["json"]).as_bytes()).unwrap();
        assert_eq!(text(jcs(&v).unwrap()), s(&c["canonical"]), "{}", c["name"]);
        assert_eq!(hash(&v).unwrap(), s(&c["sha256"]));
    }
    for c in list(&f["refused"]) {
        let e = parse(s(&c["json"]).as_bytes()).unwrap_err();
        assert_eq!(e.code.as_str(), s(&c["code"]), "{}", c["name"]);
    }
    assert_eq!(parse(&[b'['; 40]).unwrap_err().code, Code::Malformed);
    assert_eq!(
        parse(&vec![b' '; 1024 * 1024 + 1]).unwrap_err().code,
        Code::TooLarge
    );
    assert_eq!(
        jcs(&json!({ "a": null })).unwrap_err().code,
        Code::NullValue
    );
    assert_eq!(jcs(&json!(0.5)).unwrap_err().code, Code::BadNumber);
}

#[test]
fn every_grant_signs_what_it_allows() {
    for c in list(&fixture("grants.json")) {
        let grant = Grant::read(&c["grant"], Alg::ALL).unwrap();
        for ((id, _), want) in grant.layers().zip(list(&c["layers"])) {
            let signed = grant.up_to(id).unwrap().message().bytes().to_vec();
            assert_eq!(text(signed), s(&want["signing_text"]));
            assert_eq!(id.to_string(), s(&want["id"]));
        }

        let proposals = &fixture("signed.json")["proposals"];
        let look = list(proposals).iter().find(|p| p["workflow"] == "watch");
        let draft = Draft::from_json(look.unwrap()).unwrap();
        let signers: Vec<_> = list(&c["signers"]).iter().map(|n| key(s(n))).collect();
        let action = draft.action("lsp", grant.id());
        let bytes = sign(action, &grant, &signers.iter().collect::<Vec<_>>()).unwrap();
        let id = draft.id.to_string();
        let got = reader().request(&id, &bytes, now(), &none(), workflows());
        // One of them is limited to another workflow.
        if c["name"] == "a person passes less on to an agent" {
            assert_eq!(code(got.unwrap_err()), "workflow_not_allowed");
        } else {
            let got = got.unwrap_or_else(|e| panic!("{}: {e}", c["name"]));
            assert_eq!(got.unwrap().run().limits, [].into());
        }
    }
}

#[test]
fn what_is_good_is_read() {
    let proposals = &fixture("signed.json")["proposals"];
    for e in signed("") {
        let bytes = e["message"].to_string();
        let got = read(s(&e["kind"]), s(&e["key"]), bytes.as_bytes(), &none());
        assert_eq!(got, Ok(true), "{}", e["name"]);
        // The text signed is the content of the message, and nothing else.
        let (head, body) = s(&e["signing_text"]).split_once('\n').unwrap();
        let (kind, content) = match s(&e["kind"]) {
            "revoked" => ("revoked", &e["message"]),
            "revoke" => ("revoke", &e["message"]["revoke"]),
            _ => ("action", &e["message"]["action"]),
        };
        assert_eq!(head, format!("baklava/v1/{kind}"));
        let mut content = content.clone();
        content.as_object_mut().unwrap().remove("sigs");
        assert_eq!(body, text(jcs(&content).unwrap()));
        // A request is what was proposed: its id, its times and its body.
        if e["kind"] == "request" {
            let mut asked = content["body"].clone();
            for name in ["id", "from", "until"] {
                asked[name] = content[name].clone();
            }
            assert!(list(proposals).contains(&asked), "{}", e["name"]);
        }
    }
    assert_eq!(signed("workflow").len(), 2);
}

#[test]
fn what_is_bad_is_refused_for_the_right_reason() {
    let f = fixture("refused.json");
    let mut revoked = none();
    revoked.seq = f["revoked"]["seq"].as_u64().unwrap();
    for gone in list(&f["revoked"]["ids"]) {
        let id = Id::parse(s(&gone["id"])).unwrap();
        revoked.ids.insert(id, gone["until"].as_u64().unwrap());
    }
    let mut wrong = Vec::new();
    let mut check = |c: &Value, want: &str| {
        let bytes = s(&c["json"]).as_bytes();
        let got = read(s(&c["kind"]), s(&c["key"]), bytes, &revoked);
        let code = match &got {
            Ok(true) => "accepted",
            Ok(false) => "waits",
            Err(e) => e.code.as_str(),
        };
        if code != want {
            wrong.push(format!("{}: {want}, but got {got:?}", c["name"]));
        }
    };
    list(&f["cases"])
        .iter()
        .for_each(|c| check(c, s(&c["code"])));
    list(&f["waiting"]).iter().for_each(|c| check(c, "waits"));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Every good object, read as every other kind and from every other's place.
#[test]
fn kinds_and_places_do_not_mix() {
    let all = signed("");
    let is_action = |v: &Value| !["revoked", "revoke"].contains(&s(&v["kind"]));
    for a in &all {
        for b in all.iter().filter(|b| b["key"] != a["key"]) {
            let bytes = a["message"].to_string();
            let e = read(s(&b["kind"]), s(&b["key"]), bytes.as_bytes(), &none());
            let want = match (a["kind"] == b["kind"], is_action(a) && is_action(b)) {
                (true, _) => "wrong_name",
                (_, true) => "unknown_type",
                _ => "malformed",
            };
            assert_eq!(code(e.unwrap_err()), want, "{} as {}", a["name"], b["name"]);
        }
    }
}

#[test]
fn a_permission_can_end_after_it_was_accepted() {
    let (r, have) = (reader(), workflows());
    let w = &have["watch"];
    let ends = signed("workflow")[0]["message"]["action"]["until"]
        .as_u64()
        .unwrap();
    assert_eq!(r.check_again(w, ends - 1, &none()), Ok(()));
    let late = r.check_again(w, ends, &none());
    assert_eq!(code(late.unwrap_err()), "expired");

    // The organization's list names the agent, and none of these two.
    let grant = |name: &str| {
        let f = signed("workflow");
        let e = f.iter().find(|e| name_in(s(&e["key"])) == name).unwrap();
        Grant::read(&e["message"]["grant"], Alg::ALL).unwrap()
    };
    let gone = |name: &str| {
        let (grant, mut revoked) = (grant(name), none());
        revoked.ids.insert(grant.id(), grant.last().until);
        revoked
    };
    let cut = r.check_again(w, now(), &gone("watch"));
    assert_eq!(code(cut.unwrap_err()), "revoked");
    // Bob wrote open-channel. Alice's good request stops once Bob is out.
    let asks = "a person asks for a fix";
    assert!(request(asks, &none()).is_ok());
    assert_eq!(
        code(request(asks, &gone("open-channel")).unwrap_err()),
        "revoked"
    );
    // And one that ended with its workflow says whose end it was.
    let e = request(asks, &gone("open-channel")).unwrap_err();
    assert!(e.detail.starts_with("its workflow: "), "{e}");
}

#[test]
fn the_smallest_limit_counts() {
    let f = fixture("grants.json");
    let c = list(&f)
        .iter()
        .find(|c| c["name"] == "a person passes less on to an agent");
    let grant = Grant::read(&c.unwrap()["grant"], Alg::ALL).unwrap();
    let proposals = &fixture("signed.json")["proposals"];
    let draft = Draft::from_json(&list(proposals)[0]).unwrap();
    let bytes = sign(draft.action("lsp", grant.id()), &grant, &[&key("agent")]).unwrap();
    let id = draft.id.to_string();
    let r = reader().request(&id, &bytes, now(), &none(), workflows());
    let r = r.unwrap().unwrap();
    assert_eq!(r.run().limits, [("sats".into(), 50000)].into());
    assert_eq!(r.run().who, "Alice > Night shift");
    let other = [("sats".into(), 7), ("servers".into(), 1)].into();
    let both = tightest([&r.run().limits, &other]);
    assert_eq!(both, [("sats".into(), 7), ("servers".into(), 1)].into());
}

/// Neither handing a permission on nor writing the workflow frees anyone of a
/// limit that someone before them was given.
#[test]
fn every_limit_on_the_way_counts() {
    let layer = |n: u8, who: &str, limits: Value| {
        let terms = json!({ "who": who, "servers": ["lsp"], "levels": ["fix", "author"], "limits": limits });
        let mut layer = Layer {
            nonce: Hex([n; 16]),
            from: now() - 10,
            until: now() + 1000,
            holder: key(who).public().into(),
            proof: Proof::Sign,
            pass: 1,
            terms: terms.as_object().unwrap().clone(),
        };
        if limits == json!({}) {
            layer.terms.remove("limits");
        }
        layer
    };
    let first = |layer: Layer| {
        let mut grant = Grant::first(reader().org(), APP, layer).unwrap();
        grant.add(key("org_a").sign(grant.message()));
        grant
    };
    let open = &workflows()["open-channel"];
    let proposals = &fixture("signed.json")["proposals"];
    let draft = Draft::from_json(&list(proposals)[0]).unwrap();
    // The limits of whoever asks, of the person above them, and of the author.
    let run = |above: Value, asks: Value, author: Value| {
        let mut asking = first(layer(1, "alice", above)).pass_on({
            let mut l = layer(2, "agent", asks);
            l.pass = 0;
            l
        });
        let asking = asking.as_mut().unwrap();
        asking.add(key("alice").sign(asking.message()));
        let writes = first(layer(3, "bob", author));
        let e = signed("workflow");
        let e = e.iter().find(|e| name_in(s(&e["key"])) == "open-channel");
        let body = e.unwrap()["message"]["action"]["body"].clone();
        let action = Action {
            grant: writes.id(),
            at: "lsp".into(),
            type_name: Kind::Workflow.as_str().into(),
            id: draft.id,
            from: now(),
            until: now() + 500,
            body: body.as_object().unwrap().clone(),
        };
        let bytes = sign(action, &writes, &[&key("bob")]).unwrap();
        let w = reader().workflow("open-channel", &bytes, now(), &none());
        let have = [("open-channel".to_string(), Arc::new(w.unwrap()))].into();
        let action = draft.action("lsp", asking.id());
        let bytes = sign(action, asking, &[&key("agent")]).unwrap();
        let r = reader().request(&draft.id.to_string(), &bytes, now(), &none(), have);
        json!(r.unwrap().unwrap().run().limits)
    };
    assert_eq!(open.hash, draft.workflow_hash);
    let (no, sats) = (|| json!({}), |n: u64| json!({ "sats": n }));
    assert_eq!(run(no(), no(), no()), no());
    for (above, asks, author) in [(5, 9, 9), (9, 5, 9), (9, 9, 5)] {
        assert_eq!(run(sats(above), sats(asks), sats(author)), sats(5));
    }
    assert_eq!(run(sats(5), no(), no()), sats(5));
    assert_eq!(run(no(), sats(5), no()), sats(5));
    assert_eq!(run(no(), no(), sats(5)), sats(5));
    // One of another unit is one more, not one instead.
    let both = json!({ "sats": 5, "peers": 1 });
    assert_eq!(run(sats(5), no(), json!({ "peers": 1 })), both);
}

/// Two approvals of one proposal are two messages with one id and one end.
#[test]
fn an_approval_adds_no_time_of_its_own() {
    let [one, two] = [
        "a person asks for a fix",
        "a second approval of the first proposal",
    ]
    .map(|name| request(name, &none()).unwrap().unwrap());
    assert_ne!(one.run().who, two.run().who);
    assert_eq!(
        (&one.run().id, one.run().until),
        (&two.run().id, two.run().until)
    );

    let proposals = &fixture("signed.json")["proposals"];
    let good = Draft::from_json(&list(proposals)[0]).unwrap();
    assert_eq!(good.to_json(), list(proposals)[0]);
    assert_eq!((good.id, good.until), (Hex([0xa1; 16]), one.run().until));
    let check = |from: u64, until: u64, now: u64| {
        let draft = Draft {
            from,
            until,
            ..good.clone()
        };
        draft.check_time(now).map_err(code)
    };
    assert_eq!(check(1000, 1600, 1599), Ok(()));
    assert_eq!(check(1000, 1600, 1600), Err("expired"));
    assert_eq!(check(1000, 1601, 1100), Err("lasts_too_long"));
    assert_eq!(
        (check(1060, 1600, 1000), check(1061, 1600, 1000)),
        (Ok(()), Err("not_yet"))
    );
    assert_eq!((REQUEST_LASTS, STANDING_LASTS), (600, 365 * 86_400));
}

#[test]
fn versions_only_go_up() {
    assert_eq!(check_version(None, 1, "a"), Ok(true));
    assert_eq!(check_version(Some((1, "a")), 2, "b"), Ok(true));
    assert_eq!(check_version(Some((2, "b")), 2, "b"), Ok(false));
    for (version, hash) in [(1, "a"), (2, "c")] {
        let e = check_version(Some((2, "b")), version, hash).unwrap_err();
        assert_eq!(e.code, Code::OldVersion);
    }
}

#[test]
fn manifests_and_titles() {
    let f = fixture("inputs.json");
    let m = Manifest::from_json(&f["manifest"]).unwrap();
    for t in list(&f["titles"]) {
        assert_eq!(
            m.title(t["input"].as_object().unwrap()).unwrap(),
            s(&t["title"])
        );
    }
    for c in list(&f["manifests_refused"]) {
        match Manifest::from_json(&c["manifest"]) {
            Err(e) => assert_eq!(e.code, Code::BadManifest, "{}: {e}", c["name"]),
            Ok(_) => panic!("accepted: {}", c["name"]),
        }
    }
}

#[test]
fn what_a_person_would_not_see_is_refused() {
    let f = fixture("inputs.json");
    let mut any = f["manifest"].clone();
    any["input"] = json!({ "a": { "type": "string", "pattern": "[^b]*b?[^b]*", "label": "A" } });
    any["title"] = "{a}".into();
    let m = Manifest::from_json(&any).unwrap();
    let check = |v: &Value| m.check_input(json!({ "a": v }).as_object().unwrap());
    for v in list(&f["values"]) {
        assert!(check(v).is_ok(), "{v}");
    }
    for c in list(&f["values_refused"]) {
        let e = check(&c["value"]).expect_err(s(&c["name"]));
        assert_eq!(e.code, Code::BadInput, "{}", c["name"]);
    }
}

#[test]
fn a_pattern_escapes_only_what_needs_it() {
    let takes = |pattern: &str| {
        let mut m = fixture("inputs.json")["manifest"].clone();
        m["input"]["id"]["pattern"] = pattern.into();
        Manifest::from_json(&m).is_ok()
    };
    for c in r"^$\.*+?()[]{}|/".chars() {
        assert!(takes(&format!("a\\{c}")), "{c}");
    }
    for c in "<>-_#&~ \"'%,:;=@!`dwsbBAz0".chars() {
        assert!(!takes(&format!("a\\{c}")), "{c}");
    }
    assert!(!takes("a\\"));
}

#[test]
fn a_title_is_filled_in_once() {
    let mut f = fixture("inputs.json")["manifest"].clone();
    f["input"] = json!({ "a": { "type": "string", "pattern": ".*", "label": "A" },
                         "b": { "type": "string", "pattern": ".*", "label": "B" } });
    f["title"] = "{a} and {b}".into();
    let m = Manifest::from_json(&f).unwrap();
    let title = |a: &str| m.title(json!({ "a": a, "b": "x" }).as_object().unwrap());
    assert_eq!(title("{b}").unwrap(), "{b} and x");
    assert_eq!(title("a\u{202e}b").unwrap_err().code, Code::BadInput);
    assert_eq!(title("a\u{200b}b").unwrap_err().code, Code::BadInput);
}

#[test]
fn a_secret_opens_only_as_it_was_sealed() {
    let f = fixture("secret.json");
    let message = &signed("secret")[0]["message"];
    let open = |body: &Value, step: &str| {
        let grant = Grant::read(&message["grant"], Alg::ALL).unwrap();
        let action = baklava::Action {
            grant: grant.id(),
            at: "lsp".into(),
            type_name: Kind::Secret.as_str().into(),
            id: Hex([1; 16]),
            from: now(),
            until: now() + 60,
            body: body.as_object().unwrap().clone(),
        };
        let bytes = sign(action, &grant, &[&key("alice")]).unwrap();
        let secret = reader().secret(s(&body["name"]), &bytes, now(), &none())?;
        secret.open(&runner(), step).map(|z| z.to_string())
    };
    let good = &f["body"];
    assert_eq!(open(good, "cln/open").unwrap(), s(&f["plaintext"]));
    assert_eq!(
        open(good, "cln/pay").unwrap_err().code,
        Code::SecretNotForStep
    );
    // Signed again by someone who may, around a value they can't read.
    for (field, to) in [
        ("binding", json!({ "node_id": "x", "address": "evil:9735" })),
        ("steps", json!(["cln/open", "report"])),
        ("version", 2.into()),
        ("name", "pay".into()),
    ] {
        let mut p = good.clone();
        p[field] = to;
        assert_eq!(
            open(&p, "cln/open").unwrap_err().code,
            Code::CannotUnseal,
            "{field}"
        );
    }
    // Sealed for another server, or to another runner.
    let aad = seal::aad(
        "other",
        "channels",
        1,
        &["cln/open".into()],
        &good["binding"],
    )
    .unwrap();
    let mut p = good.clone();
    p["sealed"] = seal::seal(&runner().seal_key(), &aad, b"x").unwrap().into();
    assert_eq!(open(&p, "cln/open").unwrap_err().code, Code::CannotUnseal);
    p["sealed"] = seal::seal(&"09".repeat(32), s(&f["aad"]).as_bytes(), b"x")
        .unwrap()
        .into();
    assert_eq!(open(&p, "cln/open").unwrap_err().code, Code::CannotUnseal);
    p["sealed"] = "AAAA".into();
    assert_eq!(open(&p, "cln/open").unwrap_err().code, Code::Malformed);
    // An all-zero key gives a shared secret anyone knows.
    assert!(seal::seal(&"00".repeat(32), b"", b"x").is_err());
}

#[test]
fn what_the_runner_signs() {
    let f = fixture("runner.json");
    let sign_key = s(&f["sign_key"]);
    let kind = |v: &Value| {
        [
            RunnerKind::Info,
            RunnerKind::Report,
            RunnerKind::Result,
            RunnerKind::Offer,
        ]
        .into_iter()
        .find(|k| k.as_str() == s(v))
        .unwrap()
    };
    for o in list(&f["objects"]) {
        let (kind, object) = (kind(&o["kind"]), &o["object"]);
        let body = runner::open(kind, "lsp", sign_key, object.to_string().as_bytes()).unwrap();
        assert_eq!(body, object["body"]);
        assert_eq!(hash(object).unwrap(), s(&o["hash"]));
        assert_eq!(
            text(runner::signing_bytes(kind, "lsp", &body).unwrap()),
            s(&o["signing_text"])
        );
        assert_eq!(&runner().sign(kind, "lsp", &body).unwrap(), object);
    }
    for o in list(&f["refused"]) {
        let bytes = o["object"].to_string();
        let e = runner::open(kind(&o["kind"]), "lsp", sign_key, bytes.as_bytes()).unwrap_err();
        assert_eq!(e.code.as_str(), s(&o["code"]), "{}", o["name"]);
    }
    let null = json!({ "seq": 1, "prev": "", "at": "2026-12-21T12:00:00Z", "type": "state",
                       "data": { "a": null } });
    let e = runner().sign(RunnerKind::Report, "lsp", &null).unwrap_err();
    assert_eq!(e.code, Code::NullValue);
}

/// Reading a workflow in full can cost a runner a lot. Whoever may not write
/// one can't make it do that, and nobody without end.
#[test]
fn a_workflow_is_read_only_for_who_may_write_it() {
    let form = |fields: usize, pattern: &str| {
        let field = json!({ "type": "string", "label": "x", "pattern": pattern });
        let input: Vec<_> = (0..fields)
            .map(|i| (format!("f{i}"), field.clone()))
            .collect();
        json!({ "level": "fix", "steps": ["log"], "secrets": [], "title": "x",
                "input": serde_json::Map::from_iter(input) })
    };
    let publish = |who: &str, levels: Value, manifest: Value| {
        let terms = json!({ "who": who, "servers": ["lsp"], "levels": levels });
        let layer = Layer {
            nonce: Hex([1; 16]),
            from: now() - 10,
            until: now() + 1000,
            holder: key(who).public().into(),
            proof: Proof::Sign,
            pass: 0,
            terms: terms.as_object().unwrap().clone(),
        };
        let mut grant = Grant::first(reader().org(), APP, layer).unwrap();
        grant.add(key("org_a").sign(grant.message()));
        let body = json!({ "name": "x", "version": 1, "yaml": "steps: []", "manifest": manifest });
        let action = Action {
            grant: grant.id(),
            at: "lsp".into(),
            type_name: Kind::Workflow.as_str().into(),
            id: Hex([2; 16]),
            from: now(),
            until: now() + 500,
            body: body.as_object().unwrap().clone(),
        };
        let bytes = sign(action, &grant, &[&key(who)]).unwrap();
        let r = reader().workflow("x", &bytes, now(), &none());
        r.map(|_| ()).map_err(code)
    };
    let (look, author) = (json!(["look"]), json!(["author"]));
    let heavy = r"(?:[^a]{99}){99}";
    assert_eq!(
        publish("agent", look.clone(), form(700, heavy)),
        Err("level_not_allowed")
    );
    assert_eq!(
        publish("agent", look, json!("not even a form")),
        Err("level_not_allowed")
    );
    assert_eq!(
        publish("bob", author.clone(), form(32, "[a-z]{1,99}")),
        Ok(())
    );
    assert_eq!(
        publish("bob", author.clone(), form(33, "[a-z]{1,99}")),
        Err("bad_manifest")
    );
    assert_eq!(publish("bob", author, form(1, heavy)), Err("bad_manifest"));
}
