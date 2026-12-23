//! Making things, signing outside the crate, recording, and an app that is
//! careless.

mod common;

use std::cell::Cell;
use std::collections::BTreeMap;

use baklava::*;
use common::{Book, Demo, plain_layer, read_json, repo, test_key};
use serde_json::{Map, Value, json};

const NOW: u64 = 1_798_000_200;

fn key(label: &str) -> SecretKey {
    test_key(Alg::Ed25519, label)
}

fn holder(key: &SecretKey) -> Signer {
    key.public().into()
}

fn demo() -> Demo {
    Demo {
        algs: Alg::ALL.to_vec(),
        list_age: None,
        server: "node-1".into(),
    }
}

fn trust() -> Trust {
    Trust::first("acme", holder(&key("org")), holder(&key("offline"))).unwrap()
}

fn verifier() -> Verifier<Demo> {
    Verifier::new(demo(), trust(), ["node-1"]).unwrap()
}

/// Signed by the organization's one key.
fn first(layer: Layer) -> Grant {
    let mut grant = Grant::first("acme", "demo", layer).unwrap();
    grant.add(key("org").sign(grant.message()));
    grant
}

fn action(grant: &Grant, type_name: &str) -> Action {
    Action {
        grant: grant.id(),
        at: "node-1".into(),
        type_name: type_name.into(),
        id: Hex([7; 16]),
        from: NOW - 10,
        until: NOW + 600,
        body: Map::from_iter([("sats".to_string(), 5.into())]),
    }
}

fn signed(action: Action, by: &[&SecretKey]) -> Signed<Action> {
    let mut signed = Signed::new(action).unwrap();
    by.iter().for_each(|k| signed.add(k.sign(signed.message())));
    signed
}

fn code<T: std::fmt::Debug>(end: Result<T>) -> Code {
    end.unwrap_err().code
}

/// The example Node made and signed.
#[test]
fn the_payment_example_is_accepted() {
    struct Shop;
    impl App for Shop {
        type Terms = (Vec<String>, u64, Vec<String>);
        type Ask = (String, u64);
        type No = &'static str;
        fn rules(&self) -> Rules<'_> {
            Rules {
                name: "strut-run",
                algs: Alg::ALL,
                types: &[("run", Lasts::Once(3_600))],
                list_bytes: MAX_BYTES,
                list_age: None,
            }
        }
        fn terms(&self, t: &mut Terms) -> Result<Self::Terms> {
            let names = |v: &Value| serde_json::from_value(v.clone()).ok();
            Ok((
                t.take("levels", names)?.unwrap_or_default(),
                t.take("sats", Value::as_u64)?.unwrap_or(0),
                t.take("servers", names)?.unwrap_or_default(),
            ))
        }
        fn ask(&self, a: &Action) -> Result<Self::Ask, Self::No> {
            let name = a.body.get("workflow").and_then(Value::as_str);
            let sats = a.body.get("input").and_then(|i| i["sats"].as_u64());
            name.map(str::to_string).zip(sats).ok_or("not a run")
        }
        fn judge(&self, l: &OneLayer<Self::Terms>, ask: &Self::Ask) -> Result<(), Self::No> {
            let (levels, sats, servers) = &l.terms;
            let ok = levels.contains(&"fix".into())
                && ask.1 <= *sats
                && servers.contains(&"node-1".into());
            ok.then_some(()).ok_or("no")
        }
    }

    let example = read_json("examples/payment.json");
    let trust = Trust::from_value(&example["trust"]).unwrap();
    let verifier = Verifier::new(Shop, trust, ["node-1"]).unwrap();
    let check = |sent: &Value| verifier.action(&write(sent).unwrap(), NOW, &Revoked::new("acme"));
    let Checked::Once(this) = check(&example["sent"]).unwrap() else {
        panic!("used once")
    };
    let allowed = this.record(NOW, &mut Book::default()).unwrap();
    assert_eq!(allowed.ask(), &("pay-invoice".to_string(), 120_000));
    assert_eq!(allowed.signed_id().to_string(), example["ids"]["action"]);
    assert_eq!(
        allowed.stack().last().id.to_string(),
        example["ids"]["layer"]
    );
    assert_eq!(allowed.signed_by().len(), 2);

    let mut one_person = example["sent"].clone();
    one_person["action"]["sigs"] = example["one_person"].clone();
    assert_eq!(
        check(&one_person).unwrap_err().code(),
        Some(Code::NotEnough)
    );
}

/// A chip gives `r` and `s`, and now and then the upper `s`.
#[test]
fn a_signature_made_outside() {
    use p256::ecdsa::signature::Signer as _;
    let message = Signed::new(action(&first(plain_layer(1, holder(&key("a")), 0)), "pay")).unwrap();
    let message = message.message();
    assert_eq!(message.id().0, message.digest());

    let secret = hex::decode(test_key(Alg::P256, "chip").expose_hex().as_str()).unwrap();
    let chip = p256::ecdsa::SigningKey::from_slice(&secret).unwrap();
    let public =
        PublicKey::from_hex(Alg::P256, test_key(Alg::P256, "chip").public().hex()).unwrap();
    let sig: p256::ecdsa::Signature = chip.sign(message.bytes());
    let (low, (r, s)) = (sig.normalize_s(), sig.split_scalars());
    let other = p256::ecdsa::Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
    for made in [sig, other] {
        let taken = Sig::from_outside(&public, message, &made.to_bytes()).unwrap();
        assert_eq!(taken.bytes(), low.to_bytes().as_slice());
        assert_eq!((taken.by(), taken.bytes().len()), (public.hex(), 64));
    }
    assert_eq!(
        code(Sig::from_outside(&public, message, sig.to_der().as_bytes())),
        Code::BadSignature
    );
    assert_eq!(
        code(Sig::from_outside(&public, message, &[0; 64])),
        Code::BadSignature
    );
    let stranger = test_key(Alg::P256, "stranger").public();
    assert_eq!(
        code(Sig::from_outside(&stranger, message, &sig.to_bytes())),
        Code::BadSignature
    );

    let secret = hex::decode(test_key(Alg::Secp256k1, "card").expose_hex().as_str()).unwrap();
    let card = k256::ecdsa::SigningKey::from_slice(&secret).unwrap();
    let sig: k256::ecdsa::Signature = card.sign(message.bytes());
    let (r, s) = sig.split_scalars();
    let other = k256::ecdsa::Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
    let public = test_key(Alg::Secp256k1, "card").public();
    let [a, b] = [sig, other].map(|s| Sig::from_outside(&public, message, &s.to_bytes()).unwrap());
    assert_eq!(a, b);

    let ed = key("card");
    let taken = Sig::from_outside(&ed.public(), message, ed.sign(message).bytes()).unwrap();
    assert_eq!(taken, ed.sign(message));
}

#[test]
fn nothing_is_made_that_a_verifier_would_refuse_to_read() {
    let good = || plain_layer(1, holder(&key("a")), 3);
    let make = |change: &dyn Fn(&mut Layer)| {
        let mut layer = good();
        change(&mut layer);
        Grant::first("acme", "demo", layer)
    };
    assert!(make(&|_| {}).is_ok());
    assert_eq!(code(make(&|l| l.until = l.from)), Code::Malformed);
    assert_eq!(code(make(&|l| l.until = MAX_INT + 1)), Code::Malformed);
    assert_eq!(code(make(&|l| l.pass = 16)), Code::Malformed);
    let group = Signer::group(1, [holder(&key("a"))]).unwrap();
    let carried = |l: &mut Layer| (l.holder, l.proof) = (group.clone(), Proof::Carry);
    assert_eq!(code(make(&carried)), Code::WrongProof);
    for (name, value) in [
        ("a b", json!(1)),
        ("a", json!(null)),
        ("a", json!(1.5)),
        ("a", json!(u64::MAX)),
    ] {
        let put = |l: &mut Layer| _ = l.terms.insert(name.into(), value.clone());
        assert_eq!(code(make(&put)), Code::Malformed, "{name}: {value}");
    }
    // 16 deep in all, the message and the grant counted.
    let nested = |deep: usize| (0..deep).fold(json!(1), |v, _| json!([v]));
    let deep = |deep: usize| make(&|l| _ = l.terms.insert("a".into(), nested(deep)));
    let grant = first(deep(11).unwrap().last().clone());
    let sent = grant.with_action(&signed(action(&grant, "pay"), &[&key("a")]));
    assert!(baklava::parse(&sent.unwrap()).is_ok());
    assert_eq!(code(deep(12)), Code::Malformed);
    assert_eq!(code(Grant::first("Acme", "demo", good())), Code::Malformed);
    assert_eq!(code(Grant::first("acme", "", good())), Code::Malformed);
    assert_eq!(
        code(Trust::first("Acme", holder(&key("a")), holder(&key("b")))),
        Code::Malformed
    );

    let grant = first(good());
    let mut bad = action(&grant, "Pay");
    assert_eq!(code(Signed::new(bad.clone())), Code::Malformed);
    bad.type_name = "pay".into();
    bad.until = bad.from;
    assert_eq!(code(Signed::new(bad)), Code::Malformed);
    let mut long = action(&grant, "pay");
    long.body
        .insert("note".into(), "a".repeat(MAX_BYTES).into());
    assert_eq!(
        code(grant.with_action(&Signed::new(long).unwrap())),
        Code::Malformed
    );
}

/// Section 8: a carried key is made for its one layer.
#[test]
fn a_carried_key_is_not_one_the_grant_names_already() {
    let grant = first(plain_layer(1, holder(&key("a")), 3));
    let carried = |k: &SecretKey| Layer {
        proof: Proof::Carry,
        ..plain_layer(2, holder(k), 1)
    };
    let twice = |k: &SecretKey| code(grant.pass_on(carried(k)));
    assert_eq!(twice(&key("a")), Code::WrongProof);
    assert_eq!(twice(&key("org")), Code::WrongProof);
    assert!(grant.pass_on(carried(&key("fresh"))).is_ok());

    // Nor the organization's own, in the layer it signs.
    let own = first(carried(&key("org")));
    assert_eq!(code(Token::new(own, key("org"))), Code::WrongProof);
}

#[test]
fn a_token_is_passed_on_and_shows_no_secret() {
    let layer = Layer {
        proof: Proof::Carry,
        ..plain_layer(1, holder(&key("a")), 1)
    };
    let grant = first(layer);
    assert_eq!(
        code(Token::new(grant.clone(), key("b"))),
        Code::BadSignature
    );
    let token = Token::new(grant, key("a")).unwrap();
    let smaller = Layer {
        proof: Proof::Carry,
        ..plain_layer(2, holder(&key("b")), 0)
    };
    let next = token.pass_on(smaller.clone(), key("b")).unwrap();
    assert_eq!(code(token.pass_on(smaller, key("c"))), Code::BadSignature);

    let text = next.to_text().unwrap();
    let carried = verifier()
        .token(&text, 5, NOW, &Revoked::new("acme"))
        .unwrap();
    assert_eq!(carried.stack().layers().len(), 2);
    assert_eq!(carried.ask(), &5);
    for shown in [
        format!("{next:?} {:?} {carried:?}", key("b")),
        code_text(&text),
    ] {
        assert!(!shown.contains(&*key("b").expose_hex()), "{shown}");
    }
    let shorter = plain_layer(3, holder(&key("c")), 0);
    assert_eq!(code(token.pass_on(shorter, key("c"))), Code::WrongProof);
}

/// What a log would hold of a token that is refused.
fn code_text(token: &str) -> String {
    let end = verifier().token(token, 5, NOW + 99_999_999, &Revoked::new("acme"));
    format!("{:?}", end.unwrap_err())
}

#[test]
fn an_action_used_once_is_recorded_before_it_is_allowed() {
    let group = Signer::group(2, ["a", "b", "c"].map(|k| holder(&key(k)))).unwrap();
    let grant = first(plain_layer(1, group, 0));
    let sent = |by: &[&SecretKey]| {
        grant
            .with_action(&signed(action(&grant, "pay"), by))
            .unwrap()
    };
    let (v, none) = (verifier(), Revoked::new("acme"));
    let mut book = Book::default();
    let mut pay = |bytes: &[u8]| match v.action(bytes, NOW, &none) {
        Ok(Checked::Once(this)) => match this.record(NOW, &mut book) {
            Ok(allowed) => Ok(allowed.action().id),
            Err(NotRecorded::Refused(refusal)) => Err(refusal.code),
            Err(NotRecorded::Failed(never)) => match never {},
        },
        Ok(Checked::Standing(_)) => panic!("a payment does not stand"),
        Err(denied) => Err(denied.code().unwrap()),
    };
    // Too few, twice over: the id is still free.
    assert_eq!(pay(&sent(&[&key("a")])), Err(Code::NotEnough));
    assert_eq!(pay(&sent(&[&key("a")])), Err(Code::NotEnough));
    assert_eq!(pay(&sent(&[&key("a"), &key("b")])), Ok(Hex([7; 16])));
    // The same one, by others.
    assert_eq!(pay(&sent(&[&key("b"), &key("c")])), Err(Code::AlreadyUsed));
}

/// By then the store may have forgotten that it was used.
#[test]
fn what_ended_since_it_was_checked_is_not_recorded() {
    let grant = first(plain_layer(1, holder(&key("erin")), 0));
    let action = action(&grant, "pay");
    let until = action.until;
    let bytes = grant.with_action(&signed(action, &[&key("erin")])).unwrap();
    let mut book = Book::default();
    let mut at = |now| {
        let end = verifier().action(&bytes, NOW, &Revoked::new("acme"));
        let Ok(Checked::Once(this)) = end else {
            panic!("not used once");
        };
        this.record(now, &mut book)
    };
    let Err(NotRecorded::Refused(end)) = at(until) else {
        panic!("recorded after it ended");
    };
    assert_eq!(end.code, Code::Expired);
    at(until - 1).unwrap();
}

/// Whichever layer it is, and nothing is written down.
#[test]
fn what_is_under_a_layer_that_ended_since_is_not_recorded() {
    let ends = NOW + 300;
    for ending in [0, 1] {
        let mut layers =
            [("a", 1), ("b", 0)].map(|(k, pass)| plain_layer(1, holder(&key(k)), pass));
        layers[ending].until = ends;
        let [one, two] = layers;
        let mut grant = first(one).pass_on(two).unwrap();
        grant.add(key("a").sign(grant.message()));
        let action = action(&grant, "pay");
        assert!(action.until > ends);
        let bytes = grant.with_action(&signed(action, &[&key("b")])).unwrap();
        let mut book = Book::default();
        let mut at = |now| {
            let end = verifier().action(&bytes, NOW, &Revoked::new("acme"));
            let Ok(Checked::Once(this)) = end else {
                panic!("not used once");
            };
            this.record(now, &mut book)
        };
        let Err(NotRecorded::Refused(end)) = at(ends) else {
            panic!("recorded after layer {ending} ended");
        };
        assert_eq!(end.code, Code::Expired);
        at(ends - 1).unwrap();
    }
}

/// Else another's revoked layers would pass as good.
#[test]
fn what_another_organization_revoked_is_refused() {
    let (v, mut other) = (verifier(), Revoked::new("other"));
    let grant = first(plain_layer(1, holder(&key("erin")), 0));
    assert_eq!(
        code(v.grant(&grant.to_bytes().unwrap(), NOW, &other)),
        Code::WrongOrg
    );
    let mut revoke = Signed::new(Revoke {
        org: "acme".into(),
        id: grant.id(),
    })
    .unwrap();
    revoke.add(key("org").sign(revoke.message()));
    let bytes = grant.with_revoke(&revoke).unwrap();
    assert_eq!(code(v.revoke(&bytes, &mut other)), Code::WrongOrg);
    let mut list = Signed::new(RevokedList {
        org: "acme".into(),
        seq: 1,
        from: NOW,
        ids: BTreeMap::new(),
    })
    .unwrap();
    list.add(key("org").sign(list.message()));
    let bytes = list.to_bytes().unwrap();
    assert_eq!(
        code(v.revoked_list(&bytes, NOW, &mut other)),
        Code::WrongOrg
    );
    assert_eq!(other, Revoked::new("other"));
}

#[test]
fn a_record_that_fails_allows_nothing() {
    struct Broken(Option<(String, String, u64)>);
    impl Used for Broken {
        type Error = &'static str;
        fn record(&mut self, this: &Use<'_>) -> Result<Recorded, Self::Error> {
            self.0 = Some((this.org.into(), this.app.into(), this.keep_until));
            Err("the disk is full")
        }
    }
    let grant = first(plain_layer(1, holder(&key("a")), 0));
    let bytes = grant
        .with_action(&signed(action(&grant, "pay"), &[&key("a")]))
        .unwrap();
    let Checked::Once(this) = verifier()
        .action(&bytes, NOW, &Revoked::new("acme"))
        .unwrap()
    else {
        panic!("a payment is used once")
    };
    assert_eq!((this.ask(), this.action().at.as_str()), (&5, "node-1"));
    let mut broken = Broken(None);
    assert_eq!(
        this.record(NOW, &mut broken).unwrap_err(),
        NotRecorded::Failed("the disk is full")
    );
    // `until`, and the 60 seconds a clock may be off.
    assert_eq!(broken.0, Some(("acme".into(), "demo".into(), NOW + 660)));
}

#[test]
fn what_stands_may_be_checked_again_until_it_is_taken_back() {
    let grant = first(plain_layer(1, holder(&key("a")), 0));
    let bytes = grant
        .with_action(&signed(action(&grant, "publish"), &[&key("a")]))
        .unwrap();
    let mut revoked = Revoked::new("acme");
    let v = verifier();
    let check = |now, revoked: &Revoked| match v.action(&bytes, now, revoked) {
        Ok(Checked::Standing(allowed)) => Ok(allowed.signed_id()),
        Ok(Checked::Once(_)) => panic!("it stands"),
        Err(denied) => Err(denied.code().unwrap()),
    };
    assert_eq!(check(NOW, &revoked), check(NOW + 1, &revoked));
    let mut revoke = Signed::new(Revoke {
        org: "acme".into(),
        id: grant.id(),
    })
    .unwrap();
    revoke.add(key("a").sign(revoke.message()));
    v.revoke(&grant.with_revoke(&revoke).unwrap(), &mut revoked)
        .unwrap();
    assert_eq!(check(NOW, &revoked), Err(Code::Revoked));
}

#[test]
fn what_is_revoked_stays_so_until_it_ends_by_itself() {
    let list = |seq: u64, from: u64, ids: &[(u8, u64)]| {
        let ids: BTreeMap<_, _> = ids
            .iter()
            .map(|(b, until)| (Hex([*b; 32]), *until))
            .collect();
        let mut list = Signed::new(RevokedList {
            org: "acme".into(),
            seq,
            from,
            ids,
        })
        .unwrap();
        list.add(key("org").sign(list.message()));
        list.to_bytes().unwrap()
    };
    let (v, mut revoked) = (verifier(), Revoked::new("acme"));
    v.revoked_list(
        &list(5, 100, &[(1, NOW + 5), (2, NOW + 50)]),
        NOW,
        &mut revoked,
    )
    .unwrap();
    // Leaves one out, and says the other ends sooner.
    v.revoked_list(&list(6, 90, &[(2, NOW + 1)]), NOW, &mut revoked)
        .unwrap();
    assert_eq!(
        revoked.ids,
        BTreeMap::from([(Hex([1; 32]), NOW + 5), (Hex([2; 32]), NOW + 50)])
    );
    assert_eq!((revoked.seq, revoked.from), (6, 100));

    let before = revoked.clone();
    assert_eq!(
        code(v.revoked_list(&list(5, 200, &[(3, NOW + 5)]), NOW, &mut revoked)),
        Code::ListTooOld
    );
    assert_eq!(revoked, before);
    revoked.forget(NOW + 4);
    assert_eq!(revoked, before);
    revoked.forget(NOW + 5);
    assert_eq!(revoked.ids, BTreeMap::from([(Hex([2; 32]), NOW + 50)]));
}

/// Even where any age would do: no list at all is not an old one.
#[test]
fn an_app_that_wants_a_list_waits_for_the_first() {
    let app = Demo {
        list_age: Some(u64::MAX),
        ..demo()
    };
    let v = Verifier::new(app, trust(), ["node-1"]).unwrap();
    let grant = first(plain_layer(1, holder(&key("erin")), 0));
    let bytes = grant.to_bytes().unwrap();
    let mut revoked = Revoked::new("acme");
    assert_eq!(code(v.grant(&bytes, NOW, &revoked)), Code::ListTooOld);
    revoked.seq = 1;
    v.grant(&bytes, NOW, &revoked).unwrap();
}

#[test]
fn a_change_of_keys_step_by_step() {
    let v = verifier();
    let [new, next_changes] = [key("new org"), key("new offline")];
    let mut change = v.trust().next(holder(&new), holder(&next_changes)).unwrap();
    for k in [&key("offline"), &new] {
        change.add(k.sign(change.message()));
        assert_eq!(code(v.change(&change.to_bytes().unwrap())), Code::NotEnough);
    }
    change.add(next_changes.sign(change.message()));
    let trust = v.change(&change.to_bytes().unwrap()).unwrap();
    assert_eq!((trust.seq(), trust.id()), (2, change.id()));
    // As it would be read back from a disk.
    assert_eq!(Trust::from_value(&trust.to_value()).unwrap(), trust);

    let old = first(plain_layer(1, holder(&key("a")), 0))
        .to_bytes()
        .unwrap();
    let none = Revoked::new("acme");
    assert!(v.grant(&old, NOW, &none).is_ok());
    let v = Verifier::new(demo(), trust, ["node-1"]).unwrap();
    assert_eq!(code(v.grant(&old, NOW, &none)), Code::BadSignature);
    // The same change does not fit a second time.
    assert_eq!(
        code(v.change(&change.to_bytes().unwrap())),
        Code::BadSignature
    );
}

/// An app that looks at one term, once for each layer, and forgets the rest.
struct Careless {
    judged: Cell<usize>,
}

impl App for &Careless {
    type Terms = Option<u64>;
    type Ask = ();
    type No = ();
    fn rules(&self) -> Rules<'_> {
        Rules {
            name: "demo",
            algs: Alg::ALL,
            types: &[],
            list_bytes: 0,
            list_age: None,
        }
    }
    fn terms(&self, t: &mut Terms) -> Result<Self::Terms> {
        // Asking twice gives the same twice.
        assert_eq!(
            t.take("sats", Value::as_u64)?,
            t.take("sats", Value::as_u64)?
        );
        t.take("sats", Value::as_u64)
    }
    fn ask(&self, _: &Action) -> Result<(), ()> {
        Ok(())
    }
    fn judge(&self, layer: &OneLayer<Self::Terms>, _: &()) -> Result<(), ()> {
        self.judged.set(self.judged.get() + 1);
        layer.terms.map(drop).ok_or(())
    }
}

#[test]
fn a_term_an_app_forgets_is_refused_and_every_layer_is_judged() {
    let app = Careless {
        judged: Cell::new(0),
    };
    let v = Verifier::new(&app, trust(), ["node-1"]).unwrap();
    let token = |second: Value| {
        let carried = |n: u8, k: &str, terms: Value| Layer {
            proof: Proof::Carry,
            terms: terms.as_object().unwrap().clone(),
            ..plain_layer(n, holder(&key(k)), 2 - n)
        };
        let one = Token::new(first(carried(1, "a", json!({ "sats": 1 }))), key("a")).unwrap();
        one.pass_on(carried(2, "b", second), key("b"))
            .unwrap()
            .to_text()
            .unwrap()
    };
    let check = |terms: Value| {
        app.judged.set(0);
        let end = v.token(&token(terms), (), NOW, &Revoked::new("acme"));
        (end.map(drop).map_err(|e| e.code()), app.judged.get())
    };
    assert_eq!(check(json!({ "sats": 2 })), (Ok(()), 2));
    assert_eq!(check(json!({})), (Err(None), 2));
    assert_eq!(
        check(json!({ "sats": 2, "days": 3 })),
        (Err(Some(Code::UnknownTerm)), 0)
    );
}

#[test]
fn a_verifier_is_set_up_right_or_not_at_all() {
    let none: [&str; 0] = [];
    assert_eq!(
        code(Verifier::new(demo(), trust(), none).map(drop)),
        Code::Malformed
    );
    assert_eq!(
        code(Verifier::new(demo(), trust(), ["Node"]).map(drop)),
        Code::Malformed
    );
    let few = Demo {
        algs: vec![Alg::P256],
        ..demo()
    };
    assert_eq!(
        code(Verifier::new(few, trust(), ["node-1"]).map(drop)),
        Code::UnknownAlg
    );
}

#[test]
fn the_codes_are_those_of_the_spec() {
    let spec = std::fs::read_to_string(repo("SPEC.md")).unwrap();
    let list = spec
        .split("Or one of:")
        .nth(1)
        .unwrap()
        .split("## 11")
        .next()
        .unwrap();
    let named: Vec<_> = list.split('`').skip(1).step_by(2).collect();
    let ours: Vec<_> = Code::ALL.iter().map(|c| c.as_str()).collect();
    assert_eq!(ours, named);
}
