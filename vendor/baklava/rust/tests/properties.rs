//! What holds for everything, not only for the samples: nothing panics,
//! nothing is lost, a change anywhere is noticed, and a threshold is one for
//! every choice of members.

mod common;

use std::sync::LazyLock;

use baklava::{Action, Hex};
use baklava::{Alg, Code, Kind, MAX_INT, PublicKey, SecretKey, Signed, Signer, Sigs, parse, write};
use common::{Outcome, plain_layer, read_json, run, run_bytes, samples, sent, test_key};
use proptest::prelude::*;
use serde_json::{Map, Value, json};

static SETUP: LazyLock<Value> = LazyLock::new(|| read_json("samples/setup.json"));

/// The good messages, but for the two long ones.
static GOOD: LazyLock<Vec<Value>> = LazyLock::new(|| {
    let mut all = samples();
    all.retain(|s| s["expect"] == "ok" && s["check"] != "json" && s.get("signed").is_some());
    all
});

const CHECKS: &[&str] = &["action", "grant", "token", "revoke", "revoked", "root"];

fn value() -> impl Strategy<Value = Value> {
    let most = MAX_INT as i64;
    let leaf = prop_oneof![
        any::<bool>().prop_map(Value::from),
        (-most..=most).prop_map(Value::from),
        any::<String>().prop_map(Value::from),
    ];
    leaf.prop_recursive(4, 40, 6, |inner| {
        let object = prop::collection::btree_map("[A-Za-z0-9_.:/-]{1,12}", inner.clone(), 0..6);
        prop_oneof![
            prop::collection::vec(inner, 0..6).prop_map(Value::from),
            object.prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

fn nobody_takes(bytes: &[u8]) -> bool {
    let one = |check: &&str| run_bytes(&SETUP, &json!({ "check": check }), bytes);
    CHECKS
        .iter()
        .map(one)
        .all(|end| matches!(end, Outcome::Refused(_)))
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(400) })]

    #[test]
    fn what_is_written_reads_back(v in value()) {
        let bytes = write(&v).unwrap();
        prop_assert_eq!(&parse(&bytes).unwrap(), &v);
        // And no other spelling does.
        let pretty = serde_json::to_vec_pretty(&v).unwrap();
        prop_assert_eq!(parse(&pretty).is_ok(), pretty == bytes);
    }

    #[test]
    fn text_with_a_byte_changed_reads_as_something_else(v in value(), at in any::<prop::sample::Index>(), bit in 0..8) {
        let mut bytes = write(&v).unwrap();
        let at = at.index(bytes.len());
        bytes[at] ^= 1_u8 << bit;
        if let Ok(other) = parse(&bytes) {
            prop_assert_ne!(other, v);
        }
    }

    #[test]
    fn noise_is_refused_without_a_panic(bytes in prop::collection::vec(any::<u8>(), 0..300)) {
        let _ = parse(&bytes);
        prop_assert!(nobody_takes(&bytes));
        prop_assert!(nobody_takes(&[b"bklv1_", &bytes[..]].concat()));
    }

    #[test]
    fn any_json_is_refused_without_a_panic(v in value()) {
        prop_assert!(nobody_takes(&write(&v).unwrap()));
    }

    /// Something else in the place of any one value of a good sample.
    #[test]
    fn any_other_value_is_refused_without_a_panic(which in any::<prop::sample::Index>(), at in any::<prop::sample::Index>(), v in value()) {
        let good: Vec<_> = GOOD.iter().filter(|s| s["check"] != "token").collect();
        let sample = good[which.index(good.len())];
        let mut message: Value = serde_json::from_slice(&sent(sample)).unwrap();
        let mut places = Vec::new();
        every_place(&message, String::new(), &mut places);
        let place = message.pointer_mut(&places[at.index(places.len())]).unwrap();
        prop_assume!(*place != v);
        *place = v;
        let end = run_bytes(&SETUP, sample, message.to_string().as_bytes());
        prop_assert!(matches!(end, Outcome::Refused(_)), "{end:?}");
    }

    #[test]
    fn signatures_hold_and_break(seed in prop::array::uniform32(1u8..255), n in any::<u32>(), bit in 0usize..512) {
        for alg in Alg::ALL {
            let key = SecretKey::from_bytes(*alg, &seed).unwrap();
            let message = |n: u32| Signed::new(action(n)).unwrap().message().clone();
            let sig = key.sign(&message(n));
            prop_assert_eq!(&sig, &key.sign(&message(n)));
            let public = PublicKey::from_hex(*alg, key.public().hex()).unwrap();
            prop_assert!(public.verifies(message(n).bytes(), sig.bytes()));
            prop_assert!(!public.verifies(message(n ^ 1).bytes(), sig.bytes()));
            let mut bytes = sig.bytes().to_vec();
            bytes[bit / 8] ^= 1 << (bit % 8);
            prop_assert!(!public.verifies(message(n).bytes(), &bytes));
        }
    }
}

fn action(n: u32) -> Action {
    Action {
        grant: Hex([1; 32]),
        at: "node-1".into(),
        type_name: "pay".into(),
        id: Hex([2; 16]),
        from: 1,
        until: 2,
        body: Map::from_iter([("n".to_string(), n.into())]),
    }
}

fn every_place(v: &Value, at: String, out: &mut Vec<String>) {
    let step = |k: &str| format!("{at}/{}", k.replace('~', "~0").replace('/', "~1"));
    match v {
        Value::Object(m) => m.iter().for_each(|(k, v)| every_place(v, step(k), out)),
        Value::Array(a) => {
            let each = a.iter().enumerate();
            each.for_each(|(i, v)| every_place(v, step(&i.to_string()), out));
        }
        _ => {}
    }
    out.push(at);
}

/// Every byte of every good sample, one at a time, but for the two long ones.
#[test]
fn a_changed_byte_is_refused() {
    let threads = std::thread::available_parallelism().map_or(4, usize::from);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let tried = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(s) = GOOD.get(i) else { break };
                    assert!(matches!(run(&SETUP, s), Outcome::Ok(_)));
                    let bytes = sent(s);
                    for at in 0..bytes.len() {
                        let mut bad = bytes.clone();
                        // Another bit each time, so that all are tried.
                        bad[at] ^= 1 << ((at + i) % 7);
                        let end = run_bytes(&SETUP, s, &bad);
                        assert!(
                            matches!(end, Outcome::Refused(_)),
                            "{} at {at}: {end:?}",
                            s["name"]
                        );
                    }
                    tried.fetch_add(bytes.len(), std::sync::atomic::Ordering::Relaxed);
                }
            });
        }
    });
    let tried = tried.into_inner();
    assert!(tried > 50_000, "only {tried}");
}

/// Any number of any group, for every choice of who signs.
#[test]
fn thresholds_hold_for_every_choice_of_members() {
    let keys: Vec<SecretKey> = (0..6)
        .map(|i| test_key(Alg::ALL[i % 3], &format!("member {i}")))
        .collect();
    let thing = Signed::new(action(0)).unwrap();
    let one = |i: usize| Signer::from(keys[i].public());
    let sigs = |chosen: usize| {
        let mut thing = thing.clone();
        for key in keys
            .iter()
            .enumerate()
            .filter(|(i, _)| chosen & (1 << i) != 0)
            .map(|(_, k)| k)
        {
            thing.add(key.sign(thing.message()));
        }
        thing.sigs().clone()
    };
    let every: Vec<Sigs> = (0..64).map(sigs).collect();
    let has = |chosen: usize, i: usize| usize::from(chosen & (1 << i) != 0);
    let check = |signer: &Signer, chosen: usize| {
        let end = signer.check(thing.message(), &every[chosen]);
        end.map(|by| assert_eq!(by.len(), chosen.count_ones() as usize))
            .map_err(|e| e.code)
    };

    for n in 1..=6 {
        assert!(Signer::group(0, (0..n).map(one)).is_err());
        assert!(Signer::group(n + 1, (0..n).map(one)).is_err());
        for need in 1..=n {
            let group = Signer::group(need, (0..n).map(one)).unwrap();
            for chosen in 0..64_usize {
                let want = match chosen {
                    _ if chosen >> n != 0 => Err(Code::BadSignature),
                    _ if chosen.count_ones() as usize >= need => Ok(()),
                    _ => Err(Code::NotEnough),
                };
                assert_eq!(check(&group, chosen), want, "{need} of {n} by {chosen:06b}");
            }
        }
    }
    // Two groups of two and one of two, each with every need there is.
    for (a, b, c, need) in (1..=2).flat_map(|a| {
        (1..=2).flat_map(move |b| (1..=2).flat_map(move |c| (1..=3).map(move |n| (a, b, c, n))))
    }) {
        let inner = [(a, 0), (b, 2), (c, 4)]
            .map(|(need, at)| Signer::group(need, [one(at), one(at + 1)]).unwrap());
        let group = Signer::group(need, inner).unwrap();
        for chosen in 0..64 {
            let met =
                |need: usize, at: usize| usize::from(has(chosen, at) + has(chosen, at + 1) >= need);
            let enough = met(a, 0) + met(b, 2) + met(c, 4) >= need;
            let want = if enough { Ok(()) } else { Err(Code::NotEnough) };
            assert_eq!(
                check(&group, chosen),
                want,
                "{need} of ({a}, {b}, {c}) by {chosen:06b}"
            );
        }
    }
}

/// Every order of two `pass` values, and nothing but falling ones.
#[test]
fn pass_only_falls() {
    let holder = |i: u8| Signer::from(test_key(Alg::Ed25519, &format!("floor {i}")).public());
    for first in 0..=15 {
        let grant =
            baklava::Grant::first("acme", "demo", plain_layer(1, holder(1), first)).unwrap();
        for second in 0..=16 {
            let made = grant.pass_on(plain_layer(2, holder(2), second));
            assert_eq!(made.is_ok(), second < first, "{second} on {first}");
        }
    }
}

#[test]
fn the_kinds_are_the_five_of_section_5() {
    let kinds = [
        Kind::Layer,
        Kind::Action,
        Kind::Root,
        Kind::Revoke,
        Kind::Revoked,
    ]
    .map(Kind::as_str);
    assert_eq!(kinds, ["layer", "action", "root", "revoke", "revoked"]);
}
