//! Property tests: the parsers never panic, never lose anything, and a
//! change anywhere in a signed object is noticed.

mod common;

use common::{fixture, heard, list, none, now, reader, runner, s};
use proptest::prelude::*;
use serde_json::Value;
use sr_trust::json::{jcs, parse};
use sr_trust::{Draft, Manifest, Workflows, store, time};

fn value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        any::<bool>().prop_map(Value::from),
        (-((1i64 << 53) - 1)..(1i64 << 53)).prop_map(Value::from),
        any::<String>().prop_map(Value::from),
    ];
    leaf.prop_recursive(4, 40, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::from),
            prop::collection::btree_map(any::<String>(), inner, 0..6)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

fn everyone_reads(bytes: &[u8]) -> bool {
    let (r, now, none) = (reader(), now(), none());
    let id = "a1".repeat(16);
    r.request(&id, bytes, now, &none, Workflows::new()).is_ok()
        || r.workflow("watch", bytes, now, &none).is_ok()
        || r.secret("channels", bytes, now, &none).is_ok()
        || r.revoked_list(bytes, now, &mut none.clone()).is_ok()
        || heard(&none).one(&r, &"ab".repeat(32), bytes).is_ok()
        || r.grant(bytes, now, &none).is_ok()
        || sr_trust::runner::open(
            sr_trust::RunnerKind::Report,
            "lsp",
            &runner().sign_key(),
            bytes,
        )
        .is_ok()
}

/// Every place in a value where one leaf sits, as a JSON pointer.
fn leaves(v: &Value, at: String, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                leaves(
                    v,
                    format!("{at}/{}", k.replace('~', "~0").replace('/', "~1")),
                    out,
                );
            }
        }
        Value::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                leaves(v, format!("{at}/{i}"), out);
            }
        }
        _ => out.push(at),
    }
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(400) })]

    #[test]
    fn canonical_json_reads_back(v in value()) {
        let bytes = jcs(&v).unwrap();
        let back = parse(&bytes).unwrap();
        prop_assert_eq!(&back, &v);
        prop_assert_eq!(jcs(&back).unwrap(), bytes);
    }

    #[test]
    fn spelling_does_not_change_the_canonical_form(v in value()) {
        let pretty = serde_json::to_vec_pretty(&v).unwrap();
        prop_assert_eq!(jcs(&parse(&pretty).unwrap()).unwrap(), jcs(&v).unwrap());
    }

    #[test]
    fn noise_is_refused_without_a_panic(bytes in prop::collection::vec(any::<u8>(), 0..300)) {
        let _ = parse(&bytes);
        prop_assert!(!everyone_reads(&bytes));
    }

    #[test]
    fn any_json_is_refused_without_a_panic(v in value()) {
        prop_assert!(!everyone_reads(v.to_string().as_bytes()));
        let _ = (Manifest::from_json(&v), Draft::from_json(&v));
    }

    #[test]
    fn times_never_panic(t in "[0-9TZ:. +-]{0,30}|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{0,10})?Z|\\PC{0,30}") {
        if let Some(read) = time::parse(&t) {
            prop_assert_eq!(&time::format(read)[..19], &t[..19]);
        }
    }

    #[test]
    fn keys_of_the_store(k in "[a-z0-9._/-]{0,40}|\\PC{0,20}") {
        let ok = !k.is_empty()
            && k.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' | b'/'))
            && k.split('/').all(|p| !["", ".", ".."].contains(&p));
        prop_assert_eq!(store::check_key(&k).is_ok(), ok);
    }
}

/// Takes every leaf of every good object and changes it, one at a time.
#[test]
fn a_change_anywhere_is_noticed() {
    let (r, now, none) = (reader(), now(), none());
    let mut tried = 0;
    let f = fixture("signed.json");
    for e in list(&f["signed"]) {
        let good = &e["message"];
        let mut places = Vec::new();
        leaves(good, String::new(), &mut places);
        for place in places {
            let mut bad = good.clone();
            let leaf = bad.pointer_mut(&place).unwrap();
            *leaf = match &*leaf {
                Value::String(s) => format!("{s}0").into(),
                Value::Number(n) => (n.as_i64().unwrap() + 1).into(),
                Value::Bool(b) => (!b).into(),
                other => panic!("{other}"),
            };
            let name = s(&e["key"]).rsplit('/').next().unwrap();
            let name = name.trim_end_matches(".json");
            let bytes = bad.to_string();
            let b = bytes.as_bytes();
            let refused = match s(&e["kind"]) {
                "request" => r.request(name, b, now, &none, Workflows::new()).err(),
                "workflow" => r.workflow(name, b, now, &none).err(),
                "secret" => r.secret(name, b, now, &none).err(),
                "revoke" => heard(&none).one(&r, name, b).err(),
                _ => r.revoked_list(b, now, &mut none.clone()).err(),
            };
            let code = refused
                .unwrap_or_else(|| panic!("{place} was accepted"))
                .code;
            // With no workflow to find, a good request gets this far.
            assert_ne!(code, sr_trust::Code::UnknownWorkflow, "{place}");
            tried += 1;
        }
    }
    assert!(tried > 250, "only {tried}");
}
