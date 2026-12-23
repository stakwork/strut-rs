//! The samples. Each refused one breaks one rule only: everything else about
//! it is right, and it is signed again after the change unless the signature
//! is what is wrong.

use baklava::Alg;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::curves;
use crate::make::*;

/// From what was signed and its signature, another signature.
type Change<'a> = &'a dyn Fn(&[u8], Vec<u8>) -> Vec<u8>;

/// What most samples start from.
pub struct World {
    pub p: People,
    /// Held by erin, who may pass on two more layers.
    erin: Value,
    /// Erin's, passed on to the agent.
    agent: Value,
    /// Held by a key of each kind, to be carried.
    carried: [Value; 3],
}

impl World {
    pub fn new() -> Self {
        let p = People::new();
        let erin = stack(&head(), &layer(1, p.erin.public(), 2), &[&p.bob, &p.carol]);
        let smaller = edit(layer(2, p.agent.public(), 1), |l| {
            l["terms"]["sats"] = 50_000.into()
        });
        let agent = stack(&erin, &smaller, &[&p.erin]);
        let carried = [0, 1, 2].map(|i: usize| {
            let l = carry(layer(0x31 + i as u8, p.carried[i].public(), 1));
            stack(&head(), &l, &[&p.bob, &p.carol])
        });
        Self {
            p,
            erin,
            agent,
            carried,
        }
    }

    fn org(&self) -> [&Key; 2] {
        [&self.p.bob, &self.p.carol]
    }

    /// Erin's first layer, changed, then signed.
    fn first(&self, change: impl FnOnce(&mut Value)) -> Value {
        let l = edit(layer(1, self.p.erin.public(), 2), change);
        stack(&head(), &l, &self.org())
    }

    /// The agent's layer on Erin's, changed, then signed.
    fn second(&self, change: impl FnOnce(&mut Value)) -> Value {
        stack(
            &self.erin,
            &edit(layer(2, self.p.agent.public(), 1), change),
            &[&self.p.erin],
        )
    }

    /// Erin's payment, changed, then signed.
    fn pay(&self, change: impl FnOnce(&mut Value)) -> Value {
        let action = edit(pay(&self.erin, 0xa1), change);
        send(&signed("action", &action, &[&self.p.erin]), &self.erin)
    }

    /// Erin's payment with other signatures: `sigs` gets the signed bytes.
    fn pay_signed(&self, sigs: impl FnOnce(&[u8]) -> Value) -> Value {
        let action = pay(&self.erin, 0xa1);
        self.with_sigs(&action, &self.erin, sigs)
    }

    fn with_sigs(&self, action: &Value, grant: &Value, sigs: impl FnOnce(&[u8]) -> Value) -> Value {
        let list = sigs(&signed_bytes("action", action));
        send(&edit(action.clone(), |a| a["sigs"] = list), grant)
    }

    /// A payment under a grant held by `holder`, signed by `who`.
    fn held(&self, holder: Value, who: &[&Key]) -> Value {
        let grant = stack(&head(), &layer(1, holder, 0), &self.org());
        send(&signed("action", &pay(&grant, 0xa1), who), &grant)
    }

    fn one_of(&self, others: &[Value]) -> Value {
        let of = [&[self.p.erin.public()], others].concat();
        json!({ "need": 1, "of": of })
    }

    /// Erin's payment with `note` in its body: `sent` as it arrives, `meant`
    /// as it was signed.
    fn note(&self, sent: &[u8], meant: &[u8]) -> Vec<u8> {
        let action = edit(pay(&self.erin, 0xa1), |a| a["body"]["note"] = "@@".into());
        let bytes = put(&signed_bytes("action", &action), meant);
        let action = edit(action, |a| a["sigs"] = sigs(&bytes, &[&self.p.erin]));
        put(text(&send(&action, &self.erin)).as_bytes(), sent)
    }

    fn revoke(&self, grant: &Value, id: &str, who: &[&Key]) -> Value {
        let revoke = json!({ "v": 1, "org": "acme", "id": id });
        json!({ "grant": grant, "revoke": signed("revoke", &revoke, who) })
    }

    fn list(&self, change: impl FnOnce(&mut Value)) -> Value {
        signed("revoked", &edit(self.plain_list(), change), &self.org())
    }

    fn plain_list(&self) -> Value {
        json!({ "v": 1, "org": "acme", "seq": 7, "from": NOW, "ids": [
            { "id": "11".repeat(32), "until": UNTIL }, { "id": "22".repeat(32), "until": UNTIL } ] })
    }

    /// The next trust record: new keys for both signers.
    fn next(&self) -> Value {
        let (p, held) = (&self.p, self.p.trust());
        json!({ "v": 1, "org": "acme", "seq": 2, "prev": id_of("root", &held),
                "grants": group(1, &[&p.laptop, &p.erin]), "changes": p.tool.public() })
    }

    /// One of the new `grants`, the new `changes`, and both old `changes`.
    fn all_three(&self) -> [&Key; 4] {
        [
            &self.p.erin,
            &self.p.tool,
            &self.p.offline[0],
            &self.p.offline[1],
        ]
    }
}

fn carry(layer: Value) -> Value {
    edit(layer, |l| l["proof"] = "carry".into())
}

/// Puts `with` where `"@@"` stands.
fn put(text: &[u8], with: &[u8]) -> Vec<u8> {
    let at = text
        .windows(4)
        .position(|w| w == b"\"@@\"")
        .expect("a place");
    [&text[..at], with, &text[at + 4..]].concat()
}

fn swap(v: &Value, from: &str, to: &str) -> String {
    let text = text(v);
    assert!(text.contains(from), "{from} is not in {text}");
    text.replacen(from, to, 1)
}

fn upper(v: &mut Value) {
    let up = v.as_str().unwrap().to_uppercase();
    assert_ne!(v.as_str().unwrap(), up);
    *v = up.into();
}

pub fn all(w: &World) -> Samples {
    let mut s = Samples::default();
    encoding(&mut s, w);
    fields(&mut s, w);
    keys(&mut s, w);
    signers(&mut s, w);
    grants(&mut s, w);
    actions(&mut s, w);
    tokens(&mut s, w);
    organization(&mut s, w);
    revoking(&mut s, w);
    large(&mut s, w);
    s
}

fn encoding(s: &mut Samples, w: &World) {
    s.file("encoding");
    let good = w.pay(|_| {});

    s.add(
        "2.same",
        "a payment as it must be written",
        "action",
        &good,
        "ok",
    );
    let bad = "malformed";
    for (name, sent) in [
        ("a space after a colon", swap(&good, "\"v\":1", "\"v\": 1")),
        ("a line end after it all", format!("{}\n", text(&good))),
        ("a space before it all", format!(" {}", text(&good))),
        (
            "a byte order mark before it all",
            format!("\u{feff}{}", text(&good)),
        ),
        (
            "something more after it all",
            format!("{}{{}}", text(&good)),
        ),
        (
            "cut short by one character",
            text(&good)[..text(&good).len() - 1].into(),
        ),
        (
            "keys in another order",
            format!(
                "{{\"grant\":{},\"action\":{}}}",
                good["grant"], good["action"]
            ),
        ),
        (
            "a letter written as an escape",
            swap(&good, "\"acme\"", "\"\\u0061cme\""),
        ),
        (
            "a letter of a key written as an escape",
            swap(&good, "\"org\"", "\"\\u006frg\""),
        ),
        (
            "a key twice, with the same value",
            swap(
                &good,
                "\"org\":\"acme\"",
                "\"org\":\"acme\",\"org\":\"acme\"",
            ),
        ),
        (
            "a key twice, the last one right",
            swap(&good, "\"sats\":1000", "\"sats\":9,\"sats\":1000"),
        ),
        (
            "a key twice, the first one right",
            swap(&good, "\"sats\":1000", "\"sats\":1000,\"sats\":9"),
        ),
        (
            "a whole number with a point",
            swap(&good, "\"sats\":1000", "\"sats\":1000.0"),
        ),
        (
            "a whole number with an exponent",
            swap(&good, "\"sats\":1000", "\"sats\":1e3"),
        ),
        (
            "a number with a plus",
            swap(&good, "\"sats\":1000", "\"sats\":+1000"),
        ),
        (
            "a number that starts with 0",
            swap(&good, "\"sats\":1000", "\"sats\":01000"),
        ),
    ] {
        s.add("2.same", name, "action", sent, bad);
    }
    for (name, sent, meant) in [
        ("a zero below zero", "-0", "0"),
        (
            "a slash with an escape it does not need",
            r#""a\/b""#,
            r#""a/b""#,
        ),
        (
            "a control character in capitals",
            r#""\u001F""#,
            r#""\u001f""#,
        ),
        ("a line end written the long way", r#""\u000a""#, r#""\n""#),
        (
            "a delete character written as an escape",
            r#""\u007f""#,
            "\"\u{7f}\"",
        ),
        (
            "a pair of escapes for one character",
            r#""\ud83e\udd6e""#,
            "\"\u{1f96e}\"",
        ),
    ] {
        s.add(
            "2.same",
            name,
            "action",
            w.note(sent.as_bytes(), meant.as_bytes()),
            bad,
        );
    }
    let odd = "\"\\u0000\\u001f\\b\\t\\n\\f\\r\\\"\\\\/\u{7f}\u{e9}\u{2028}\u{fb33}\u{1f96e}\"";
    s.add(
        "2.same",
        "every kind of character in text",
        "action",
        w.note(odd.as_bytes(), odd.as_bytes()),
        "ok",
    );
    s.add(
        "2.same",
        "text that no form changes: two ways to write one letter",
        "action",
        w.note(
            "[\"\u{e9}\",\"e\u{301}\"]".as_bytes(),
            "[\"\u{e9}\",\"e\u{301}\"]".as_bytes(),
        ),
        "ok",
    );

    let mut same = |rule: &str, name: &str, raw: &[u8], expect: &str| {
        s.add(rule, name, "action", w.note(raw, raw), expect);
    };
    same("2.utf8", "a byte that is not UTF-8", b"\"\xff\"", bad);
    same(
        "2.utf8",
        "a character in more bytes than it needs",
        b"\"\xc0\xaf\"",
        bad,
    );
    same("2.utf8", "half a pair as bytes", b"\"\xed\xa0\x80\"", bad);
    same(
        "2.utf8",
        "the first half of a pair alone",
        br#""\ud800""#,
        bad,
    );
    same(
        "2.utf8",
        "the second half of a pair alone",
        br#""\udc00""#,
        bad,
    );
    same("2.null", "a null", b"null", bad);
    same("2.null", "a null in a list", b"[null]", bad);
    same("2.whole", "a fraction", b"1.5", bad);
    same("2.whole", "a number too small to see", b"1e-7", bad);
    same("2.big", "the largest number", b"9007199254740991", "ok");
    same("2.big", "the smallest number", b"-9007199254740991", "ok");
    same(
        "2.big",
        "one more than the largest number",
        b"9007199254740992",
        bad,
    );
    same(
        "2.big",
        "one less than the smallest number",
        b"-9007199254740992",
        bad,
    );
    same(
        "2.big",
        "a number past 64 bits",
        b"18446744073709551616",
        bad,
    );
    same(
        "2.key",
        "a key with every kind of character",
        br#"{"-./09:AZ_az":1}"#,
        "ok",
    );
    same(
        "2.key",
        "a key of 128 characters",
        format!("{{\"{}\":1}}", "k".repeat(128)).as_bytes(),
        "ok",
    );
    same(
        "2.key",
        "a key of 129 characters",
        format!("{{\"{}\":1}}", "k".repeat(129)).as_bytes(),
        bad,
    );
    same("2.key", "an empty key", br#"{"":1}"#, bad);
    same("2.key", "a key with a space", br#"{"a b":1}"#, bad);
    same(
        "2.key",
        "a key with a letter that is not ASCII",
        "{\"\u{e9}\":1}".as_bytes(),
        bad,
    );
    // The message, the action and the body are the first three.
    let lists = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
    same("2.deep", "16 deep", lists(13).as_bytes(), "ok");
    same("2.deep", "17 deep", lists(14).as_bytes(), bad);
    same(
        "2.deep",
        "17 deep, by objects",
        format!("{}1{}", "{\"a\":".repeat(14), "}".repeat(14)).as_bytes(),
        bad,
    );

    // The same section with nothing around it: what is read, or not, whoever
    // it is from.
    for (rule, name, sent, expect) in [
        ("2.same", "nothing at all", "", bad),
        ("2.same", "an empty object", "{}", "ok"),
        ("2.same", "text by itself", "\"a\"", "ok"),
        (
            "2.same",
            "keys sorted",
            r#"{"A":1,"a":2,"a.b":3,"a/b":4,"b":[true,false]}"#,
            "ok",
        ),
        ("2.same", "keys not sorted", r#"{"a":2,"A":1}"#, bad),
        ("2.same", "single quotes", "{'a':1}", bad),
        ("2.same", "a comma too many", r#"{"a":1,}"#, bad),
        ("2.same", "a comment", r#"{"a":1/**/}"#, bad),
        ("2.whole", "not a number", r#"{"a":NaN}"#, bad),
    ] {
        s.add(rule, name, "json", sent, expect);
    }

    s.add(
        "2.time",
        "a time before 1970",
        "grant",
        w.first(|l| l["from"] = (-1).into()),
        bad,
    );
    s.add(
        "2.time",
        "a time as text",
        "grant",
        w.first(|l| l["from"] = "1798000000".into()),
        bad,
    );
    s.add(
        "2.time",
        "an action's time as text",
        "action",
        w.pay(|a| a["until"] = "1798003700".into()),
        bad,
    );

    s.add(
        "2.hex",
        "a key in capitals",
        "grant",
        w.second(|l| upper(&mut l["holder"]["key"])),
        bad,
    );
    s.add(
        "2.hex",
        "a nonce in capitals",
        "grant",
        w.first(|l| l["nonce"] = "AB".repeat(16).into()),
        bad,
    );
    s.add(
        "2.hex",
        "an action's id in capitals",
        "action",
        w.pay(|a| a["id"] = "AB".repeat(16).into()),
        bad,
    );
    s.add(
        "2.hex",
        "an action's grant in capitals",
        "action",
        w.pay(|a| upper(&mut a["grant"])),
        bad,
    );
    for field in ["by", "sig"] {
        let sent = w.pay_signed(|m| edit(sigs(m, &[&w.p.erin]), |l| upper(&mut l[0][field])));
        s.add(
            "2.hex",
            &format!("a signature's {field} in capitals"),
            "action",
            sent,
            bad,
        );
    }
    let sent = w.pay_signed(|m| {
        edit(sigs(m, &[&w.p.erin]), |l| {
            let odd = format!("{}0", l[0]["sig"].as_str().unwrap());
            l[0]["sig"] = odd.into();
        })
    });
    s.add(
        "2.hex",
        "an odd number of hex characters",
        "action",
        sent,
        bad,
    );

    // Each is also not the one expected, which can only be found out after.
    let long = "a".repeat(65);
    for (what, name) in [
        ("with a capital letter", "Acme"),
        ("that starts with a dash", "-acme"),
        ("with a space", "ac me"),
        ("that is empty", ""),
        ("of 65 characters", &long),
    ] {
        let headed = |field: &str| {
            let head = edit(head(), |g| g[field] = name.into());
            stack(&head, &layer(1, w.p.erin.public(), 2), &w.org())
        };
        let mut add = |of: &str, check: &str, sent: Value| {
            s.add("2.name", &format!("{of} {what}"), check, sent, bad)
        };
        add("an organization's name", "grant", headed("org"));
        add("an app's name", "grant", headed("app"));
        add("a place", "action", w.pay(|a| a["at"] = name.into()));
        add("a type", "action", w.pay(|a| a["type"] = name.into()));
        let holder = json!({ "alg": name, "key": w.p.erin.hex() });
        add("a kind of key", "grant", w.first(|l| l["holder"] = holder));
        let revoke = json!({ "v": 1, "org": name, "id": top(&w.erin) });
        let revoke = signed("revoke", &revoke, &w.org());
        let sent = json!({ "grant": w.erin, "revoke": revoke });
        add("a revocation for a name", "revoke", sent);
        add(
            "a list for a name",
            "revoked",
            w.list(|l| l["org"] = name.into()),
        );
        let next = edit(w.next(), |n| n["org"] = name.into());
        add(
            "a trust record for a name",
            "root",
            signed("root", &next, &w.all_three()),
        );
    }
    let named = |org: &str| given("trust", edit(w.p.trust(), |t| t["org"] = org.into()));
    let long = "a".repeat(64);
    let grant = stack(
        &edit(head(), |g| g["org"] = long.clone().into()),
        &layer(1, w.p.erin.public(), 2),
        &w.org(),
    );
    s.with(
        "2.name",
        "an organization with a name of 64 characters",
        "grant",
        named(&long),
        grant,
        "ok",
    );
}

/// A field too many or too few, in every object there is.
fn fields(s: &mut Samples, w: &World) {
    let p = &w.p;
    let team = |change: &dyn Fn(&mut Value)| {
        w.first(|l| {
            l["holder"] = group(1, &[&p.erin, &p.agent]);
            change(&mut l["holder"]);
        })
    };
    let good = w.pay(|_| {});
    let revoke = w.revoke(&w.erin, &top(&w.erin), &[&p.erin]);
    let record = |r: &Value| signed("root", r, &w.all_three());
    let carried = json!({ "grant": w.carried[0], "secret": p.carried[0].secret_hex() });

    let change = |rule: &str, how: &dyn Fn(&mut Value, Option<&str>)| {
        // For each object: its name, how to check, its fields, and it changed.
        type Changed<'a> = Box<dyn Fn(Option<&str>) -> Value + 'a>;
        let objects: Vec<(&str, &str, Vec<&str>, Changed)> = vec![
            (
                "the message",
                "action",
                vec!["action", "grant"],
                Box::new(|f| edit(good.clone(), |m| how(m, f))),
            ),
            (
                "a grant",
                "grant",
                vec!["v", "org", "app", "layers"],
                Box::new(|f| edit(w.erin.clone(), |g| how(g, f))),
            ),
            (
                "a layer",
                "grant",
                vec!["nonce", "from", "until", "holder", "proof", "pass", "terms"],
                Box::new(|f| w.first(|l| how(l, f))),
            ),
            (
                "a key",
                "grant",
                vec!["alg", "key"],
                Box::new(|f| w.first(|l| how(&mut l["holder"], f))),
            ),
            (
                "a group",
                "grant",
                vec!["need", "of"],
                Box::new(|f| team(&|h| how(h, f))),
            ),
            (
                "a signature",
                "action",
                vec!["by", "sig"],
                Box::new(|f| w.pay_signed(|m| edit(sigs(m, &[&p.erin]), |l| how(&mut l[0], f)))),
            ),
            (
                "an action",
                "action",
                vec!["v", "grant", "at", "type", "id", "from", "until", "body"],
                Box::new(|f| w.pay(|a| how(a, f))),
            ),
            (
                "a revocation's message",
                "revoke",
                vec!["grant", "revoke"],
                Box::new(|f| edit(revoke.clone(), |m| how(m, f))),
            ),
            (
                "a revocation",
                "revoke",
                vec!["v", "org", "id"],
                Box::new(|f| {
                    let r = edit(without(&revoke["revoke"], "sigs"), |r| how(r, f));
                    json!({ "grant": w.erin, "revoke": signed("revoke", &r, &[&p.erin]) })
                }),
            ),
            (
                "a revoked list",
                "revoked",
                vec!["v", "org", "seq", "from", "ids"],
                Box::new(|f| w.list(|l| how(l, f))),
            ),
            (
                "an entry of a revoked list",
                "revoked",
                vec!["id", "until"],
                Box::new(|f| w.list(|l| how(&mut l["ids"][0], f))),
            ),
            (
                "a trust record",
                "root",
                vec!["v", "org", "seq", "prev", "grants", "changes"],
                Box::new(|f| record(&edit(w.next(), |r| how(r, f)))),
            ),
            (
                "a token",
                "token",
                vec!["grant", "secret"],
                Box::new(|f| edit(carried.clone(), |t| how(t, f))),
            ),
        ];
        let mut out = Vec::new();
        for (what, check, fields, changed) in objects {
            let each = if rule == "2.field" {
                vec![None]
            } else {
                fields.into_iter().map(Some).collect()
            };
            for field in each {
                let name = match field {
                    None => format!("{what} with a field nobody named"),
                    Some(f) => format!("{what} without its {f}"),
                };
                let sent = changed(field);
                let sent = if check == "token" {
                    token_text(&text(&sent))
                } else {
                    text(&sent)
                };
                out.push((name, check, sent));
            }
        }
        out
    };
    let more = change("2.field", &|v, _| v["extra"] = 1.into());
    let less = change("2.missing", &|v, f| {
        v.as_object_mut().unwrap().remove(f.unwrap()).unwrap();
    });
    for (rule, list) in [("2.field", more), ("2.missing", less)] {
        for (name, check, sent) in list {
            s.add(rule, &name, check, sent, "malformed");
        }
    }
    for (name, check, sent) in [
        (
            "a layer without its sigs",
            "grant",
            edit(w.erin.clone(), |g| {
                g["layers"][0] = without(&g["layers"][0], "sigs")
            }),
        ),
        (
            "an action without its sigs",
            "action",
            edit(good.clone(), |m| {
                m["action"] = without(&m["action"], "sigs")
            }),
        ),
        ("a revoked list without its sigs", "revoked", w.plain_list()),
        ("a trust record without its sigs", "root", w.next()),
    ] {
        s.add("2.missing", name, check, sent, "malformed");
    }
    s.with(
        "2.field",
        "a trust record put there by hand with sigs",
        "grant",
        given("trust", edit(p.trust(), |t| t["sigs"] = json!([]))),
        &w.erin,
        "malformed",
    );
}

fn keys(s: &mut Samples, w: &World) {
    s.file("keys");
    let p = &w.p;
    for k in [&p.erin, &p.agent, &p.tool] {
        let name = format!("signed by a key of kind {}", k.alg.as_str());
        s.add("3.over", &name, "action", w.held(k.public(), &[k]), "ok");
    }

    // Each stands beside a good key that is enough by itself.
    let beside =
        |alg: &str, key: String| w.held(w.one_of(&[json!({ "alg": alg, "key": key })]), &[&p.erin]);
    let sec1 = |k: &Key, form: &str| hex::encode(curves::sec1(k, form));
    let ed = p.bob.hex();
    for (name, alg, key) in [
        (
            "an ed25519 key one byte short",
            "ed25519",
            ed[..62].to_string(),
        ),
        ("an ed25519 key one byte long", "ed25519", format!("{ed}00")),
        (
            "an ed25519 key that is not on the curve",
            "ed25519",
            curves::off_curve(Alg::Ed25519),
        ),
        (
            "a p256 key, not compressed",
            "p256",
            sec1(&p.agent, "uncompressed"),
        ),
        (
            "a p256 key in the hybrid form",
            "p256",
            sec1(&p.agent, "hybrid"),
        ),
        (
            "a p256 key in the compact form",
            "p256",
            sec1(&p.agent, "compact"),
        ),
        (
            "a p256 key without its first byte",
            "p256",
            p.agent.hex()[2..].to_string(),
        ),
        (
            "a p256 key that is not on the curve",
            "p256",
            curves::off_curve(Alg::P256),
        ),
        (
            "a p256 key that is the point at infinity",
            "p256",
            "00".into(),
        ),
        (
            "a secp256k1 key, not compressed",
            "secp256k1",
            sec1(&p.tool, "uncompressed"),
        ),
        (
            "a secp256k1 key in the hybrid form",
            "secp256k1",
            sec1(&p.tool, "hybrid"),
        ),
        (
            "a secp256k1 key in the compact form",
            "secp256k1",
            sec1(&p.tool, "compact"),
        ),
        (
            "a secp256k1 key by its x alone",
            "secp256k1",
            p.tool.hex()[2..].to_string(),
        ),
        (
            "a secp256k1 key that is not on the curve",
            "secp256k1",
            curves::off_curve(Alg::Secp256k1),
        ),
        ("a key said to be of another kind", "ed25519", p.agent.hex()),
    ] {
        s.add("3.key", name, "action", beside(alg, key), "malformed");
    }
    for alg in Alg::ALL {
        let name = format!(
            "a key of kind {} with a coordinate past the field's end",
            alg.as_str()
        );
        s.add(
            "3.short",
            &name,
            "action",
            beside(alg.as_str(), curves::past_field(*alg)),
            "malformed",
        );
    }
    for (name, key) in curves::small_order() {
        let name = format!("an ed25519 key of small order: {name}");
        s.add(
            "3.small",
            &name,
            "action",
            beside("ed25519", key),
            "malformed",
        );
    }
    // Under this key, whoever knows the message can make a "signature".
    let neutral = curves::small_order()[0].1.clone();
    let grant = w.first(|l| l["holder"]["key"] = neutral.clone().into());
    let sent = w.with_sigs(
        &pay(&grant, 0xa1),
        &grant,
        |_| json!([{ "by": neutral, "sig": hex::encode(curves::forged_for_neutral()) }]),
    );
    s.add(
        "3.small",
        "a signature anyone can make, by a key of small order",
        "action",
        sent,
        "malformed",
    );

    // A signature in another form than its one.
    let odd = |k: &Key, change: Change| {
        let grant = stack(&head(), &layer(1, k.public(), 0), &w.org());
        w.with_sigs(
            &pay(&grant, 0xa1),
            &grant,
            |m| json!([{ "by": k.hex(), "sig": hex::encode(change(m, k.sign(m))) }]),
        )
    };
    let bad = "bad_signature";
    for k in [&p.erin, &p.agent, &p.tool] {
        let kind = k.alg.as_str();
        s.add(
            "3.sig",
            &format!("a signature by {kind} one byte short"),
            "action",
            odd(k, &|_, s| s[..63].into()),
            bad,
        );
        s.add(
            "3.sig",
            &format!("a signature by {kind} one byte long"),
            "action",
            odd(k, &|_, s| [&s[..], &[0]].concat()),
            bad,
        );
        s.add(
            "3.over",
            &format!("a signature by {kind} over the hash instead of the bytes"),
            "action",
            odd(k, &|m, _| k.sign(&Sha256::digest(m))),
            bad,
        );
        s.add(
            "3.sig",
            &format!("a signature by {kind} that is all zero"),
            "action",
            odd(k, &|_, _| vec![0; 64]),
            bad,
        );
    }
    for k in [&p.agent, &p.tool] {
        let kind = k.alg.as_str();
        s.add(
            "3.sig",
            &format!("a signature by {kind} as DER"),
            "action",
            odd(k, &|_, s| curves::der(k.alg, &s)),
            bad,
        );
        s.add(
            "3.low-s",
            &format!("a signature by {kind} with the upper s"),
            "action",
            odd(k, &|_, s| curves::other_s(k.alg, &s)),
            bad,
        );
        s.add(
            "3.sig",
            &format!("a signature by {kind} with s before r"),
            "action",
            odd(k, &|_, s| [&s[32..], &s[..32]].concat()),
            bad,
        );
    }
    s.add(
        "3.big-s",
        "a signature by ed25519 with S past the group order",
        "action",
        odd(&p.erin, &|_, s| curves::plus_order(&s)),
        bad,
    );
    s.add(
        "3.libraries",
        "a signature by ed25519 whose R is of small order",
        "action",
        odd(&p.erin, &|m, _| curves::small_r(&p.erin.bytes(), m)),
        bad,
    );
    let (mixed, sign) = curves::mixed_key(&p.erin.bytes());
    let grant = w.first(|l| l["holder"]["key"] = mixed.clone().into());
    let sent = w.with_sigs(
        &pay(&grant, 0xa1),
        &grant,
        |m| json!([{ "by": mixed, "sig": hex::encode(sign(m)) }]),
    );
    s.add(
        "3.libraries",
        "a signature by ed25519 that holds only when multiplied by 8",
        "action",
        sent,
        bad,
    );

    let sent = w.pay_signed(|m| edit(sigs(m, &[&p.erin]), |l| l[0]["alg"] = "ed25519".into()));
    s.add(
        "3.no-alg",
        "a signature that names its kind",
        "action",
        sent,
        "malformed",
    );

    // An app that takes Ed25519 alone.
    let ed_trust = json!({ "v": 1, "org": "acme", "seq": 1, "prev": "", "grants": p.bob.public(),
                           "changes": p.offline[0].public() });
    let only = || given("algs", json!(["ed25519"])).and("trust", ed_trust.clone());
    let by_bob = |holder: Value| stack(&head(), &layer(1, holder, 0), &[&p.bob]);
    let paid = |grant: Value, k: &Key| send(&signed("action", &pay(&grant, 0xa1), &[k]), &grant);
    s.with(
        "3.takes",
        "a kind of key this app takes",
        "action",
        only(),
        paid(by_bob(p.erin.public()), &p.erin),
        "ok",
    );
    s.with(
        "3.takes",
        "a kind of key this app does not take",
        "action",
        only(),
        paid(by_bob(p.agent.public()), &p.agent),
        "unknown_alg",
    );
    s.with(
        "3.takes",
        "a trust record with a kind of key this app does not take",
        "grant",
        given("algs", json!(["ed25519"])),
        &w.erin,
        "unknown_alg",
    );
    s.with(
        "3.rest",
        "a kind this app does not take, beside a good key that is enough",
        "action",
        only(),
        paid(by_bob(w.one_of(&[p.agent.public()])), &p.erin),
        "unknown_alg",
    );
    let next = edit(w.next(), |r| {
        r["prev"] = id_of("root", &ed_trust).into();
        r["grants"] = group(1, &[&p.erin, &p.agent]);
        r["changes"] = p.offline[1].public();
    });
    s.with(
        "3.rest",
        "a change to keys this app does not take",
        "root",
        only(),
        signed("root", &next, &[&p.erin, &p.offline[0], &p.offline[1]]),
        "unknown_alg",
    );
    s.add(
        "3.lacks",
        "a kind of key nobody here knows",
        "grant",
        w.first(|l| l["holder"] = json!({ "alg": "p521", "key": "02".repeat(67) })),
        "unknown_alg",
    );
    s.add(
        "3.lacks",
        "a kind nobody here knows, beside a good key that is enough",
        "action",
        beside("p521", "02".repeat(67)),
        "unknown_alg",
    );
}

fn signers(s: &mut Samples, w: &World) {
    s.file("signers");
    let p = &w.p;
    let (ok, bad) = ("ok", "malformed");
    let many: Vec<Key> = (0..33)
        .map(|i| key(Alg::ALL[i % 3], &format!("member {i}")))
        .collect();
    let refs: Vec<&Key> = many.iter().collect();

    for (name, need, sign, expect) in [
        ("1 of 4", 1, 1, ok),
        ("3 of 4", 3, 3, ok),
        ("4 of 4", 4, 4, ok),
        ("0 of 4", 0, 1, bad),
        ("5 of 4", 5, 4, bad),
    ] {
        s.add(
            "4.need",
            name,
            "action",
            w.held(group(need, &refs[..4]), &refs[..sign]),
            expect,
        );
    }
    s.add(
        "4.need",
        "need as text",
        "action",
        w.held(
            edit(group(1, &refs[..2]), |g| g["need"] = "1".into()),
            &refs[..1],
        ),
        bad,
    );
    s.add(
        "4.members",
        "a group of one",
        "action",
        w.held(group(1, &refs[..1]), &refs[..1]),
        ok,
    );
    s.add(
        "4.members",
        "a group of 16",
        "action",
        w.held(group(9, &refs[..16]), &refs[..9]),
        ok,
    );
    s.add(
        "4.members",
        "a group of 17",
        "action",
        w.held(group(1, &refs[..17]), &refs[..1]),
        bad,
    );
    s.add(
        "4.members",
        "a group of nobody",
        "grant",
        w.first(|l| l["holder"] = json!({ "need": 1, "of": [] })),
        bad,
    );

    let nest = |need: usize, of: Vec<Value>| json!({ "need": need, "of": of });
    let two = nest(1, vec![group(2, &refs[..2]), many[2].public()]);
    s.add(
        "4.two-deep",
        "both of a group inside",
        "action",
        w.held(two.clone(), &refs[..2]),
        ok,
    );
    s.add(
        "4.two-deep",
        "the one key beside a group",
        "action",
        w.held(two.clone(), &refs[2..3]),
        ok,
    );
    s.add(
        "4.two-deep",
        "groups three deep",
        "action",
        w.held(nest(1, vec![two.clone(), many[3].public()]), &refs[3..4]),
        bad,
    );
    let inside = |inner: Value| w.held(nest(1, vec![p.erin.public(), inner]), &[&p.erin]);
    s.add(
        "4.need",
        "a group inside that needs more than it has, beside a good key",
        "action",
        inside(group(3, &refs[..2])),
        bad,
    );
    s.add(
        "4.need",
        "a group inside that needs nobody, beside a good key",
        "action",
        inside(group(0, &refs[..2])),
        bad,
    );
    s.add(
        "4.members",
        "a group of nobody inside, beside a good key",
        "action",
        inside(nest(1, vec![])),
        bad,
    );
    s.add(
        "4.signer",
        "a holder that is only a key's text",
        "grant",
        w.first(|l| l["holder"] = p.erin.hex().into()),
        bad,
    );
    s.add(
        "4.signer",
        "a holder that is a list of keys",
        "grant",
        w.first(|l| l["holder"] = json!([p.erin.public()])),
        bad,
    );
    s.add(
        "4.signer",
        "a holder that is a key and a group at once",
        "grant",
        w.first(|l| {
            l["holder"]["need"] = 1.into();
            l["holder"]["of"] = json!([p.bob.public()]);
        }),
        bad,
    );
    let halves =
        |a: usize, b: usize| nest(1, vec![group(1, &refs[..a]), group(1, &refs[16..16 + b])]);
    s.add(
        "4.keys",
        "32 keys in all",
        "action",
        w.held(halves(16, 16), &refs[..1]),
        ok,
    );
    let three = nest(
        1,
        vec![
            group(1, &refs[..11]),
            group(1, &refs[11..22]),
            group(1, &refs[22..33]),
        ],
    );
    s.add(
        "4.keys",
        "33 keys in all",
        "action",
        w.held(three, &refs[..1]),
        bad,
    );

    s.add(
        "4.person",
        "one person's phone, and another person",
        "action",
        w.held(p.team(), &[&p.phone, &p.bob]),
        ok,
    );
    s.add(
        "4.person",
        "one person twice, by phone and laptop",
        "action",
        w.held(p.team(), &[&p.phone, &p.laptop]),
        "not_enough",
    );
    s.add(
        "4.person",
        "one person by phone and laptop, and another",
        "action",
        w.held(p.team(), &[&p.phone, &p.laptop, &p.bob]),
        ok,
    );
    s.add(
        "4.all",
        "one of a person's two keys, both needed",
        "action",
        w.held(two, &refs[..1]),
        "not_enough",
    );

    s.add(
        "4.twice",
        "a key twice in a group",
        "action",
        w.held(group(1, &[&p.erin, &p.bob, &p.bob]), &[&p.erin]),
        bad,
    );
    let inside = nest(
        1,
        vec![
            p.erin.public(),
            p.bob.public(),
            group(1, &[&p.carol, &p.bob]),
        ],
    );
    s.add(
        "4.twice",
        "a key twice, once in a group inside",
        "action",
        w.held(inside, &[&p.erin]),
        bad,
    );
    let both = curves::on_both_curves();
    let kinds = w.one_of(&["p256", "secp256k1"].map(|alg| json!({ "alg": alg, "key": both })));
    s.add(
        "4.twice",
        "one key text as two kinds",
        "action",
        w.held(kinds, &[&p.erin]),
        bad,
    );

    let team = stack(&head(), &layer(1, p.team(), 0), &w.org());
    let by = |sigs: &dyn Fn(&[u8]) -> Value| w.with_sigs(&pay(&team, 0xa1), &team, sigs);
    s.add(
        "4.list",
        "a signature by itself, not in a list",
        "action",
        w.pay_signed(|m| sigs(m, &[&p.erin])[0].clone()),
        bad,
    );
    let turned = |m: &[u8]| {
        edit(sigs(m, &[&p.bob, &p.carol]), |l| {
            l.as_array_mut().unwrap().reverse()
        })
    };
    s.add(
        "4.sorted",
        "signatures not sorted",
        "action",
        by(&turned),
        bad,
    );
    let again = |m: &[u8]| json!([p.bob.entry(m), p.bob.entry(m)]);
    s.add("4.sorted", "a signature twice", "action", by(&again), bad);
    s.add(
        "4.sorted",
        "a signature twice beside enough others",
        "action",
        by(&|m| json!([p.carol.entry(m), p.bob.entry(m), p.bob.entry(m)])),
        bad,
    );

    let wrong = "bad_signature";
    s.add(
        "4.by",
        "a signature by a stranger",
        "action",
        w.pay_signed(|m| sigs(m, &[&p.stranger])),
        wrong,
    );
    s.add(
        "4.by",
        "a stranger's signature beside enough good ones",
        "action",
        by(&|m| sigs(m, &[&p.bob, &p.carol, &p.stranger])),
        wrong,
    );
    s.add(
        "4.by",
        "a good signature under another member's key",
        "action",
        by(&|m| {
            edit(sigs(m, &[&p.bob, &p.carol]), |l| {
                let first = l[0]["sig"].take();
                l[0]["sig"] = l[1]["sig"].take();
                l[1]["sig"] = first;
            })
        }),
        wrong,
    );
    s.add(
        "4.beside",
        "a bad signature beside enough good ones",
        "action",
        by(&|m| {
            edit(sigs(m, &[&p.bob, &p.carol, &p.phone]), |l| {
                let at = l
                    .as_array()
                    .unwrap()
                    .iter()
                    .position(|e| e["by"] == p.phone.hex())
                    .unwrap();
                l[at] = p.phone.entry(b"something else");
            })
        }),
        wrong,
    );
    s.add(
        "4.enough",
        "one of two",
        "action",
        by(&|m| sigs(m, &[&p.bob])),
        "not_enough",
    );
    s.add(
        "4.enough",
        "no signature at all",
        "action",
        by(&|_| json!([])),
        "not_enough",
    );
    s.add(
        "4.enough",
        "no signature by a single key",
        "action",
        w.pay_signed(|_| json!([])),
        "not_enough",
    );
    s.add(
        "4.enough",
        "one of the organization's two on a layer",
        "grant",
        stack(&head(), &layer(1, p.erin.public(), 0), &[&p.bob]),
        "not_enough",
    );

    // 5. The same thing with other bytes signed.
    let over = |change: &dyn Fn(Vec<u8>) -> Vec<u8>| {
        w.pay_signed(|m| sigs(&change(m.to_vec()), &[&p.erin]))
    };
    let prefix = "baklava/v1/action\n".len();
    s.add(
        "5.bytes",
        "a signature over the JSON alone",
        "action",
        over(&|m| m[prefix..].to_vec()),
        wrong,
    );
    s.add(
        "5.bytes",
        "a signature for another version",
        "action",
        over(&|mut m| {
            m[9] = b'2';
            m
        }),
        wrong,
    );
    s.add(
        "5.bytes",
        "a signature without the line end after the kind",
        "action",
        over(&|mut m| {
            m.remove(prefix - 1);
            m
        }),
        wrong,
    );
    let as_kind = |kind: &str, v: &Value, who: &[&Key]| signed(kind, v, who);
    for kind in ["layer", "root", "revoke", "revoked"] {
        s.add(
            "5.kind",
            &format!("an action signed as a {kind}"),
            "action",
            send(&as_kind(kind, &pay(&w.erin, 0xa1), &[&p.erin]), &w.erin),
            wrong,
        );
    }
    let content = layer_content(&head(), "", &layer(1, p.erin.public(), 2));
    let sent = edit(w.erin.clone(), |g| {
        g["layers"][0]["sigs"] = sigs(&signed_bytes("action", &content), &w.org())
    });
    s.add(
        "5.kind",
        "a layer signed as an action",
        "grant",
        sent,
        wrong,
    );
    let revoke = without(&w.revoke(&w.erin, &top(&w.erin), &[])["revoke"], "sigs");
    s.add(
        "5.kind",
        "a revocation signed as a revoked list",
        "revoke",
        json!({ "grant": w.erin, "revoke": as_kind("revoked", &revoke, &[&p.erin]) }),
        wrong,
    );
    s.add(
        "5.kind",
        "a revoked list signed as a revocation",
        "revoked",
        as_kind("revoke", &w.plain_list(), &w.org()),
        wrong,
    );
    s.add(
        "5.kind",
        "a trust record signed as a layer",
        "root",
        as_kind("layer", &w.next(), &w.all_three()),
        wrong,
    );

    let held = |who: &[&Key]| w.held(p.team(), who);
    s.add(
        "5.id",
        "an action signed by two of three",
        "action",
        held(&[&p.laptop, &p.bob]),
        ok,
    );
    s.add(
        "5.id",
        "the same action signed by another two",
        "action",
        held(&[&p.bob, &p.carol]),
        ok,
    );
    s.add(
        "7.anyone",
        "the same action signed by all three",
        "action",
        held(&[&p.laptop, &p.bob, &p.carol]),
        ok,
    );
}

fn grants(s: &mut Samples, w: &World) {
    s.file("grants");
    let p = &w.p;
    let (ok, malformed, wrong) = ("ok", "malformed", "bad_signature");
    s.add("6.first", "one layer", "grant", &w.erin, ok);
    s.add("6.next", "two layers", "grant", &w.agent, ok);

    s.add(
        "6.nonce",
        "a nonce of 15 bytes",
        "grant",
        w.first(|l| l["nonce"] = "01".repeat(15).into()),
        malformed,
    );
    let another = stack(&head(), &layer(9, p.erin.public(), 2), &w.org());
    let moved = edit(another, |g| {
        g["layers"]
            .as_array_mut()
            .unwrap()
            .push(w.agent["layers"][1].clone())
    });
    s.add(
        "6.prev",
        "a layer moved onto another grant of the same holder",
        "grant",
        moved,
        wrong,
    );
    // As a layer signed with a `prev` that is not its own.
    let on = |grant: &Value, prev: &str, l: Value, who: &[&Key]| {
        let list = sigs(&signed_bytes("layer", &layer_content(grant, prev, &l)), who);
        let l = edit(l, |l| l["sigs"] = list);
        edit(grant.clone(), |g| {
            g["layers"].as_array_mut().unwrap().push(l)
        })
    };
    s.add(
        "6.prev",
        "a second layer signed as a first",
        "grant",
        on(&w.erin, "", layer(2, p.agent.public(), 1), &[&p.erin]),
        wrong,
    );
    s.add(
        "6.prev",
        "a first layer signed as if one came before",
        "grant",
        on(
            &head(),
            &"00".repeat(32),
            layer(1, p.erin.public(), 2),
            &w.org(),
        ),
        wrong,
    );
    s.add(
        "6.never-sent",
        "a layer that sends its prev",
        "grant",
        w.first(|l| l["prev"] = "".into()),
        malformed,
    );

    let tall = |n: usize| {
        let mut grant = head();
        let mut signer: Vec<Key> = w.org().map(Key::clone).to_vec();
        for i in 0..n {
            let holder = key(Alg::ALL[i % 3], &format!("floor {i}"));
            let l = layer(i as u8 + 1, holder.public(), 15_u8.saturating_sub(i as u8));
            grant = stack(&grant, &l, &signer.iter().collect::<Vec<_>>());
            signer = vec![holder];
        }
        grant
    };
    s.add("6.layers", "16 layers", "grant", tall(16), ok);
    s.add("6.layers", "17 layers", "grant", tall(17), malformed);
    s.add("6.layers", "no layers", "grant", head(), malformed);

    s.add(
        "6.first",
        "a first layer signed by a stranger",
        "grant",
        stack(&head(), &layer(1, p.erin.public(), 2), &[&p.stranger]),
        wrong,
    );
    s.add(
        "6.first",
        "a first layer signed by its own holder",
        "grant",
        stack(&head(), &layer(1, p.erin.public(), 2), &[&p.erin]),
        wrong,
    );
    let up = |who: &[&Key]| stack(&w.erin, &layer(2, p.agent.public(), 1), who);
    s.add(
        "6.next",
        "a second layer signed by the organization",
        "grant",
        up(&w.org()),
        wrong,
    );
    s.add(
        "6.next",
        "a second layer signed by its own holder",
        "grant",
        up(&[&p.agent]),
        wrong,
    );
    let third = |who: &Key| stack(&w.agent, &layer(3, p.tool.public(), 0), &[who]);
    s.add("6.next", "three layers", "grant", third(&p.agent), ok);
    s.add(
        "6.next",
        "a third layer signed by the first's holder",
        "grant",
        third(&p.erin),
        wrong,
    );

    let times = |from: u64, until: u64| {
        move |l: &mut Value| {
            l["from"] = from.into();
            l["until"] = until.into();
        }
    };
    // Both are in reach of the clock, so nothing else is wrong with them.
    s.add(
        "6.after",
        "a layer that ends as it starts",
        "grant",
        w.first(times(NOW + 30, NOW + 30)),
        malformed,
    );
    s.add(
        "6.after",
        "a layer that ends before it starts",
        "grant",
        w.first(times(NOW + 30, NOW + 10)),
        malformed,
    );
    s.add(
        "6.after",
        "an action that ends before it starts",
        "action",
        w.pay(times(NOW + 30, NOW + 10)),
        malformed,
    );

    s.add(
        "6.now",
        "a second layer that has ended",
        "grant",
        w.second(times(FROM, NOW - 1)),
        "expired",
    );
    let ended = stack(
        &w.first(times(FROM, NOW - 1)),
        &layer(2, p.agent.public(), 1),
        &[&p.erin],
    );
    s.add(
        "6.now",
        "a first layer that has ended, under one that has not",
        "grant",
        ended,
        "expired",
    );
    s.add(
        "6.now",
        "a second layer that has not started",
        "grant",
        w.second(times(NOW + 3_600, UNTIL)),
        "not_yet",
    );
    s.add(
        "6.longer",
        "a second layer that ends after the first",
        "grant",
        w.second(times(FROM, UNTIL + 9_999_999)),
        ok,
    );
    s.add(
        "10.ahead",
        "a layer that starts in 60 seconds",
        "grant",
        w.first(times(NOW + 60, UNTIL)),
        ok,
    );
    s.add(
        "10.ahead",
        "a layer that starts in 61 seconds",
        "grant",
        w.first(times(NOW + 61, UNTIL)),
        "not_yet",
    );
    s.add(
        "10.until",
        "a layer in its last second",
        "grant",
        w.first(times(FROM, NOW + 1)),
        ok,
    );
    s.add(
        "10.until",
        "a layer that ends now",
        "grant",
        w.first(times(FROM, NOW)),
        "expired",
    );

    s.add(
        "6.pass-range",
        "15 more layers",
        "grant",
        w.first(|l| l["pass"] = 15.into()),
        ok,
    );
    s.add(
        "6.pass-range",
        "16 more layers",
        "grant",
        w.first(|l| l["pass"] = 16.into()),
        malformed,
    );
    s.add(
        "6.pass-range",
        "fewer than no more layers",
        "grant",
        w.first(|l| l["pass"] = (-1).into()),
        malformed,
    );
    let no = "not_allowed_to_pass";
    s.add(
        "6.pass",
        "a second layer that passes on as much as the first",
        "grant",
        w.second(|l| l["pass"] = 2.into()),
        no,
    );
    s.add(
        "6.pass",
        "a second layer that passes on more",
        "grant",
        w.second(|l| l["pass"] = 3.into()),
        no,
    );
    let last = w.first(|l| l["pass"] = 0.into());
    s.add(
        "6.pass",
        "a layer on one that may not be passed on",
        "grant",
        stack(&last, &layer(2, p.agent.public(), 0), &[&p.erin]),
        no,
    );

    s.add(
        "6.proof",
        "a proof nobody knows",
        "grant",
        w.first(|l| l["proof"] = "show".into()),
        "wrong_proof",
    );
    let one = group(1, &[&p.carried[0]]);
    s.add(
        "6.carry-one",
        "a group that carries its key",
        "grant",
        w.first(|l| {
            l["holder"] = one;
            l["proof"] = "carry".into();
        }),
        "wrong_proof",
    );
    s.add(
        "6.carry-then",
        "a layer that signs, on one that is carried",
        "grant",
        stack(
            &w.carried[0],
            &layer(2, p.agent.public(), 0),
            &[&p.carried[0]],
        ),
        "wrong_proof",
    );
    s.add(
        "6.carry-then",
        "a layer that is carried, on one that signs",
        "grant",
        stack(
            &w.erin,
            &carry(layer(2, p.carried[1].public(), 0)),
            &[&p.erin],
        ),
        ok,
    );

    let other = |field: &str, name: &str| {
        let head = edit(head(), |g| g[field] = name.into());
        stack(&head, &layer(1, p.erin.public(), 2), &w.org())
    };
    s.add(
        "6.app",
        "a grant for another app, renamed",
        "grant",
        edit(other("app", "other"), |g| g["app"] = "demo".into()),
        wrong,
    );
    s.add(
        "5.bytes",
        "a grant of another organization with the same keys, renamed",
        "grant",
        edit(other("org", "other"), |g| g["org"] = "acme".into()),
        wrong,
    );
    s.add(
        "10.app",
        "a grant for another app",
        "grant",
        other("app", "other"),
        "wrong_app",
    );
    s.add(
        "10.org",
        "a grant of another organization with the same keys",
        "grant",
        other("org", "other"),
        "wrong_org",
    );
    let two = edit(head(), |g| g["v"] = 2.into());
    s.add(
        "10.version",
        "a grant of version 2",
        "grant",
        stack(&two, &layer(1, p.erin.public(), 2), &w.org()),
        "wrong_version",
    );

    s.add(
        "9.holds",
        "terms that are a list",
        "grant",
        w.first(|l| l["terms"] = json!([])),
        malformed,
    );
    let unknown = "unknown_term";
    s.add(
        "9.unknown",
        "no terms at all",
        "grant",
        w.first(|l| l["terms"] = json!({})),
        ok,
    );
    s.add(
        "9.unknown",
        "a term nobody knows",
        "grant",
        w.first(|l| l["terms"]["euros"] = 5.into()),
        unknown,
    );
    s.add(
        "9.unknown",
        "a term nobody knows in the second layer",
        "grant",
        w.second(|l| l["terms"]["euros"] = 5.into()),
        unknown,
    );
    s.add(
        "9.unknown",
        "a term in capitals",
        "grant",
        w.first(|l| l["terms"]["Sats"] = 5.into()),
        unknown,
    );
    s.add(
        "9.written",
        "a term written another way",
        "grant",
        w.first(|l| l["terms"]["sats"] = "500000".into()),
        unknown,
    );
    s.add(
        "9.written",
        "a term below zero",
        "grant",
        w.first(|l| l["terms"]["sats"] = (-1).into()),
        unknown,
    );
    s.add(
        "9.written",
        "a term that is a list with something else in it",
        "grant",
        w.first(|l| l["terms"]["servers"] = json!(["node-1", 2])),
        unknown,
    );
}

fn actions(s: &mut Samples, w: &World) {
    s.file("actions");
    let p = &w.p;
    let (ok, malformed, wrong) = ("ok", "malformed", "bad_signature");
    let by = |action: Value, grant: &Value, k: &Key| send(&signed("action", &action, &[k]), grant);
    s.add(
        "7.holder",
        "a payment by the first layer's holder",
        "action",
        w.pay(|_| {}),
        ok,
    );
    s.add(
        "7.holder",
        "a payment by the second layer's holder",
        "action",
        by(pay(&w.agent, 0xa1), &w.agent, &p.agent),
        ok,
    );
    s.add(
        "7.holder",
        "an action signed by the holder of a lower layer",
        "action",
        by(pay(&w.agent, 0xa1), &w.agent, &p.erin),
        wrong,
    );
    s.add(
        "7.holder",
        "an action signed by the organization",
        "action",
        send(&signed("action", &pay(&w.erin, 0xa1), &w.org()), &w.erin),
        wrong,
    );

    let grant = &w.carried[0];
    s.add(
        "7.proof",
        "an action under a grant whose key is carried",
        "action",
        by(pay(grant, 0xa1), grant, &p.carried[0]),
        "wrong_proof",
    );
    s.add(
        "7.travels",
        "an action sent by itself",
        "action",
        &w.pay(|_| {})["action"],
        malformed,
    );
    let another = stack(&head(), &layer(9, p.erin.public(), 2), &w.org());
    s.add(
        "7.grant",
        "an action signed under another grant of the same holder",
        "action",
        by(pay(&another, 0xa1), &w.erin, &p.erin),
        wrong,
    );
    let own = stack(&w.erin, &layer(2, p.erin.public(), 1), &[&p.erin]);
    s.add(
        "7.grant",
        "an action that names a lower layer",
        "action",
        by(pay(&w.erin, 0xa1), &own, &p.erin),
        wrong,
    );

    s.add(
        "7.at",
        "an action for another place",
        "action",
        w.pay(|a| a["at"] = "node-2".into()),
        "wrong_place",
    );
    s.with(
        "7.at",
        "an action for a group this verifier is not in",
        "action",
        given("names", json!(["node-1"])),
        w.pay(|a| a["at"] = "fleet".into()),
        "wrong_place",
    );
    s.add(
        "7.at-group",
        "an action for the whole group",
        "action",
        w.pay(|a| a["at"] = "fleet".into()),
        ok,
    );
    s.add(
        "7.type",
        "a type nobody knows",
        "action",
        w.pay(|a| a["type"] = "refund".into()),
        "unknown_type",
    );
    s.add(
        "7.body",
        "a body changed after it was signed",
        "action",
        edit(w.pay(|_| {}), |m| {
            m["action"]["body"]["sats"] = 1_001.into()
        }),
        wrong,
    );
    s.add(
        "7.body",
        "a body that is not an object",
        "action",
        w.pay(|a| a["body"] = json!([1])),
        malformed,
    );
    s.add(
        "10.version",
        "an action of version 2",
        "action",
        w.pay(|a| a["v"] = 2.into()),
        "wrong_version",
    );

    let times = |from: u64, until: u64| {
        move |a: &mut Value| {
            a["from"] = from.into();
            a["until"] = until.into();
        }
    };
    s.add(
        "7.id",
        "an action's id of 15 bytes",
        "action",
        w.pay(|a| a["id"] = "a1".repeat(15).into()),
        malformed,
    );
    let short = w.pay(|a| a["grant"] = a["grant"].as_str().unwrap()[..62].into());
    s.add(
        "7.grant",
        "an action that names its grant one byte short",
        "action",
        short,
        malformed,
    );
    let day = crate::common::PAY_LASTS;
    let year = crate::common::PUBLISH_LASTS;
    let publish = |from, until| {
        move |a: &mut Value| {
            times(from, until)(a);
            a["type"] = "publish".into();
            a["body"] = json!({ "name": "watch", "version": 3 });
        }
    };
    s.add(
        "7.lasts",
        "a payment as long as it may last",
        "action",
        w.pay(times(FROM, FROM + day)),
        ok,
    );
    s.add(
        "7.lasts",
        "a payment that lasts a second too long",
        "action",
        w.pay(times(FROM, FROM + day + 1)),
        "lasts_too_long",
    );
    s.add(
        "7.lasts",
        "something that stands, as long as it may",
        "action",
        w.pay(publish(FROM, FROM + year)),
        ok,
    );
    s.add(
        "7.lasts",
        "something that stands a second too long",
        "action",
        w.pay(publish(FROM, FROM + year + 1)),
        "lasts_too_long",
    );
    s.add(
        "10.ahead",
        "an action that starts in 60 seconds",
        "action",
        w.pay(times(NOW + 60, NOW + 600)),
        ok,
    );
    s.add(
        "10.ahead",
        "an action that starts in 61 seconds",
        "action",
        w.pay(times(NOW + 61, NOW + 600)),
        "not_yet",
    );
    s.add(
        "10.until",
        "an action in its last second",
        "action",
        w.pay(times(FROM, NOW + 1)),
        ok,
    );
    s.add(
        "10.until",
        "an action that ends now",
        "action",
        w.pay(times(FROM, NOW)),
        "expired",
    );
    // Nothing is recorded for these, so nothing looks at the time once more.
    s.add(
        "10.ahead",
        "something that stands and starts in 61 seconds",
        "action",
        w.pay(publish(NOW + 61, NOW + 600)),
        "not_yet",
    );
    s.add(
        "10.until",
        "something that stands and ends now, under a grant that does not",
        "action",
        w.pay(publish(FROM, NOW)),
        "expired",
    );

    let used = |org: &str, app: &str| {
        given(
            "used",
            json!([{ "org": org, "app": app, "id": nonce(0xa1) }]),
        )
    };
    s.with(
        "7.once",
        "a payment that was made before",
        "action",
        used("acme", "demo"),
        w.pay(|_| {}),
        "already_used",
    );
    s.with(
        "7.under",
        "an id another app used",
        "action",
        used("acme", "other"),
        w.pay(|_| {}),
        ok,
    );
    s.with(
        "7.under",
        "an id another organization used",
        "action",
        used("other", "demo"),
        w.pay(|_| {}),
        ok,
    );
    s.with(
        "7.field",
        "a payment another person made before, under a grant of their own",
        "action",
        used("acme", "demo"),
        by(pay(&w.agent, 0xa1), &w.agent, &p.agent),
        "already_used",
    );
    let stands = w.pay(publish(FROM, FROM + year));
    s.with(
        "7.standing",
        "something that stands, checked again",
        "action",
        used("acme", "demo"),
        &stands,
        ok,
    );
    s.with(
        "7.ends",
        "something that stands, after its grant has ended",
        "action",
        given("now", UNTIL),
        &stands,
        "expired",
    );

    let team = stack(&head(), &layer(1, p.team(), 0), &w.org());
    s.add(
        "7.too-few",
        "a payment that one of two has signed",
        "action",
        by(pay(&team, 0xa1), &team, &p.bob),
        "not_enough",
    );

    // 9. Each layer by itself, against 1000 sats on node-1.
    let layers = |first: Value, second: Value| {
        let grant = stack(
            &w.first(|l| l["terms"] = first),
            &edit(layer(2, p.agent.public(), 1), |l| l["terms"] = second),
            &[&p.erin],
        );
        by(pay(&grant, 0xa1), &grant, &p.agent)
    };
    let no = "app_says_no";
    let (less, more) = (json!({ "sats": 999 }), json!({ "sats": 1_000_000 }));
    s.add(
        "9.every",
        "exactly what a layer allows",
        "action",
        layers(json!({ "sats": 1_000 }), more.clone()),
        ok,
    );
    s.add(
        "9.every",
        "a second layer that allows more than the first",
        "action",
        layers(less.clone(), more.clone()),
        no,
    );
    s.add(
        "9.every",
        "a second layer that allows less than the first",
        "action",
        layers(more.clone(), less),
        no,
    );
    s.add(
        "9.every",
        "a second layer that says nothing of a limit in the first",
        "action",
        layers(json!({ "sats": 999 }), json!({})),
        no,
    );
    let servers = |a: Value, b: Value| layers(json!({ "servers": a }), json!({ "servers": b }));
    s.add(
        "9.every",
        "a list in both layers with this server in both",
        "action",
        servers(json!(["node-1", "node-2"]), json!(["node-1"])),
        ok,
    );
    s.add(
        "9.every",
        "a list in both layers with this server in the second only",
        "action",
        servers(json!(["node-2"]), json!(["node-1"])),
        no,
    );
    s.add(
        "9.every",
        "a list in both layers with this server in the first only",
        "action",
        servers(json!(["node-1"]), json!(["node-2"])),
        no,
    );
}

fn tokens(s: &mut Samples, w: &World) {
    s.file("tokens");
    let p = &w.p;
    let (ok, malformed, wrong) = ("ok", "malformed", "bad_signature");
    for (grant, k) in w.carried.iter().zip(&p.carried) {
        let name = format!("a token with a key of kind {}", k.alg.as_str());
        s.add(
            "8.secret",
            &name,
            "token",
            token(grant, &k.secret_hex()),
            ok,
        );
    }
    let (grant, k) = (&w.carried[0], &p.carried[0]);
    let good = token(grant, &k.secret_hex());
    let inside = text(&json!({ "grant": grant, "secret": k.secret_hex() }));
    let on = |g: &Value, by: &Key| stack(g, &carry(layer(2, p.carried[1].public(), 0)), &[by]);
    let passed = on(grant, k);
    s.add(
        "8.adds",
        "a token passed on with a smaller layer",
        "token",
        token(&passed, &p.carried[1].secret_hex()),
        ok,
    );
    s.add(
        "8.adds",
        "a token under a layer that signs",
        "token",
        token(&on(&w.erin, &p.erin), &p.carried[1].secret_hex()),
        ok,
    );

    let last = stack(&head(), &carry(layer(1, k.public(), 0)), &w.org());
    s.add(
        "8.adds",
        "a token passed on that may not be",
        "token",
        token(&on(&last, k), &p.carried[1].secret_hex()),
        "not_allowed_to_pass",
    );
    s.add(
        "8.prefix",
        "a token without its prefix",
        "token",
        &good[6..],
        malformed,
    );
    s.add(
        "8.prefix",
        "a token of another version",
        "token",
        good.replacen("bklv1_", "bklv2_", 1),
        malformed,
    );
    s.add(
        "8.prefix",
        "a prefix in capitals",
        "token",
        good.replacen("bklv1_", "BKLV1_", 1),
        malformed,
    );
    s.add(
        "8.proof",
        "a token under a grant whose holder signs",
        "token",
        token(&w.erin, &p.erin.secret_hex()),
        "wrong_proof",
    );
    s.add(
        "8.secret",
        "a stranger's secret",
        "token",
        token(grant, &p.stranger.secret_hex()),
        wrong,
    );
    s.add(
        "8.secret",
        "the secret of a lower layer",
        "token",
        token(&passed, &k.secret_hex()),
        wrong,
    );
    s.add(
        "8.form",
        "a secret in capitals",
        "token",
        token(grant, &k.secret_hex().to_uppercase()),
        malformed,
    );
    s.add(
        "8.form",
        "a secret one byte short",
        "token",
        token(grant, &k.secret_hex()[..62]),
        malformed,
    );
    s.add(
        "8.form",
        "an ed25519 secret with its public key behind it",
        "token",
        token(grant, &format!("{}{}", k.secret_hex(), k.hex())),
        malformed,
    );
    for alg in [Alg::P256, Alg::Secp256k1] {
        let (public, secret, past) = curves::small_scalar(alg);
        let g = stack(&head(), &carry(layer(1, public, 0)), &w.org());
        let kind = alg.as_str();
        s.add(
            "8.form",
            &format!("a small {kind} secret"),
            "token",
            token(&g, &secret),
            ok,
        );
        s.add(
            "8.form",
            &format!("the same {kind} secret with the group order added"),
            "token",
            token(&g, &past),
            malformed,
        );
    }

    // Terms of three lengths, so that the text ends in every way there is.
    let ends = |who: &str| {
        let l = edit(carry(layer(1, k.public(), 0)), |l| {
            l["terms"] = json!({ "who": who })
        });
        token(&stack(&head(), &l, &w.org()), &k.secret_hex())
    };
    let all: Vec<String> = ["~~~~~", "~~~~~~", "~~~~~~~"].map(ends).to_vec();
    let left = |n: usize| {
        all.iter()
            .find(|t| (t.len() - 6) % 4 == n)
            .expect("each of three")
    };
    s.add(
        "8.padding",
        "a token that needs two more characters, without them",
        "token",
        left(2).as_str(),
        ok,
    );
    s.add(
        "8.padding",
        "a token that needs one more character, without it",
        "token",
        left(3).as_str(),
        ok,
    );
    s.add(
        "8.padding",
        "a token with ==",
        "token",
        format!("{}==", left(2)),
        malformed,
    );
    s.add(
        "8.padding",
        "a token with =",
        "token",
        format!("{}=", left(3)),
        malformed,
    );
    for n in [2, 3] {
        s.add(
            "8.spelling",
            &format!("a token with something in the bits that say nothing, {n} characters over"),
            "token",
            next_letter(left(n)),
            malformed,
        );
    }
    let dashed = all
        .iter()
        .find(|t| t[6..].contains('-'))
        .expect("one with a dash");
    s.add(
        "8.spelling",
        "a token in the letters of plain base64",
        "token",
        format!("bklv1_{}", dashed[6..].replace('-', "+").replace('_', "/")),
        malformed,
    );
    s.add(
        "8.spelling",
        "a token with a line end",
        "token",
        format!("{good}\n"),
        malformed,
    );
    s.add(
        "8.spelling",
        "a token with a space before it",
        "token",
        format!(" {good}"),
        malformed,
    );
    s.add(
        "8.spelling",
        "a token whose JSON has a space",
        "token",
        token_text(&inside.replacen(":", ": ", 1)),
        malformed,
    );

    // A carried key that is also something else: whoever sees the token has it.
    let twice = "wrong_proof";
    let under = |holder: Value, who: &Key| {
        let grant = stack(&head(), &layer(1, holder, 1), &w.org());
        token(
            &stack(&grant, &carry(layer(2, k.public(), 0)), &[who]),
            &k.secret_hex(),
        )
    };
    s.add(
        "8.made-for",
        "a carried key that holds the layer below too",
        "token",
        under(k.public(), k),
        twice,
    );
    s.add(
        "8.made-for",
        "a carried key in the group that holds the layer below",
        "token",
        under(group(1, &[&p.erin, k]), &p.erin),
        twice,
    );
    let again = carry(layer(2, k.public(), 0));
    s.add(
        "8.made-for",
        "a carried key carried twice",
        "token",
        token(&stack(&w.carried[0], &again, &[k]), &k.secret_hex()),
        twice,
    );
    for (name, ours) in [
        ("a carried key that signs for the organization", &p.bob),
        (
            "a carried key that changes the organization's keys",
            &p.offline[0],
        ),
    ] {
        let grant = stack(&head(), &carry(layer(1, ours.public(), 0)), &w.org());
        s.add(
            "8.made-for",
            name,
            "token",
            token(&grant, &ours.secret_hex()),
            twice,
        );
    }
    s.add(
        "8.off",
        "a token with its last layer taken off",
        "token",
        token(grant, &p.carried[1].secret_hex()),
        wrong,
    );
    s.add(
        "8.decides",
        "a token where an action is asked for",
        "action",
        good.as_str(),
        malformed,
    );
    s.add(
        "8.decides",
        "an action where a token is asked for",
        "token",
        w.pay(|_| {}),
        malformed,
    );
    let cut = edit(grant.clone(), |g| {
        g["layers"][0]["terms"]["sats"] = 600_000.into()
    });
    s.add(
        "6.first",
        "a token whose terms were changed",
        "token",
        token(&cut, &k.secret_hex()),
        wrong,
    );
    s.with(
        "6.now",
        "a token that has ended",
        "token",
        given("now", UNTIL),
        good.as_str(),
        "expired",
    );
    s.with(
        "9.every",
        "a token asked for more than it allows",
        "token",
        given("asks", 500_001),
        good.as_str(),
        "app_says_no",
    );
    s.with(
        "9.every",
        "a token asked for all it allows",
        "token",
        given("asks", 500_000),
        good.as_str(),
        ok,
    );
    s.with(
        "10.revoked",
        "a token whose layer is revoked",
        "token",
        gone(&[top(grant)]),
        good.as_str(),
        "revoked",
    );
}

/// The last letter with the lowest of its unused bits set.
fn next_letter(token: &str) -> String {
    const LETTERS: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let (rest, last) = token.split_at(token.len() - 1);
    let at = LETTERS.find(last).unwrap();
    assert_eq!(at % 2, 0);
    format!("{rest}{}", &LETTERS[at + 1..at + 2])
}

fn heard(seq: u64, from: u64, ids: &[(String, u64)]) -> Given {
    let ids: Vec<_> = ids
        .iter()
        .map(|(id, until)| json!({ "id": id, "until": until }))
        .collect();
    given("revoked", json!({ "seq": seq, "from": from, "ids": ids }))
}

fn gone(ids: &[String]) -> Given {
    heard(
        0,
        0,
        &ids.iter().map(|id| (id.clone(), UNTIL)).collect::<Vec<_>>(),
    )
}

fn organization(s: &mut Samples, w: &World) {
    s.file("organization");
    let p = &w.p;
    let (ok, malformed, wrong) = ("ok", "malformed", "bad_signature");
    let next =
        |change: &dyn Fn(&mut Value)| signed("root", &edit(w.next(), change), &w.all_three());
    let by = |who: &[&Key]| signed("root", &w.next(), who);
    s.add(
        "11.three",
        "a change of keys signed by all three signers",
        "root",
        by(&w.all_three()),
        ok,
    );
    let same = edit(w.next(), |r| {
        r["changes"] = p.trust()["changes"].clone();
        r["grants"] = group(1, &[&p.offline[0], &p.erin]);
    });
    s.add(
        "11.three",
        "one signature that counts for more than one signer",
        "root",
        signed("root", &same, &[&p.offline[0], &p.offline[1]]),
        ok,
    );
    let [grants, changes, old_1, old_2] = w.all_three();
    let few = "not_enough";
    s.add(
        "11.three",
        "a change without the old changes keys",
        "root",
        by(&[grants, changes]),
        few,
    );
    s.add(
        "11.three",
        "a change with one of two old changes keys",
        "root",
        by(&[grants, changes, old_1]),
        few,
    );
    s.add(
        "11.three",
        "a change without the new grants keys",
        "root",
        by(&[changes, old_1, old_2]),
        few,
    );
    s.add(
        "11.three",
        "a change without the new changes key",
        "root",
        by(&[grants, old_1, old_2]),
        few,
    );
    s.add(
        "11.any",
        "a stranger's signature on a change beside all three",
        "root",
        by(&[grants, changes, old_1, old_2, &p.stranger]),
        wrong,
    );
    let spoiled = edit(by(&w.all_three()), |r| {
        let other = p.laptop.entry(b"something else");
        let list = r["sigs"].as_array_mut().unwrap();
        list.push(other);
        list.sort_by_key(|e| e["by"].as_str().unwrap().to_string());
    });
    s.add(
        "4.beside",
        "a bad signature on a change beside all three",
        "root",
        spoiled,
        wrong,
    );
    s.add(
        "11.changes",
        "a change signed by the old grants keys as well",
        "root",
        by(&[grants, changes, old_1, old_2, &p.bob]),
        wrong,
    );
    s.add(
        "11.changes",
        "a layer signed by the changes keys",
        "grant",
        stack(&head(), &layer(1, p.erin.public(), 2), &[old_1, old_2]),
        wrong,
    );
    s.add(
        "11.grants",
        "a layer signed by the grants keys and a changes key",
        "grant",
        stack(
            &head(),
            &layer(1, p.erin.public(), 2),
            &[&p.bob, &p.carol, old_1],
        ),
        wrong,
    );

    s.add(
        "11.seq",
        "a change that skips one",
        "root",
        next(&|r| r["seq"] = 3.into()),
        wrong,
    );
    s.add(
        "11.seq",
        "a seq of 0",
        "revoked",
        w.list(|l| l["seq"] = 0.into()),
        malformed,
    );
    // What the verifier holds after that change.
    let second = w.next();
    let held = given("trust", second.clone());
    let again = edit(second.clone(), |r| {
        r["prev"] = id_of("root", &second).into()
    });
    s.with(
        "11.seq",
        "a change with the seq the verifier has",
        "root",
        held.clone(),
        signed("root", &again, &[&p.erin, &p.tool]),
        wrong,
    );
    let third = edit(again, |r| r["seq"] = 3.into());
    s.with(
        "11.seq",
        "the change after that one",
        "root",
        held.clone(),
        signed("root", &third, &[&p.erin, &p.tool]),
        ok,
    );
    s.add(
        "11.prev",
        "a change that follows another record",
        "root",
        next(&|r| r["prev"] = "00".repeat(32).into()),
        wrong,
    );
    let twin = edit(p.trust(), |t| t["grants"] = p.bob.public());
    s.with(
        "11.prev",
        "a change made for a verifier with another first record",
        "root",
        given("trust", twin),
        by(&w.all_three()),
        wrong,
    );
    let trust = |seq: u64, prev: &str| {
        given(
            "trust",
            edit(p.trust(), |t| {
                t["seq"] = seq.into();
                t["prev"] = prev.into();
            }),
        )
    };
    s.with(
        "11.first",
        "a first record that names one before it",
        "grant",
        trust(1, &"00".repeat(32)),
        &w.erin,
        malformed,
    );
    s.with(
        "11.first",
        "a second record that names none before it",
        "grant",
        trust(2, ""),
        &w.erin,
        malformed,
    );
    s.add(
        "10.org",
        "a change for another organization with the same keys",
        "root",
        next(&|r| r["org"] = "other".into()),
        "wrong_org",
    );
    s.add(
        "10.version",
        "a trust record of version 2",
        "root",
        next(&|r| r["v"] = 2.into()),
        "wrong_version",
    );

    s.with(
        "11.stop",
        "a grant signed by the keys before the change",
        "grant",
        held.clone(),
        &w.erin,
        wrong,
    );
    s.with(
        "11.stop",
        "a grant signed again after the change",
        "grant",
        held,
        stack(&head(), &layer(1, p.erin.public(), 2), &[&p.laptop]),
        ok,
    );
    let stricter = edit(p.trust(), |t| t["grants"]["need"] = 3.into());
    s.with(
        "11.stop",
        "a grant by two, now that three are needed",
        "grant",
        given("trust", stricter),
        &w.erin,
        few,
    );
}

fn revoking(s: &mut Samples, w: &World) {
    s.file("revoking");
    let p = &w.p;
    let (ok, malformed, wrong) = ("ok", "malformed", "bad_signature");
    let three = stack(&w.agent, &layer(3, p.tool.public(), 0), &[&p.agent]);
    let ids = [top(&w.erin), top(&w.agent), top(&three)];
    let pay = |g: &Value, k: &Key| send(&signed("action", &pay(g, 0xa1), &[k]), g);
    let by_tool = pay(&three, &p.tool);

    s.add(
        "10.revoked",
        "a payment under three layers",
        "action",
        &by_tool,
        ok,
    );
    s.with(
        "10.revoked",
        "its last layer revoked",
        "action",
        gone(&ids[2..]),
        &by_tool,
        "revoked",
    );
    s.with(
        "11.above",
        "a layer under it revoked",
        "action",
        gone(&ids[1..2]),
        &by_tool,
        "revoked",
    );
    s.with(
        "11.above",
        "the first layer revoked",
        "action",
        gone(&ids[..1]),
        &by_tool,
        "revoked",
    );
    s.with(
        "10.revoked",
        "a layer revoked above the one that is used",
        "action",
        gone(&ids[1..2]),
        pay(&w.erin, &p.erin),
        ok,
    );

    let second = |who: &[&Key]| w.revoke(&three, &ids[1], who);
    s.add(
        "11.org",
        "a layer taken back by the organization",
        "revoke",
        second(&w.org()),
        ok,
    );
    s.add(
        "11.below",
        "a layer taken back by whoever passed it on",
        "revoke",
        second(&[&p.erin]),
        ok,
    );
    s.add(
        "11.own",
        "a layer given up by its holder",
        "revoke",
        second(&[&p.agent]),
        ok,
    );
    let alice = stack(
        &head(),
        &layer(1, group(1, &[&p.laptop, &p.phone]), 0),
        &w.org(),
    );
    s.add(
        "11.own",
        "a layer given up from the phone, the laptop lost",
        "revoke",
        w.revoke(&alice, &top(&alice), &[&p.phone]),
        ok,
    );
    s.add(
        "11.below",
        "a third layer taken back by the first's holder",
        "revoke",
        w.revoke(&three, &ids[2], &[&p.erin]),
        ok,
    );
    s.add(
        "11.beside",
        "a layer taken back with the grant cut off above it",
        "revoke",
        w.revoke(&w.agent, &ids[1], &[&p.erin]),
        ok,
    );
    s.with(
        "11.good",
        "a layer taken back after it ended",
        "revoke",
        given("now", UNTIL + 1),
        second(&[&p.erin]),
        ok,
    );
    let short = stack(
        &w.first(|l| l["until"] = (UNTIL - 5_000).into()),
        &layer(2, p.agent.public(), 1),
        &[&p.erin],
    );
    s.add(
        "11.keeps",
        "a layer that ends after the one under it",
        "revoke",
        w.revoke(&short, &top(&short), &[&p.erin]),
        ok,
    );

    s.add(
        "11.below",
        "a layer taken back by a holder above it",
        "revoke",
        second(&[&p.tool]),
        wrong,
    );
    s.add(
        "11.below",
        "a layer taken back by a stranger",
        "revoke",
        second(&[&p.stranger]),
        wrong,
    );
    s.add(
        "11.org",
        "a layer taken back by one of the organization's two",
        "revoke",
        second(&[&p.bob]),
        "not_enough",
    );
    s.add(
        "11.org",
        "a layer taken back by the changes keys",
        "revoke",
        second(&[&p.offline[0], &p.offline[1]]),
        wrong,
    );
    s.add(
        "4.by",
        "a layer taken back by its holder and a stranger",
        "revoke",
        second(&[&p.agent, &p.stranger]),
        wrong,
    );
    let unsigned = stack(&w.erin, &layer(2, p.agent.public(), 1), &[&p.stranger]);
    s.add(
        "11.good",
        "a layer nobody granted, taken back by its holder",
        "revoke",
        w.revoke(&unsigned, &top(&unsigned), &[&p.agent]),
        wrong,
    );
    s.add(
        "11.beside",
        "a layer that is not in the grant beside it",
        "revoke",
        w.revoke(&w.erin, &ids[1], &[&p.erin]),
        malformed,
    );
    s.add(
        "11.beside",
        "a layer taken back without its grant",
        "revoke",
        without(&second(&[&p.erin]), "grant"),
        malformed,
    );
    let named = |field: &str, to: Value| {
        let r = edit(json!({ "v": 1, "org": "acme", "id": ids[1] }), |r| {
            r[field] = to
        });
        json!({ "grant": w.agent, "revoke": signed("revoke", &r, &[&p.erin]) })
    };
    s.add(
        "10.org",
        "a revocation for another organization",
        "revoke",
        named("org", "other".into()),
        "wrong_org",
    );
    s.add(
        "10.version",
        "a revocation of version 2",
        "revoke",
        named("v", 2.into()),
        "wrong_version",
    );
    s.add(
        "2.hex",
        "a revoked id in capitals",
        "revoke",
        named("id", ids[1].to_uppercase().into()),
        malformed,
    );
    let other = stack(
        &edit(head(), |g| g["app"] = "other".into()),
        &layer(1, p.erin.public(), 2),
        &w.org(),
    );
    s.add(
        "10.app",
        "a revocation with a grant for another app",
        "revoke",
        w.revoke(&other, &top(&other), &[&p.erin]),
        "wrong_app",
    );

    // Lists.
    let list = w.list(|_| {});
    let signed_by = |who: &[&Key]| signed("revoked", &w.plain_list(), who);
    s.add("11.by-grants", "a revoked list", "revoked", &list, ok);
    s.add(
        "11.by-grants",
        "a revoked list with nothing in it",
        "revoked",
        w.list(|l| l["ids"] = json!([])),
        ok,
    );
    s.add(
        "11.by-grants",
        "a revoked list signed by a stranger",
        "revoked",
        signed_by(&[&p.stranger]),
        wrong,
    );
    s.add(
        "11.by-grants",
        "a revoked list signed by the changes keys",
        "revoked",
        signed_by(&[&p.offline[0], &p.offline[1]]),
        wrong,
    );
    s.add(
        "11.by-grants",
        "a revoked list signed by one of two",
        "revoked",
        signed_by(&[&p.bob]),
        "not_enough",
    );
    s.add(
        "11.sorted",
        "a revoked list that is not sorted",
        "revoked",
        w.list(|l| l["ids"].as_array_mut().unwrap().reverse()),
        malformed,
    );
    s.add(
        "11.sorted",
        "a revoked list with an id twice",
        "revoked",
        w.list(|l| l["ids"][1] = l["ids"][0].clone()),
        malformed,
    );
    let before = |seq: u64| {
        heard(
            seq,
            NOW - 100,
            &[("33".repeat(32), UNTIL), ("22".repeat(32), UNTIL + 9)],
        )
    };
    s.with(
        "11.higher",
        "a list newer than the one before",
        "revoked",
        before(6),
        &list,
        ok,
    );
    s.with(
        "11.higher",
        "the same seq again",
        "revoked",
        before(7),
        &list,
        ok,
    );
    s.with(
        "11.higher",
        "a list older than the one before",
        "revoked",
        before(8),
        &list,
        "list_too_old",
    );
    s.add(
        "10.ahead",
        "a list from 60 seconds ahead",
        "revoked",
        w.list(|l| l["from"] = (NOW + 60).into()),
        ok,
    );
    s.add(
        "10.ahead",
        "a list from 61 seconds ahead",
        "revoked",
        w.list(|l| l["from"] = (NOW + 61).into()),
        "not_yet",
    );
    s.add(
        "10.org",
        "a list for another organization",
        "revoked",
        w.list(|l| l["org"] = "other".into()),
        "wrong_org",
    );
    s.add(
        "10.version",
        "a list of version 2",
        "revoked",
        w.list(|l| l["v"] = 2.into()),
        "wrong_version",
    );

    // An app that wants to hear from the organization every hour.
    let hour = |g: Given| g.and("list_age", 3_600);
    s.with(
        "11.age",
        "word of an hour ago",
        "action",
        hour(heard(7, NOW - 3_600, &[])),
        &by_tool,
        ok,
    );
    s.with(
        "11.age",
        "word of more than an hour ago",
        "action",
        hour(heard(7, NOW - 3_601, &[])),
        &by_tool,
        "list_too_old",
    );
    s.with(
        "11.age",
        "no word yet",
        "action",
        hour(heard(0, 0, &[])),
        &by_tool,
        "list_too_old",
    );
    s.with(
        "11.age",
        "a token, and word of more than an hour ago",
        "token",
        hour(heard(7, NOW - 3_601, &[])),
        token(&w.carried[0], &p.carried[0].secret_hex()),
        "list_too_old",
    );
}

/// By themselves, for they are long.
fn large(s: &mut Samples, w: &World) {
    s.file("large");
    let most = baklava::MAX_BYTES;
    let sized = |size: usize| {
        let note = |n: usize| {
            w.note(
                text(&"a".repeat(n).into()).as_bytes(),
                text(&"a".repeat(n).into()).as_bytes(),
            )
        };
        let sent = note(size - note(0).len());
        assert_eq!(sent.len(), size);
        sent
    };
    s.add("2.size", "a message of 64 KiB", "action", sized(most), "ok");
    s.add(
        "2.size",
        "a message of one byte more",
        "action",
        sized(most + 1),
        "malformed",
    );

    let list = |n: usize| {
        w.list(|l| {
            let one = |i: usize| json!({ "id": format!("{i:064x}"), "until": UNTIL });
            l["ids"] = (0..n).map(one).collect();
        })
    };
    let each = text(&list(2)).len() - text(&list(1)).len();
    let fits = 1 + (crate::common::LIST_BYTES - text(&list(1)).len()) / each;
    let (longest, longer) = (list(fits), list(fits + 1));
    assert!(text(&longest).len() > most);
    s.add(
        "11.larger",
        "a list past 64 KiB, as large as this app takes",
        "revoked",
        longest,
        "ok",
    );
    s.add(
        "11.larger",
        "a list larger than this app takes",
        "revoked",
        longer,
        "malformed",
    );
}
