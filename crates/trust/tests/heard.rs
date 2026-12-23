//! Taking permissions back: whose word counts, what is remembered, and that
//! nobody can use up the room of others.

mod common;

use baklava::{Grant, Hex, Layer, Proof, Revoke, RevokedList, SecretKey, Signed};
use common::{key, now, reader};
use serde_json::json;
use sr_trust::heard::MOST_ONE_BY_ONE;
use sr_trust::{APP, Heard};

fn layer(n: u32, holder: &SecretKey, pass: u8) -> Layer {
    let mut nonce = [0; 16];
    nonce[..4].copy_from_slice(&n.to_be_bytes());
    let terms = json!({ "who": "x", "servers": ["lsp"], "levels": ["look"] });
    Layer {
        nonce: Hex(nonce),
        from: 1,
        // Long over: that is no reason to forget one, or to take none.
        until: 2,
        holder: holder.public().into(),
        proof: Proof::Sign,
        pass,
        terms: terms.as_object().unwrap().clone(),
    }
}

fn first(n: u32, holder: &SecretKey, pass: u8) -> Grant {
    let mut grant = Grant::first(reader().org(), APP, layer(n, holder, pass)).unwrap();
    grant.add(key("org_a").sign(grant.message()));
    grant
}

fn on(under: &Grant, by: &SecretKey, n: u32, holder: &SecretKey, pass: u8) -> Grant {
    let mut grant = under.pass_on(layer(n, holder, pass)).unwrap();
    grant.add(by.sign(grant.message()));
    grant
}

/// `by` takes back the last layer of a grant.
fn take(heard: &mut Heard, grant: &Grant, by: &SecretKey) -> Result<bool, &'static str> {
    let org = reader().org().into();
    let id = grant.id();
    let mut revoke = Signed::new(Revoke { org, id }).unwrap();
    revoke.add(by.sign(revoke.message()));
    let bytes = grant.with_revoke(&revoke).unwrap();
    let taken = heard.one(&reader(), &id.to_string(), &bytes);
    taken.map_err(|e| e.code.as_str())
}

fn list(heard: &mut Heard, seq: u64, grants: &[&Grant]) -> Result<(), &'static str> {
    let mut list = Signed::new(RevokedList {
        org: reader().org().into(),
        seq,
        from: now(),
        ids: grants.iter().map(|g| (g.id(), g.last().until)).collect(),
    })
    .unwrap();
    list.add(key("org_a").sign(list.message()));
    let taken = heard.list(&reader(), &list.to_bytes().unwrap(), now());
    taken.map_err(|e| e.code.as_str())
}

fn gone(heard: &Heard, grant: &Grant) -> bool {
    let ids = &heard.revoked.ids;
    grant.layers().any(|(id, _)| ids.contains_key(&id))
}

#[test]
fn what_stands_on_a_layer_goes_with_it() {
    let (alice, agent, below) = (key("alice"), key("agent"), key("bob"));
    let a = first(1, &alice, 5);
    let b = on(&a, &alice, 2, &agent, 4);
    let c = on(&b, &agent, 3, &below, 3);
    let other = on(&a, &alice, 4, &below, 0);
    let heard = &mut Heard::new(reader().org());

    // Nobody above a layer takes it back.
    assert_eq!(take(heard, &b, &below), Err("bad_signature"));
    assert_eq!(take(heard, &a, &agent), Err("bad_signature"));
    assert_eq!(take(heard, &c, &agent), Ok(true));
    assert!(gone(heard, &c) && !gone(heard, &b));
    assert_eq!(take(heard, &c, &agent), Ok(false), "known");
    assert_eq!(take(heard, &b, &alice), Ok(true));
    // One is enough for both now, and the first can't come back alone.
    assert_eq!(heard.one_by_one.len(), 1);
    assert!(gone(heard, &c) && gone(heard, &b) && !gone(heard, &other));
    assert_eq!(
        take(heard, &c, &agent),
        Ok(false),
        "gone with the one under it"
    );
    assert_eq!(heard.revoked.ids.len(), 1);

    // The organization's list says so too, and later no more: it stays.
    list(heard, 1, &[&b]).unwrap();
    assert!(heard.one_by_one.is_empty() && gone(heard, &b));
    list(heard, 2, &[]).unwrap();
    assert!(gone(heard, &b) && gone(heard, &c));
    assert_eq!(list(heard, 1, &[&other]), Err("list_too_old"));
    assert!(!gone(heard, &other));
    // What the list names covers what stands on it, whenever that was heard.
    assert_eq!(take(heard, &other, &below), Ok(true));
    list(heard, 3, &[&a]).unwrap();
    assert!(heard.one_by_one.is_empty() && gone(heard, &other));
    assert_eq!(heard.revoked.ids.len(), 2);
}

#[test]
fn nobody_uses_up_the_room_of_others() {
    let (alice, agent, bob) = (key("alice"), key("agent"), key("bob"));
    let heard = &mut Heard::new(reader().org());
    let a = first(1, &alice, 5);
    let hacked = on(&a, &alice, 2, &agent, 4);
    let another = on(&a, &alice, 3, &bob, 0);
    // The agent hands on to itself and takes it back, over and over. That uses
    // up half of what there is, and Bob beside it has the other half.
    let half = MOST_ONE_BY_ONE / 2;
    for n in 0..half as u32 {
        let more = on(&hacked, &agent, 100 + n, &agent, 0);
        assert_eq!(take(heard, &more, &agent), Ok(true));
    }
    let more = on(&hacked, &agent, 99, &agent, 0);
    assert_eq!(take(heard, &more, &agent), Err("too_many"));
    assert_eq!(heard.one_by_one.len(), half);
    assert_eq!(take(heard, &another, &bob), Ok(true));
    // Were there more like it, Alice would have none left until she takes back
    // one of those that used it up. Under a first layer of his own, Bob has.
    let third = on(&a, &alice, 6, &bob, 1);
    for n in 0..half as u32 - 1 {
        let more = on(&third, &bob, 100 + n, &agent, 0);
        assert_eq!(take(heard, &more, &bob), Ok(true));
    }
    let last = on(&a, &alice, 7, &bob, 0);
    assert_eq!(take(heard, &last, &alice), Err("too_many"));
    let b = first(4, &bob, 1);
    assert_eq!(take(heard, &on(&b, &bob, 5, &agent, 0), &bob), Ok(true));
    assert_eq!(take(heard, &third, &alice), Ok(true));
    assert_eq!(take(heard, &last, &alice), Ok(true));
    assert_eq!(take(heard, &hacked, &alice), Ok(true));
    assert_eq!(heard.one_by_one.len(), 5);
    assert!(gone(heard, &more) && gone(heard, &another));
    // From then on the agent can add nothing at all.
    assert_eq!(take(heard, &more, &agent), Ok(false));
    assert_eq!(heard.one_by_one.len(), 5);
    // The organization always has room.
    list(heard, 1, &[&a]).unwrap();
    assert_eq!(heard.one_by_one.len(), 1);
}
