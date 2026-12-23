//! The signed list of who may use the tunnel, and starting over.

mod common;

use std::fs;

use baklava::{Alg, Trust};
use common::{Rig, new_key, until};
use serde_json::{Value, json};
use sr_trust::Kind;

const PROGRAM: &str = env!("CARGO_BIN_EXE_strut-run");
const ANA: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=";
const BEN: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI=";

fn rig(name: &str) -> Rig {
    let rig = Rig::new(name);
    let path = rig.dir.join("config.json");
    let mut config: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    config["macs_file"] = json!(rig.dir.join("macs"));
    fs::write(path, config.to_string()).unwrap();
    rig
}

fn list(version: u64, macs: &[(&str, &str, u64)]) -> Value {
    let macs = macs.iter();
    let macs = macs.map(|(name, key, host)| json!({ "name": name, "key": key, "host": host }));
    json!({ "version": version, "macs": macs.collect::<Vec<_>>() })
}

fn told(rig: &Rig, what: &str) {
    let file = rig.dir.join("macs");
    until("list for the door", || {
        (fs::read_to_string(&file).ok()? == what).then_some(())
    });
}

fn refusals(rig: &Rig, n: usize) -> Vec<Value> {
    until("refusal", || {
        Some(rig.reports_of("refused")).filter(|r| r.len() == n)
    })
}

#[test]
fn a_signed_list_lets_macs_in_and_out() {
    let rig = rig("macs");
    let runner = rig.start();
    told(&rig, "");
    let both = list(1, &[("ana", ANA, 100), ("ben", BEN, 101)]);
    rig.put("macs", &rig.sign(Kind::Macs, &both));
    told(&rig, &format!("ana {ANA} 100\nben {BEN} 101\n"));
    let one = rig.sign(Kind::Macs, &list(2, &[("ben", BEN, 101)]));
    rig.put("macs", &one);
    told(&rig, &format!("ben {BEN} 101\n"));
    until("word of it", || (rig.told("macs")? == 2).then_some(()));

    // The store gives the old list back, and the runner starts again.
    rig.put("macs", &rig.sign(Kind::Macs, &both));
    assert_eq!(refusals(&rig, 1)[0]["error"]["code"], "old_version");
    runner.kill();
    fs::remove_file(rig.dir.join("macs")).unwrap();
    rig.store
        .down
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let runner = rig.start();
    told(&rig, &format!("ben {BEN} 101\n"));
    rig.store
        .down
        .store(false, std::sync::atomic::Ordering::SeqCst);

    // Whoever signed it is cut off, and so is everyone they let in.
    rig.take_back(&rig.grant, &rig.org);
    told(&rig, "");
    runner.kill();
}

#[test]
fn only_who_may_publish_makes_the_list() {
    let mut rig = rig("macs-who");
    let runner = rig.start();
    let holder = rig.alice.public();
    let full = rig.grant.clone();
    let good = list(1, &[("ana", ANA, 100)]);
    for (n, terms) in [
        json!({ "levels": ["look", "fix"] }),
        json!({ "workflows": ["watch"] }),
    ]
    .iter()
    .enumerate()
    {
        rig.grant = rig.pass_on(holder.clone(), "Alice", terms);
        rig.put("macs", &rig.sign(Kind::Macs, &good));
        let code = &refusals(&rig, n + 1)[n]["error"]["code"];
        let codes = ["level_not_allowed", "workflow_not_allowed"];
        assert_eq!(code, codes[n]);
        rig.grant = full.clone();
    }
    let secret = rig.sign(Kind::Workflow, &good);
    rig.put("macs", &secret);
    assert_eq!(refusals(&rig, 3)[2]["error"]["code"], "unknown_type");
    told(&rig, "");
    runner.kill();
}

#[test]
fn an_older_setup_takes_no_list() {
    let rig = Rig::new("macs-none");
    let runner = rig.start();
    rig.put(
        "macs",
        &rig.sign(Kind::Macs, &list(1, &[("ana", ANA, 100)])),
    );
    let hash = rig.workflow(
        "hello",
        1,
        json!({ "steps": ["log"] }),
        "  - { id: l, type: log, config: { message: hi } }\n",
    );
    let id = rig.request("hello", &hash, json!({}));
    assert_eq!(rig.wait_result(&id)["status"], "done");
    assert!(rig.reports_of("refused").is_empty());
    assert!(!rig.dir.join("data/macs.json").exists());
    runner.kill();
}

#[test]
fn another_organization_takes_over_only_by_hand() {
    let mut rig = rig("over");
    let runner = rig.start();
    let steps = "  - { id: l, type: log, config: { message: hi } }\n";
    let hash = rig.workflow("hello", 7, json!({ "steps": ["log"] }), steps);
    let id = rig.request("hello", &hash, json!({}));
    assert_eq!(rig.wait_result(&id)["status"], "done");
    let start_over = |rig: &Rig| Rig::command("start-over", &rig.dir).output().unwrap();
    assert!(!start_over(&rig).status.success(), "it is running");
    runner.kill();

    fs::write(rig.dir.join("macs"), "ana x 100\n").unwrap();
    let old_runner = fs::read(rig.dir.join("runner.json")).unwrap();
    let boss = new_key(Alg::Ed25519);
    let trust = Trust::first("another", boss.public().into(), boss.public().into()).unwrap();
    fs::write(rig.dir.join("trust.json"), trust.to_value().to_string()).unwrap();
    let mut stuck = rig.start();
    assert!(!stuck.0.wait().unwrap().success(), "not by itself");
    assert!(start_over(&rig).status.success());
    assert_eq!(fs::read(rig.dir.join("macs")).unwrap(), b"");
    let again = start_over(&rig);
    assert!(again.status.success());

    // The old workflow is still in the store, and counts for nothing.
    let runner = rig.start();
    let why = until("refusal", || {
        rig.reports_of("refused")
            .into_iter()
            .find(|r| r["workflow"] == "hello")
    });
    assert_ne!(why["error"]["code"], "old_version");
    rig.org = boss;
    let layer = common::layer(rig.alice.public(), "Alice", 3, &json!({}));
    rig.grant = baklava::Grant::first("another", sr_trust::APP, layer).unwrap();
    let sig = rig.org.sign(rig.grant.message());
    rig.grant.add(sig);
    let hash = rig.workflow("hello", 1, json!({ "steps": ["log"] }), steps);
    let id = rig.request("hello", &hash, json!({}));
    assert_eq!(rig.wait_result(&id)["status"], "done");
    assert_eq!(fs::read(rig.dir.join("runner.json")).unwrap(), old_runner);
    runner.kill();
}

/// A door that never shows the new list can't hide that, and one that fails
/// can't keep a list alive past its end.
#[test]
fn a_door_that_means_harm_gains_no_time() {
    let rig = rig("macs-harm");
    let runner = rig.start();
    let both = list(1, &[("ana", ANA, 100), ("ben", BEN, 101)]);
    rig.put("macs", &rig.sign_for(8, Kind::Macs, &both));
    told(&rig, &format!("ana {ANA} 100\nben {BEN} 101\n"));
    // It always gives back this one, so the number stays, and the person sees it.
    until("word of it", || (rig.told("macs")? == 1).then_some(()));
    *rig.store.broken.lock().unwrap() = Some("/requests/");
    told(&rig, "");
    runner.kill();
}

/// Moved to another organization and back, it still knows what was taken back.
#[test]
fn whoever_comes_back_finds_nothing_good_again() {
    let mut rig = rig("back");
    let ours = fs::read(rig.dir.join("trust.json")).unwrap();
    let runner = rig.start();
    let first = rig.sign(Kind::Macs, &list(1, &[("ana", ANA, 100)]));
    rig.put("macs", &first);
    told(&rig, &format!("ana {ANA} 100\n"));
    rig.put(
        "macs",
        &rig.sign(Kind::Macs, &list(2, &[("ben", BEN, 100)])),
    );
    told(&rig, &format!("ben {BEN} 100\n"));
    // Another list of version 3, under a permission that is then taken back.
    let gone = rig.grant.clone();
    rig.grant = rig.pass_on(rig.alice.public(), "Alice", &json!({}));
    let third = rig.sign(Kind::Macs, &list(3, &[("ana", ANA, 100)]));
    rig.take_back(&rig.grant, &rig.org);
    std::thread::sleep(std::time::Duration::from_secs(17));
    rig.grant = gone;
    runner.kill();

    let boss = new_key(Alg::Ed25519).public();
    let other = Trust::first("another", boss.clone().into(), boss.into()).unwrap();
    let start_over = || {
        let done = Rig::command("start-over", &rig.dir).output().unwrap();
        assert!(done.status.success());
        assert_eq!(fs::read(rig.dir.join("macs")).unwrap(), b"");
    };
    let trust = rig.dir.join("trust.json");
    fs::write(&trust, other.to_value().to_string()).unwrap();
    start_over();
    fs::write(&trust, ours).unwrap();
    start_over();
    // The store has forgotten what was taken back, and has the old lists.
    rig.store
        .objects
        .lock()
        .unwrap()
        .retain(|k, _| !k.contains("/revokes/"));
    let runner = rig.start();
    for (n, (old, code)) in [(first, "old_version"), (third, "revoked")]
        .iter()
        .enumerate()
    {
        rig.put("macs", old);
        assert_eq!(refusals(&rig, n + 1)[n]["error"]["code"], *code);
        told(&rig, "");
    }
    rig.put(
        "macs",
        &rig.sign(Kind::Macs, &list(4, &[("ben", BEN, 100)])),
    );
    told(&rig, &format!("ben {BEN} 100\n"));
    runner.kill();
}

/// The organization adds a key, which makes a new record.
#[test]
fn a_new_record_of_the_same_organization_brings_nothing_back() {
    let mut rig = rig("same-org");
    let runner = rig.start();
    let good = rig.grant.clone();
    rig.grant = rig.pass_on(rig.alice.public(), "Alice", &json!({}));
    let old = rig.sign(Kind::Macs, &list(1, &[("ana", ANA, 100)]));
    rig.put("macs", &old);
    told(&rig, &format!("ana {ANA} 100\n"));
    rig.take_back(&rig.grant, &rig.org);
    told(&rig, "");
    rig.grant = good;
    runner.kill();

    let changes = new_key(Alg::Secp256k1).public();
    let record = Trust::first("test", rig.org.public().into(), changes.into()).unwrap();
    fs::write(rig.dir.join("trust.json"), record.to_value().to_string()).unwrap();
    let done = Rig::command("start-over", &rig.dir).output().unwrap();
    assert!(done.status.success());
    let gone = |k: &String, _: &mut Vec<u8>| !k.contains("/revokes/");
    rig.store.objects.lock().unwrap().retain(gone);
    let runner = rig.start();
    assert_eq!(refusals(&rig, 1)[0]["error"]["code"], "revoked");
    told(&rig, "");
    runner.kill();
}

/// It counts at once, but nobody is told so before it would outlast a restart.
#[test]
fn a_list_that_cant_be_written_counts_and_is_tried_again() {
    use std::os::unix::fs::PermissionsExt;
    let rig = rig("macs-full");
    let runner = rig.start();
    rig.put(
        "macs",
        &rig.sign(Kind::Macs, &list(1, &[("ana", ANA, 100)])),
    );
    told(&rig, &format!("ana {ANA} 100\n"));
    until("word of it", || (rig.told("macs")? == 1).then_some(()));
    let data = rig.dir.join("data");
    let chmod = |mode| fs::set_permissions(&data, fs::Permissions::from_mode(mode)).unwrap();
    chmod(0o500);
    rig.put("macs", &rig.sign(Kind::Macs, &list(2, &[])));
    told(&rig, "");
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert_ne!(rig.told("macs"), Some(2));
    chmod(0o700);
    until("word of it", || (rig.told("macs")? == 2).then_some(()));
    runner.kill();
}
