//! What the program does with a good store, a bad one, and none.

mod common;

const PROGRAM: &str = env!("CARGO_BIN_EXE_strut-run");

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use baklava::{Alg, Id, Signer, Trust};
use common::{Rig, approved, at, hex32, new_key, until};
use serde_json::{Value, json};
use sr_trust::Kind;

const TICK: &str = "  - { id: old, type: state/get, config: { key: n } }
  - { id: new, type: state/set, config: { key: n, value: \"{{ (old ?? 0) + 1 }}\" } }
  - { id: said, type: report, config: { data: { n: \"{{ new }}\", gone: null } } }
";
const HELLO: &str = "  - { id: a, type: log, config: { message: hello } }\n";

fn code(result: &Value) -> &str {
    result["error"]["code"].as_str().unwrap_or("none")
}

#[test]
fn an_outage_stops_no_scheduled_run() {
    let rig = Rig::new("outage");
    let steps = json!(["state/get", "state/set", "report"]);
    rig.workflow("tick", 1, json!({ "every": 10, "steps": steps }), TICK);
    let ticks = || rig.state("tick")["n"].as_u64().unwrap_or(0);

    let first = rig.start();
    until("first report", || rig.reports_of("state").first().cloned());
    first.kill();
    assert_eq!(ticks(), 1);

    // It starts without a store, too, from the copies it kept.
    rig.store.down.store(true, Ordering::SeqCst);
    let second = rig.start();
    until("two runs in the outage", || (ticks() >= 3).then_some(()));
    assert_eq!(rig.reports_of("state").len(), 1);

    rig.store.down.store(false, Ordering::SeqCst);
    until("the late reports", || {
        (rig.reports_of("state").len() >= 3).then_some(())
    });
    second.kill();
    let said = rig.reports_of("state");
    assert_eq!(
        said[..3],
        [json!({ "n": 1 }), json!({ "n": 2 }), json!({ "n": 3 })]
    );
    // In order. A kill between sending one and noting it may send it again, as
    // long as it is the very same bytes.
    let puts = rig.store.puts.lock().unwrap();
    let sent: Vec<_> = puts
        .iter()
        .filter(|(k, _)| k.contains("/reports/"))
        .collect();
    for pair in sent.windows(2) {
        assert!(
            pair[0].0 < pair[1].0 || pair[0] == pair[1],
            "{} then {}",
            pair[0].0,
            pair[1].0
        );
    }
}

#[test]
fn what_is_wrong_is_refused_once() {
    let rig = Rig::new("refused");
    let manifest = json!({ "steps": ["log"], "input": {
        "n": { "type": "int", "min": 0, "max": 5, "label": "N" } } });
    let hash = rig.workflow("hello", 2, manifest.clone(), HELLO);
    rig.workflow("sly", 1, json!({ "steps": ["log"] }), TICK);
    rig.workflow(
        "broken",
        1,
        json!({ "steps": ["log"] }),
        "  - { id: a, type: exec }\n",
    );
    let yaml = "name: other\nsteps:\n".to_string() + HELLO;
    let misnamed = json!({ "name": "misnamed", "version": 1, "yaml": yaml, "manifest": {
        "level": "look", "steps": ["log"], "secrets": [], "input": {}, "title": "x" } });
    rig.put("workflows/misnamed", &rig.sign(Kind::Workflow, &misnamed));

    let good = |n: i64| rig.proposal("hello", &hash, json!({ "n": n }));
    let with = |field: &str, value: Value| {
        let mut p = good(1);
        p[field] = value;
        p
    };
    let ok = rig.send(&good(1));
    let refused = [
        rig.send(&good(6)),
        rig.send(&with("workflow", json!("nothing"))),
        rig.send(&with("workflow_hash", json!("0".repeat(64)))),
        rig.send(&with("until", json!(at(-1)))),
        rig.send(&with("workflow", json!("sly"))),
    ];
    // Changed after it was signed, stored under another id, and no JSON at all.
    let proposal = good(1);
    let mut forged = approved(&proposal, &rig.grant, &[&rig.alice]);
    forged["action"]["body"]["input"]["n"] = json!(2);
    let forged_id = rig.put_request(&proposal, &forged);
    let copy = hex32();
    let bytes = rig.get(&format!("requests/{ok}")).unwrap();
    rig.put(
        &format!("requests/{copy}"),
        &serde_json::from_slice(&bytes).unwrap(),
    );
    let junk = hex32();
    let junk_key = format!("servers/lsp/requests/{junk}.json");
    rig.store
        .objects
        .lock()
        .unwrap()
        .insert(junk_key, b"\xff{".to_vec());

    let runner = rig.start();
    let done = rig.wait_result(&ok);
    assert_eq!(done["status"], "done", "{done}");
    let all: Vec<_> = refused.iter().chain([&forged_id, &copy, &junk]).collect();
    for id in &all {
        let r = rig.wait_result(id);
        assert_eq!(r["status"], "refused", "{r}");
    }
    assert_eq!(code(&rig.wait_result(&copy)), "wrong_name");
    assert_eq!(code(&rig.wait_result(&forged_id)), "bad_signature");

    // An older version, and a request for what it said.
    let old = rig.workflow("hello", 1, manifest, HELLO);
    let id = rig.request("hello", &old, json!({ "n": 1 }));
    assert_eq!(rig.wait_result(&id)["status"], "refused");
    // Four workflows, and nine requests.
    let refused = until("the reports", || {
        let all = rig.reports_of("refused");
        (all.len() == 13).then_some(all)
    });
    assert!(refused.iter().any(|r| code(r) == "old_version"));
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(rig.reports_of("refused").len(), 13, "told once");
    let of = |w: &str| refused.iter().find(|r| r["workflow"] == w).map(code);
    assert_eq!(of("sly"), Some("bad_manifest"));
    assert_eq!(of("broken"), Some("bad_yaml"));
    assert_eq!(of("misnamed"), Some("bad_yaml"));

    // The version in use still is, and a restart changes nothing.
    runner.kill();
    let again = rig.start();
    let id = rig.send(&good(2));
    assert_eq!(rig.wait_result(&id)["status"], "done");
    again.kill();
    rig.reports();
}

#[test]
fn a_revoked_signer_is_cut_off() {
    let rig = Rig::new("revoked");
    let hash = rig.workflow("hello", 1, json!({ "steps": ["log"], "every": 10 }), HELLO);
    let runner = rig.start();
    let id = rig.request("hello", &hash, json!({}));
    assert_eq!(rig.wait_result(&id)["status"], "done");
    assert_eq!(rig.held(), Some(0));
    rig.put_revoked(3, &[(rig.grant.id(), rig.grant.last().until)]);
    let id = rig.request("hello", &hash, json!({}));
    assert_eq!(code(&rig.wait_result(&id)), "revoked");
    // The scheduled runs stop as well, and someone is told.
    until("the alert", || {
        let alerts = rig.reports_of("alert");
        alerts
            .iter()
            .any(|a| a["alerts"][0]["key"] == "run-failed:hello")
            .then_some(())
    });
    until("the run's report", || {
        (rig.reports_of("run").last()?["status"] == "refused").then_some(())
    });
    until("the list's number", || {
        (rig.held() == Some(3)).then_some(())
    });
    // A store that forgets the list changes nothing.
    rig.store
        .objects
        .lock()
        .unwrap()
        .remove("servers/lsp/info.json");
    rig.store
        .objects
        .lock()
        .unwrap()
        .remove("servers/lsp/revoked.json");
    runner.kill();
    let _again = rig.start();
    let id = rig.request("hello", &hash, json!({}));
    assert_eq!(code(&rig.wait_result(&id)), "revoked");
    assert_eq!(until("info", || rig.held()), 3);
}

/// A restart must not bring back what was revoked. So while that can't be
/// written, nothing anyone asks for runs.
#[test]
fn nothing_runs_until_what_is_revoked_is_kept() {
    let rig = Rig::new("unkept");
    let hash = rig.workflow("hello", 1, json!({ "steps": ["log"] }), HELLO);
    let runner = rig.start();
    let id = rig.request("hello", &hash, json!({}));
    assert_eq!(rig.wait_result(&id)["status"], "done");
    // Only the one file, so an id could still be taken.
    let in_the_way = rig.dir.join("data/seen.tmp");
    fs::create_dir(&in_the_way).unwrap();
    let nobody = Id::parse(&hex32().repeat(2)).unwrap();
    rig.put_revoked(1, &[(nobody, at(1000))]);
    let id = rig.request("hello", &hash, json!({}));
    std::thread::sleep(Duration::from_secs(4));
    // Nor does it say that it has the list.
    assert_eq!((rig.result(&id), rig.held()), (None, Some(0)));
    fs::remove_dir(&in_the_way).unwrap();
    assert_eq!(rig.wait_result(&id)["status"], "done");
    until("the list's number", || {
        (rig.held() == Some(1)).then_some(())
    });
    runner.kill();
}

/// Whatever else the store does wrong, and however soon it stops.
#[test]
fn what_is_revoked_is_kept_as_soon_as_it_is_heard() {
    let rig = Rig::new("heard");
    let hash = rig.workflow("hello", 1, json!({ "steps": ["log"] }), HELLO);
    let runner = rig.start();
    let id = rig.request("hello", &hash, json!({}));
    assert_eq!(rig.wait_result(&id)["status"], "done");
    // From here on it can't read the workflows, so no look at the store ends.
    *rig.store.broken.lock().unwrap() = Some("/workflows/");
    rig.put_revoked(3, &[(rig.grant.id(), rig.grant.last().until)]);
    let id = rig.request("hello", &hash, json!({}));
    until("the list's number", || {
        (rig.held() == Some(3)).then_some(())
    });
    runner.kill();
    assert_eq!(rig.result(&id), None);
    // The store then acts as if there had never been a list.
    *rig.store.broken.lock().unwrap() = None;
    let list = "servers/lsp/revoked.json";
    rig.store.objects.lock().unwrap().remove(list).unwrap();
    let _again = rig.start();
    assert_eq!(code(&rig.wait_result(&id)), "revoked");
}

/// The look at the store can't write it, and `info` doesn't say it has it. The
/// request after another look can.
#[test]
fn info_says_what_is_on_the_disk() {
    let rig = Rig::new("follows");
    let hash = rig.workflow("hello", 1, json!({ "steps": ["log"] }), HELLO);
    let _runner = rig.start();
    let id = rig.request("hello", &hash, json!({}));
    assert_eq!(rig.wait_result(&id)["status"], "done");
    until("info", || rig.held());
    let in_the_way = rig.dir.join("data/seen.tmp");
    fs::create_dir(&in_the_way).unwrap();
    let nobody = Id::parse(&hex32().repeat(2)).unwrap();
    rig.put_revoked(1, &[(nobody, at(1000))]);
    // Signed again, a workflow is news for `info`.
    let before = rig.get("info");
    rig.workflow("hello", 1, json!({ "steps": ["log"] }), HELLO);
    until("another info", || (rig.get("info") != before).then_some(()));
    assert_eq!(rig.held(), Some(0));
    // It goes once the runner lists the workflows, after its own try.
    *rig.store.unblock.lock().unwrap() = Some(in_the_way);
    let id = rig.request("hello", &hash, json!({}));
    assert_eq!(rig.wait_result(&id)["status"], "done");
    until("the list's number", || {
        (rig.held() == Some(1)).then_some(())
    });
}

/// Junk nobody can be told about comes before the real one, by name.
#[test]
fn a_full_disk_and_junk_hide_no_revocation() {
    let rig = Rig::new("full-junk");
    let hash = rig.workflow("hello", 1, json!({ "steps": ["log"] }), HELLO);
    let agent = new_key(Alg::Ed25519);
    let grant = rig.pass_on(agent.public(), "Watcher", &json!({ "levels": ["look"] }));
    let _runner = rig.start();
    let id = rig.request("hello", &hash, json!({}));
    assert_eq!(rig.wait_result(&id)["status"], "done");
    let chmod = |mode: u32| {
        for dir in ["", "requests", "reports", "state"] {
            let dir = rig.dir.join("data").join(dir);
            fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    chmod(0o500);
    for n in 0..100 {
        rig.put(&format!("revokes/{n:064x}"), &json!({}));
    }
    rig.take_back(&grant, &rig.alice);
    let start = Instant::now();
    let proposal = rig.proposal("hello", &hash, json!({}));
    let id = rig.put_request(&proposal, &approved(&proposal, &grant, &[&agent]));
    assert_eq!(code(&rig.wait_result(&id)), "revoked");
    assert!(start.elapsed() < Duration::from_secs(20));
    chmod(0o700);
}

/// Junk keeps a good object waiting for a look or two. It doesn't hide it.
#[test]
fn junk_hides_nothing() {
    let rig = Rig::new("junk");
    // One look takes 200 of each.
    for n in 0..210 {
        rig.put(&format!("workflows/0-{n:03}"), &json!({}));
        rig.put(&format!("revokes/{n:064x}"), &json!({}));
    }
    let hash = rig.workflow("hello", 1, json!({ "steps": ["log"] }), HELLO);
    let agent = new_key(Alg::Ed25519);
    let grant = rig.pass_on(agent.public(), "Watcher", &json!({ "levels": ["look"] }));
    let _runner = rig.start();
    let ask = || {
        let proposal = rig.proposal("hello", &hash, json!({}));
        let id = rig.put_request(&proposal, &approved(&proposal, &grant, &[&agent]));
        let result = rig.wait_result(&id);
        code(&result).to_string()
    };
    until("the workflow", || (ask() == "none").then_some(()));
    rig.take_back(&grant, &rig.alice);
    until("the revocation", || (ask() == "revoked").then_some(()));
}

/// Whoever passed a permission on takes it back alone, and only that.
#[test]
fn an_agent_is_cut_off_by_the_person_above_it() {
    let rig = Rig::new("agent");
    let hash = rig.workflow("hello", 1, json!({ "steps": ["log"] }), HELLO);
    let (agent, other) = (new_key(Alg::Ed25519), new_key(Alg::Secp256k1));
    let grant = rig.pass_on(agent.public(), "Watcher", &json!({ "levels": ["look"] }));
    let second = rig.pass_on(other.public(), "Other", &json!({}));
    let ask = |grant, key| {
        let proposal = rig.proposal("hello", &hash, json!({}));
        let id = rig.put_request(&proposal, &approved(&proposal, grant, &[key]));
        let result = rig.wait_result(&id);
        match result["status"].as_str() {
            Some("done") => "done".to_string(),
            _ => code(&result).to_string(),
        }
    };
    let runner = rig.start();
    assert_eq!(ask(&grant, &agent), "done");
    // Anyone's word but that of the agent, Alice or the organization.
    rig.take_back(&grant, &other);
    until("the refusal", || {
        let refused = rig.reports_of("refused");
        (code(refused.last()?) == "bad_signature").then_some(())
    });
    assert_eq!(ask(&grant, &agent), "done");
    rig.take_back(&grant, &rig.alice);
    assert_eq!(ask(&grant, &agent), "revoked");
    assert_eq!(ask(&second, &other), "done");
    // It is remembered without the store.
    runner.kill();
    let all = |k: &String, _: &mut Vec<u8>| !k.contains("/revokes/");
    rig.store.objects.lock().unwrap().retain(all);
    let _again = rig.start();
    assert_eq!(ask(&grant, &agent), "revoked");
    assert_eq!(ask(&second, &other), "done");
}

/// Two of three approve one proposal, each in their own time.
#[test]
fn a_group_signs_together() {
    let rig = Rig::new("group");
    let hash = rig.workflow("hello", 1, json!({ "steps": ["log"] }), HELLO);
    let keys = [Alg::Ed25519, Alg::P256, Alg::Secp256k1].map(new_key);
    let group = Signer::group(2, keys.iter().map(|k| k.public().into())).unwrap();
    let grant = rig.pass_on(group, "Two of three", &json!({}));
    let _runner = rig.start();

    let proposal = rig.proposal("hello", &hash, json!({}));
    let mut late = rig.proposal("hello", &hash, json!({}));
    late["until"] = at(5).into();
    let id = rig.put_request(&proposal, &approved(&proposal, &grant, &[&keys[0]]));
    let late_id = rig.put_request(&late, &approved(&late, &grant, &[&keys[0]]));
    // Nobody signed this one: anyone could have sent it.
    let empty = rig.proposal("hello", &hash, json!({}));
    let empty_id = rig.put_request(&empty, &approved(&empty, &grant, &[]));
    assert_eq!(code(&rig.wait_result(&empty_id)), "not_enough");
    assert_eq!(code(&rig.wait_result(&late_id)), "expired");
    assert_eq!(rig.get(&format!("results/{id}")), None, "it still waits");
    rig.put_request(
        &proposal,
        &approved(&proposal, &grant, &[&keys[0], &keys[2]]),
    );
    assert_eq!(rig.wait_result(&id)["status"], "done");
}

/// Both sign the proposal's own id, so the second approval finds it used.
#[test]
fn two_approvals_of_one_proposal_run_it_once() {
    let rig = Rig::new("twice");
    let steps = json!(["state/get", "state/set", "report"]);
    let hash = rig.workflow("tick", 1, json!({ "steps": steps }), TICK);
    let bob = new_key(Alg::Ed25519);
    let theirs = rig.pass_on(bob.public(), "Bob", &json!({}));
    let runner = rig.start();
    let proposal = rig.proposal("tick", &hash, json!({}));
    let id = rig.send(&proposal);
    let done = rig.wait_result(&id);
    assert_eq!(done["status"], "done");
    rig.put_request(&proposal, &approved(&proposal, &theirs, &[&bob]));
    // Asked after it, so it was looked at by the time this one is done.
    let next = rig.request("tick", &hash, json!({}));
    assert_eq!(rig.wait_result(&next)["status"], "done");
    runner.kill();
    let _again = rig.start();
    let next = rig.request("tick", &hash, json!({}));
    assert_eq!(rig.wait_result(&next)["status"], "done");
    assert_eq!(rig.state("tick")["n"], 3, "one for each proposal");
    assert_eq!(rig.wait_result(&id), done);
}

/// The keys of the alerts in a push.
fn open_in(push: &Value) -> Vec<&str> {
    let alerts = push["input"]["alerts"].as_array().unwrap();
    alerts.iter().map(|a| a["key"].as_str().unwrap()).collect()
}

#[test]
fn an_alert_is_told_once_until_it_clears() {
    let rig = Rig::new("alerts");
    let alert =
        |key: &str| json!({ "key": key, "severity": "high", "title": "Peer away", "detail": "x" });
    let publish = |version: u64, alerts: Value| {
        let steps = format!("  - {{ id: a, type: alert, config: {{ alerts: {alerts} }} }}\n");
        rig.workflow("check", version, json!({ "steps": ["alert"] }), &steps)
    };
    let run = |hash: &str| rig.wait_result(&rig.request("check", hash, json!({})));
    let one = publish(1, json!([alert("a")]));
    let first = rig.start();
    assert_eq!(run(&one)["output"], json!({ "new": ["a"], "cleared": [] }));
    assert_eq!(run(&one)["output"], json!({ "new": [], "cleared": [] }));
    first.kill();
    let _second = rig.start();
    assert_eq!(run(&one)["output"], json!({ "new": [], "cleared": [] }));
    let two = publish(2, json!([alert("b")]));
    assert_eq!(
        run(&two)["output"],
        json!({ "new": ["b"], "cleared": ["a"] })
    );
    let none = publish(3, json!([]));
    assert_eq!(run(&none)["output"], json!({ "new": [], "cleared": ["b"] }));
    until("reports", || {
        (rig.reports_of("alert").len() == 3).then_some(())
    });
    let pushed = until("pushes", || {
        let all = rig.store.pushes.lock().unwrap().clone();
        (open_in(all.last()?) == [""; 0] && all.len() > 3).then_some(all)
    });
    // All that is open, each time that changes: `a` is over once it is gone.
    // At a start it says what it knows, so nothing is over by mistake.
    let mut told: Vec<_> = pushed.iter().map(open_in).collect();
    told.dedup();
    assert_eq!(told, [vec![], vec!["a"], vec!["b"], vec![]]);
    // Without its detail.
    let a = json!({ "workflow": "check", "key": "a", "severity": "high", "title": "Peer away" });
    let first = pushed.iter().find(|p| open_in(p) == ["a"]).unwrap();
    assert_eq!(
        first,
        &json!({ "input": { "server": "lsp", "alerts": [a] } })
    );
}

#[test]
fn a_limit_nobody_here_counts_is_refused() {
    let mut rig = Rig::new("limits");
    let hash = rig.workflow("hello", 1, json!({ "steps": ["log"] }), HELLO);
    let runner = rig.start();
    let id = rig.request("hello", &hash, json!({}));
    assert_eq!(rig.wait_result(&id)["status"], "done");
    rig.limit(json!({ "sats": 5 }));
    let id = rig.request("hello", &hash, json!({}));
    let refused = rig.wait_result(&id);
    assert_eq!(
        (&refused["status"], code(&refused)),
        (&json!("refused"), "unknown_limit")
    );
    // An author's limit counts for every run, so the workflow is refused.
    rig.workflow(
        "other",
        1,
        json!({ "steps": ["log"] }),
        &HELLO.replace("hello", "other"),
    );
    let said = until("the refusal", || rig.reports_of("refused").get(1).cloned());
    assert_eq!(
        (&said["workflow"], code(&said)),
        (&json!("other"), "unknown_limit")
    );
    runner.kill();
}

#[test]
fn a_slow_run_holds_up_nobody_else() {
    let rig = Rig::new("slow");
    let slow = "  - { id: w, type: wait, config: { durationMs: 6000 } }\n";
    let slow = rig.workflow("slow", 1, json!({ "steps": ["wait"] }), slow);
    let hello = rig.workflow("hello", 1, json!({ "steps": ["log"] }), HELLO);
    let mut runner = rig.start();
    let slow = rig.request("slow", &slow, json!({}));
    until("the slow run", || rig.get(&format!("results/{slow}")));
    let quick = rig.request("hello", &hello, json!({}));
    assert_eq!(rig.wait_result(&quick)["status"], "done");
    assert_eq!(rig.result(&slow), None, "it is still going");

    // Asked to stop, it first ends what someone asked for.
    let id = runner.0.id().to_string();
    let told = std::process::Command::new("kill")
        .arg(&id)
        .status()
        .unwrap();
    assert!(told.success());
    let ended = until("the end", || runner.0.try_wait().unwrap());
    assert!(ended.success(), "{ended}");
    assert_eq!(rig.result(&slow).unwrap()["status"], "done");
}

#[test]
fn it_will_not_start_on_a_folder_that_is_not_safe() {
    let rig = Rig::new("unsafe");
    let refuses = |why: &str| {
        let out = Rig::command("run", &rig.dir).output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success() && said.contains(why), "{said}");
    };
    let running = rig.start();
    until("start", || rig.get("info"));
    refuses("another strut-run");
    running.kill();
    let keys = rig.dir.join("data/keys.json");
    // What it has seen is about one organization, and one only.
    let trust = rig.dir.join("trust.json");
    let ours = fs::read(&trust).unwrap();
    let [grants, changes] = [new_key(Alg::Ed25519), new_key(Alg::P256)].map(|k| k.public().into());
    let theirs = Trust::first("other", grants, changes).unwrap();
    fs::write(&trust, theirs.to_value().to_string()).unwrap();
    refuses("is from organization test, not other");
    fs::write(&trust, r#"{ "org_id": "org_test", "policy": {} }"#).unwrap();
    refuses("trust.json");
    fs::write(&trust, ours).unwrap();
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o640)).unwrap();
    refuses("other users can read");
    fs::remove_file(&keys).unwrap();
    refuses("run `init` first");
}

#[test]
fn it_tells_its_keys_and_waits_for_the_org() {
    let rig = Rig::new("waits");
    let (trust, aside) = (rig.dir.join("trust.json"), rig.dir.join("aside"));
    let public = rig.dir.join("runner.json");
    fs::rename(&trust, &aside).unwrap();
    let told = fs::read(&public).unwrap();
    fs::remove_file(&public).unwrap();
    let start = || {
        let runner = rig.start();
        until("its keys", || fs::read(&public).ok().filter(|k| *k == told));
        std::thread::sleep(Duration::from_millis(700));
        runner
    };
    // It can be stopped while it waits.
    let mut first = start();
    let id = first.0.id().to_string();
    let kill = std::process::Command::new("kill").arg(id).status().unwrap();
    assert!(kill.success());
    assert!(until("the end", || first.0.try_wait().unwrap()).success());
    assert!(rig.get("info").is_none());

    let _second = start();
    fs::rename(&aside, &trust).unwrap();
    until("info", || rig.get("info"));
}

/// The push is the one way out that doesn't need the store.
#[test]
fn a_slow_store_holds_up_no_push() {
    let rig = Rig::new("slow-store");
    rig.store.slow.store(true, Ordering::SeqCst);
    // Each gets a result and a report: a minute and a half of writing.
    for _ in 0..15 {
        rig.put(&format!("requests/{}", hex32()), &json!({}));
    }
    let _runner = rig.start();
    until("the refusals", || {
        let taken = fs::read_dir(rig.dir.join("data/requests")).ok()?.count();
        (taken >= 15).then_some(())
    });
    let alert = r#"[{ key: a, severity: high, title: Gone, detail: x }]"#;
    let steps = format!("  - {{ id: a, type: alert, config: {{ alerts: {alert} }} }}\n");
    let manifest = json!({ "every": 3600, "steps": ["alert"] });
    rig.workflow("check", 1, manifest, &steps);
    let started = std::time::Instant::now();
    until("push", || {
        let all = rig.store.pushes.lock().unwrap();
        (open_in(all.last()?) == ["a"]).then_some(())
    });
    let took = started.elapsed();
    assert!(took < Duration::from_secs(25), "{took:?}");
}

/// One of each: a receiver that says no, one that never answers, a good one.
#[test]
fn a_push_is_tried_until_it_is_taken() {
    let rig = Rig::new("push");
    *rig.store.push_plan.lock().unwrap() = vec![(0, 500), (17, 204)];
    let alert = json!({ "key": "a", "severity": "high", "title": "Gone", "detail": "x" });
    let steps = format!("  - {{ id: a, type: alert, config: {{ alerts: [{alert}] }} }}\n");
    rig.workflow(
        "check",
        1,
        json!({ "every": 10, "steps": ["alert"] }),
        &steps,
    );
    let hello = rig.workflow("hello", 1, json!({ "steps": ["log"] }), HELLO);
    let _runner = rig.start();
    let calls = || rig.store.push_calls.lock().unwrap().clone();
    until("the slow push", || (calls().len() == 2).then_some(()));
    // It holds up neither a request nor a report.
    let id = rig.request("hello", &hello, json!({}));
    assert_eq!(rig.wait_result(&id)["status"], "done");
    assert_eq!(rig.reports_of("alert").len(), 1);
    assert_eq!(calls().len(), 2, "the slow push was still waiting");
    until("a push that is taken", || {
        (calls().len() == 3).then_some(())
    });
    // By now the check ran again. The same trouble isn't told again.
    std::thread::sleep(Duration::from_secs(6));
    let calls = calls();
    assert_eq!(calls.len(), 3, "{calls:?}");

    for (n, call) in calls.iter().enumerate() {
        let (head, body) = call.split_once("\r\n\r\n").unwrap();
        let body: Value = serde_json::from_str(body).unwrap();
        // The first may be from before the check ran.
        assert!(n == 0 || open_in(&body) == ["a"], "{body}");
        let head = head.to_ascii_lowercase();
        // Its own key, and never the store's.
        assert!(
            head.contains("authorization: bearer key-of-a-workflow"),
            "{head}"
        );
        assert!(head.starts_with("post /push http/1.1\r\n"), "{head}");
        assert!(head.contains("content-type: application/json"), "{head}");
        assert!(!head.contains("cookie"));
        let token = fs::read_to_string(rig.dir.join("token")).unwrap();
        assert!(!call.contains(token.trim()));
    }
}

/// So that whoever gets them can tell quiet from gone.
#[test]
fn what_is_open_is_pushed_again() {
    let rig = Rig::new("again");
    let path = rig.dir.join("config.json");
    let mut config: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    config["push_seconds"] = 1.into();
    fs::write(&path, config.to_string()).unwrap();
    let _runner = rig.start();
    let all = until("pushes", || {
        let all = rig.store.pushes.lock().unwrap().clone();
        (all.len() >= 3).then_some(all)
    });
    let quiet = json!({ "input": { "server": "lsp", "alerts": [] } });
    assert!(all.iter().all(|p| *p == quiet), "{all:?}");
}

/// The folders can't be written, which fails where a full disk does.
#[test]
fn a_full_disk_silences_no_alert() {
    let rig = Rig::new("full");
    let steps = |key: &str| {
        let alert = json!({ "key": key, "severity": "high", "title": "Gone", "detail": "x" });
        format!("  - {{ id: a, type: alert, config: {{ alerts: [{alert}] }} }}\n{TICK}")
    };
    let kinds = json!(["alert", "state/get", "state/set", "report"]);
    let watch = json!({ "every": 10, "steps": kinds });
    rig.workflow("watch", 1, watch, &steps("a"));
    let hash = rig.workflow("count", 1, json!({ "steps": kinds }), TICK);
    let first = rig.start();
    until("the first report", || {
        rig.reports_of("state").first().cloned()
    });
    until("both in info", || {
        let info = String::from_utf8(rig.get("info")?).unwrap();
        (info.contains("watch") && info.contains("count")).then_some(())
    });
    first.kill();

    // A run that was cut short, too: it can't be settled on this disk.
    let cut = hex32();
    let path = rig.dir.join(format!("data/requests/{cut}.json"));
    fs::write(path, "").unwrap();
    // As if it never knew of `a`.
    let alerts = rig.dir.join("data/alerts.json");
    fs::remove_file(&alerts).unwrap();
    let pushed = || {
        let all = rig.store.pushes.lock().unwrap();
        let last = all.last().map(|p| p["input"]["alerts"].clone());
        let alerts = last.and_then(|a| a.as_array().cloned()).unwrap_or_default();
        let mut keyed: Vec<_> = alerts
            .iter()
            .map(|a| a["key"].as_str().unwrap().to_string())
            .collect();
        keyed.sort();
        (all.len(), keyed)
    };
    rig.store.pushes.lock().unwrap().clear();
    let chmod = |mode: u32| {
        for dir in [
            "",
            "requests",
            "reports",
            "state",
            "objects/workflows",
            "objects/secrets",
        ] {
            let dir = rig.dir.join("data").join(dir);
            fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    chmod(0o500);
    let runner = rig.start();
    let id = rig.request("count", &hash, json!({}));
    let told = until("both pushes", || {
        let all = pushed();
        (all.1.len() >= 2).then_some(all)
    });
    assert_eq!(told.1, ["a", "run-failed:watch"]);
    assert_eq!(rig.wait_result(&cut)["status"], "unknown");
    // It looks again and again, and says nothing twice.
    std::thread::sleep(Duration::from_secs(11));
    assert_eq!(pushed(), told);
    // What a person asked for has not run, and does once there is room.
    assert_eq!((rig.result(&id), rig.state("count")), (None, json!({})));

    chmod(0o700);
    assert_eq!(rig.wait_result(&id)["status"], "done");
    assert_eq!(rig.state("count")["n"], 1);
    // Told once before the disk was full, and again since that was forgotten.
    until("the late alert report", || {
        (rig.reports_of("alert").len() == 2).then_some(())
    });
    // Full once more: a signer can still be cut off.
    chmod(0o500);
    rig.put_revoked(1, &[(rig.grant.id(), rig.grant.last().until)]);
    let id = rig.request("count", &hash, json!({}));
    assert_eq!(code(&rig.wait_result(&id)), "revoked");
    assert_eq!(rig.held(), Some(0), "it could forget this one");
    runner.kill();
    chmod(0o700);
}
