//! The promise that matters most: an id runs at most once, wherever the
//! program dies. The workflow counts its own runs on the disk.

mod common;

const PROGRAM: &str = env!("CARGO_BIN_EXE_strut-run");

use std::collections::BTreeMap;
use std::os::unix::process::ExitStatusExt;
use std::time::Duration;

use common::{Rig, until};
use serde_json::{Value, json};

const COUNT: &str = "  - { id: old, type: state/get, config: { key: \"n{{ input.key }}\" } }
  - { id: new, type: state/set, config: { key: \"n{{ input.key }}\", value: \"{{ (old ?? 0) + 1 }}\" } }
  - { id: pause, type: wait, config: { durationMs: 30 } }
  - { id: said, type: report, config: { data: { count: \"{{ new }}\" } } }
";

fn count(rig: &Rig, name: &str) -> String {
    let manifest = json!({ "steps": ["state/get", "state/set", "wait", "report"],
        "input": { "key": { "type": "int", "min": 0, "max": 99, "label": "Key" } } });
    rig.workflow(name, 1, manifest, COUNT)
}

/// Dies at `point` with one request on the way, then starts twice more.
fn crash_at(point: &str) -> (Value, u64) {
    let rig = Rig::new(&format!("crash {point}"));
    let hash = count(&rig, "count");
    let id = rig.request("count", &hash, json!({ "key": 1 }));
    let runs = || rig.state("count")["n1"].as_u64().unwrap_or(0);

    let mut first = rig.start_to_crash(point);
    let died = until("crash", || first.0.try_wait().unwrap());
    assert_eq!(died.signal(), Some(6), "{point}: {died}");

    let second = rig.start();
    let result = rig.wait_result(&id);
    let ran = runs();
    second.kill();

    // The request is still in the store, and stays as good as it ever was.
    let third = rig.start();
    until("new info", || {
        let puts = rig.store.puts.lock().unwrap();
        (puts
            .iter()
            .filter(|(k, _)| k.ends_with("info.json"))
            .count()
            >= 2)
            .then_some(())
    });
    std::thread::sleep(Duration::from_millis(2500));
    third.kill();
    assert_eq!(rig.result(&id), Some(result.clone()), "{point}");
    assert_eq!(runs(), ran, "{point}: it ran again");
    rig.reports();
    (result["status"].clone(), ran)
}

#[test]
fn an_id_runs_once_wherever_it_dies() {
    let points = [
        // Nobody took the id yet, so the next start may.
        ("before the id", &[("done", 1)][..]),
        ("id made", &[("unknown", 0)]),
        ("id synced", &[("unknown", 0)]),
        ("before the run", &[("unknown", 0)]),
        ("report kept", &[("unknown", 1)]),
        ("run ended", &[("unknown", 1)]),
        ("result kept", &[("done", 1)]),
        // `running` is sent too, so this may come before, during or after.
        (
            "result sent",
            &[("done", 1), ("unknown", 1), ("unknown", 0)],
        ),
    ];
    std::thread::scope(|s| {
        for (point, allowed) in points {
            s.spawn(move || {
                let (status, runs) = crash_at(point);
                let ok = allowed.iter().any(|(s, n)| status == *s && runs == *n);
                assert!(ok, "{point}: {status}, ran {runs} times");
            });
        }
    });
}

/// Kills it again and again at moments nobody chose.
#[test]
fn an_id_runs_once_under_random_kills() {
    let rig = Rig::new("random kills");
    let mut ids = BTreeMap::new();
    for w in 0..4 {
        let name = format!("count-{w}");
        let hash = count(&rig, &name);
        for key in 0..6 {
            let id = rig.request(&name, &hash, json!({ "key": key }));
            ids.insert(id, (name.clone(), key));
        }
    }
    let left = || ids.keys().filter(|id| rig.result(id).is_none()).count();
    for _ in 0..40 {
        let runner = rig.start();
        let mut byte = [0u8];
        getrandom::fill(&mut byte).unwrap();
        std::thread::sleep(Duration::from_millis(20 + u64::from(byte[0])));
        runner.kill();
        if left() == 0 {
            break;
        }
    }
    let runner = rig.start();
    until("results", || (left() == 0).then_some(()));
    runner.kill();

    let mut ended = BTreeMap::new();
    for (id, (workflow, key)) in &ids {
        let result = rig.result(id).unwrap();
        let runs = rig.state(workflow)[format!("n{key}")].as_u64().unwrap_or(0);
        let status = result["status"].as_str().unwrap();
        match status {
            "done" => assert_eq!(runs, 1, "{id}"),
            "unknown" => assert!(runs <= 1, "{id} ran {runs} times"),
            other => panic!("{id}: {other}"),
        }
        *ended.entry(status.to_string()).or_insert(0) += 1;
    }
    println!("{ended:?}");
    rig.reports();
}
