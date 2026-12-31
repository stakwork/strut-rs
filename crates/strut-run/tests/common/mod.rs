//! The real program, against a store and an org made for one test. A package's
//! runner has tests with this too: each names its own `PROGRAM`.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::PROGRAM;
use baklava::{
    Action, Alg, Grant, Hex, Id, Layer, Nonce, Proof, Revoke, RevokedList, SecretKey, Signed,
    Signer, Trust,
};
use serde_json::{Value, json};
use sr_trust::{APP, Draft, Kind, RunnerKind, json as sj, time};

const TOKEN: &str = "store-token-for-tests";

/// The store of docs/FORMATS.md, in memory. `up` can turn it off. Everything
/// put is also kept in order, whatever is overwritten later.
#[derive(Default)]
pub struct Store {
    pub objects: Mutex<BTreeMap<String, Vec<u8>>>,
    pub puts: Mutex<Vec<(String, Vec<u8>)>>,
    pub pushes: Mutex<Vec<Value>>,
    /// Each push as it came, head and body, also those that were not taken.
    pub push_calls: Mutex<Vec<String>>,
    /// What to do with the next pushes: seconds to wait, and the status.
    pub push_plan: Mutex<Vec<(u64, u16)>>,
    pub down: AtomicBool,
    /// A folder whose list it answers badly.
    pub broken: Mutex<Option<&'static str>>,
    /// A folder on the runner's disk that goes when it lists the workflows.
    pub unblock: Mutex<Option<PathBuf>>,
    /// Takes three seconds over everything written to it.
    pub slow: AtomicBool,
}

impl Store {
    fn serve(self: Arc<Self>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let this = self.clone();
                std::thread::spawn(move || this.answer(conn.unwrap()));
            }
        });
        port
    }

    // The program may be killed at any point of a call: no unwrap on the wire.
    fn answer(&self, conn: TcpStream) -> Option<()> {
        let mut r = BufReader::new(&conn);
        let mut line = String::new();
        r.read_line(&mut line).ok()?;
        let (mut length, mut token) = (0, false);
        let mut head = line.clone();
        loop {
            let mut h = String::new();
            r.read_line(&mut h).ok()?;
            head += &h;
            let h = h.trim();
            if h.is_empty() {
                break;
            }
            let (name, value) = h.split_once(": ")?;
            match name.to_ascii_lowercase().as_str() {
                "content-length" => length = value.parse().ok()?,
                "authorization" => token = value == format!("Bearer {TOKEN}"),
                _ => {}
            }
        }
        let mut body = vec![0; length];
        r.read_exact(&mut body).ok()?;
        if self.down.load(Ordering::SeqCst) {
            return None;
        }
        let mut words = line.split(' ');
        let (method, path) = (words.next()?, words.next()?);
        let (status, answer) = if path == "/push" {
            let text = String::from_utf8(body.clone()).unwrap();
            self.push_calls.lock().unwrap().push(head + &text);
            let mut plan = self.push_plan.lock().unwrap();
            let (wait, status) = if plan.is_empty() {
                (0, 204)
            } else {
                plan.remove(0)
            };
            drop(plan);
            std::thread::sleep(Duration::from_secs(wait));
            if wait == 0 && status == 204 {
                self.pushes.lock().unwrap().push(sj::parse(&body).unwrap());
            }
            (status, Vec::new())
        } else {
            assert!(token, "a call without the token");
            if method == "PUT" && self.slow.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_secs(3));
            }
            self.store(method, path, body)
        };
        let head = format!(
            "HTTP/1.1 {status} x\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            answer.len()
        );
        (&conn)
            .write_all(&[head.into_bytes(), answer].concat())
            .ok()
    }

    fn store(&self, method: &str, path: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
        let mut objects = self.objects.lock().unwrap();
        if let Some(query) = path.strip_prefix("/l?") {
            let q: BTreeMap<_, _> = query.split('&').filter_map(|p| p.split_once('=')).collect();
            let broken = *self.broken.lock().unwrap();
            if broken.is_some_and(|b| q["prefix"].contains(b)) {
                return (500, Vec::new());
            }
            if q["prefix"].contains("/workflows/")
                && let Some(dir) = self.unblock.lock().unwrap().take()
            {
                fs::remove_dir(dir).unwrap();
            }
            let after = q.get("after").copied().unwrap_or("");
            let limit = q["limit"].parse().unwrap();
            let keys = objects
                .keys()
                .filter(|k| k.starts_with(q["prefix"]) && k.as_str() > after);
            let keys: Vec<_> = keys.take(limit).collect();
            return (200, json!({ "keys": keys }).to_string().into());
        }
        let key = path.strip_prefix("/o/").unwrap();
        if method == "PUT" {
            self.puts.lock().unwrap().push((key.into(), body.clone()));
            objects.insert(key.into(), body);
            return (204, Vec::new());
        }
        match objects.get(key) {
            Some(b) => (200, b.clone()),
            None => (404, Vec::new()),
        }
    }
}

pub struct Rig {
    pub dir: PathBuf,
    pub store: Arc<Store>,
    pub sign_key: String,
    pub seal_key: String,
    /// The organization's own key, for grants and what it revokes.
    pub org: SecretKey,
    pub alice: SecretKey,
    /// What Alice may do. All that `sign` and `send` sign is under it.
    pub grant: Grant,
    /// Where the program's own words go.
    pub said: PathBuf,
}

pub fn new_key(alg: Alg) -> SecretKey {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).unwrap();
    SecretKey::from_bytes(alg, &bytes).unwrap()
}

pub fn nonce() -> Nonce {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).unwrap();
    Hex(bytes)
}

pub fn hex32() -> String {
    nonce().to_string()
}

/// So many seconds from now.
pub fn at(seconds: i64) -> u64 {
    time::unix().checked_add_signed(seconds).unwrap()
}

/// A layer for a quarter of an hour.
pub fn layer(holder: impl Into<Signer>, who: &str, pass: u8, more: &Value) -> Layer {
    let mut terms = json!({ "who": who, "servers": ["lsp"], "levels": ["look", "fix", "author"] });
    let terms = terms.as_object_mut().unwrap();
    terms.extend(more.as_object().unwrap().clone());
    Layer {
        nonce: nonce(),
        from: at(-60),
        until: at(900),
        holder: holder.into(),
        proof: Proof::Sign,
        pass,
        terms: terms.clone(),
    }
}

/// Waits for something that takes a moment.
pub fn until<T>(what: &str, mut get: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(v) = get() {
            return v;
        }
        assert!(start.elapsed() < Duration::from_secs(40), "no {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// One proposal, signed by `keys` under `grant`.
pub fn approved(proposal: &Value, grant: &Grant, keys: &[&SecretKey]) -> Value {
    let draft = Draft::from_json(proposal).unwrap();
    signed(draft.action("lsp", grant.id()), grant, keys)
}

fn signed(action: Action, grant: &Grant, keys: &[&SecretKey]) -> Value {
    sj::parse(&sr_trust::sign(action, grant, keys).unwrap()).unwrap()
}

impl Rig {
    pub fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        // A test that failed may have left folders that can't be written.
        let _ = Command::new("chmod")
            .args(["-R", "u+rwx"])
            .arg(&dir)
            .output();
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::default());
        let port = store.clone().serve();
        // One key of each kind, as a phone's chip and a laptop would have.
        let (org, alice) = (new_key(Alg::Ed25519), new_key(Alg::P256));
        let changes = new_key(Alg::Secp256k1).public();
        let trust = Trust::first("test", org.public().into(), changes.into()).unwrap();
        let mut grant = Grant::first("test", APP, layer(alice.public(), "Alice", 3, &json!({})));
        let first = grant.as_mut().unwrap();
        first.add(org.sign(first.message()));
        let write = |name: &str, text: String| fs::write(dir.join(name), text).unwrap();
        // As a person writes it, and not as it is signed.
        write("trust.json", format!("{:#}\n", trust.to_value()));
        write("token", format!("{TOKEN}\n"));
        write("push-token", "key-of-a-workflow\n".into());
        let url = format!("http://127.0.0.1:{port}");
        let config = json!({ "server": "lsp", "trust_file": dir.join("trust.json"), "data": dir.join("data"),
            "public_file": dir.join("runner.json"), "push_url": format!("{url}/push"),
            "push_token_file": dir.join("push-token"), "poll_seconds": 1,
            "store": { "url": url, "token_file": dir.join("token"), "allow_http": true } });
        write("config.json", config.to_string());
        let init = |_| {
            let out = Self::command("init", &dir).output().unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            sj::parse(&fs::read(dir.join("runner.json")).unwrap()).unwrap()
        };
        let public = init(0);
        assert_eq!(public, init(1), "init keeps the keys it made");
        Self {
            said: dir.join("said"),
            sign_key: public["sign_key"].as_str().unwrap().into(),
            seal_key: public["seal_key"].as_str().unwrap().into(),
            grant: grant.unwrap(),
            dir,
            store,
            org,
            alice,
        }
    }

    pub fn command(what: &str, dir: &std::path::Path) -> Command {
        let mut c = Command::new(PROGRAM);
        c.arg(what).arg(dir.join("config.json")).env_clear();
        c
    }

    pub fn start(&self) -> Runner {
        self.start_to_crash("")
    }

    /// Starts it, to die the first time it gets to `point`.
    pub fn start_to_crash(&self, point: &str) -> Runner {
        let said = File::options()
            .create(true)
            .append(true)
            .open(&self.said)
            .unwrap();
        let mut c = Self::command("run", &self.dir);
        c.env("STRUT_RUN_CRASH_AT", point);
        Runner(
            c.stdout(said.try_clone().unwrap())
                .stderr(said)
                .spawn()
                .unwrap(),
        )
    }

    /// Alice hands herself less: all she signs from now on is under `limits`.
    pub fn limit(&mut self, limits: Value) {
        let holder = self.alice.public();
        self.grant = self.pass_on(holder, "Alice", &json!({ "limits": limits }));
    }

    /// Alice hands on what she has, with `more` terms.
    pub fn pass_on(&self, holder: impl Into<Signer>, who: &str, more: &Value) -> Grant {
        let pass = self.grant.last().pass - 1;
        let mut grant = self.grant.pass_on(layer(holder, who, pass, more)).unwrap();
        grant.add(self.alice.sign(grant.message()));
        grant
    }

    /// The organization's list of what is revoked.
    pub fn put_revoked(&self, seq: u64, layers: &[(Id, u64)]) {
        let mut list = Signed::new(RevokedList {
            org: "test".into(),
            seq,
            from: at(0),
            ids: layers.iter().copied().collect(),
        })
        .unwrap();
        list.add(self.org.sign(list.message()));
        self.put("revoked", &list.to_value());
    }

    pub fn put(&self, key: &str, value: &Value) {
        let key = format!("servers/lsp/{key}.json");
        self.store
            .objects
            .lock()
            .unwrap()
            .insert(key, value.to_string().into());
    }

    /// Something that stands, signed by Alice.
    pub fn sign(&self, kind: Kind, body: &Value) -> Value {
        self.sign_for(900, kind, body)
    }

    /// Good for so many seconds.
    pub fn sign_for(&self, seconds: i64, kind: Kind, body: &Value) -> Value {
        let action = Action {
            grant: self.grant.id(),
            at: "lsp".into(),
            type_name: kind.as_str().into(),
            id: nonce(),
            from: at(-60),
            until: at(seconds),
            body: body.as_object().unwrap().clone(),
        };
        signed(action, &self.grant, &[&self.alice])
    }

    /// Publishes a workflow, and gives its hash.
    pub fn workflow(&self, name: &str, version: u64, manifest: Value, steps: &str) -> String {
        let mut full =
            json!({ "level": "look", "steps": [], "secrets": [], "input": {}, "title": name });
        full.as_object_mut()
            .unwrap()
            .extend(manifest.as_object().unwrap().clone());
        let yaml = format!("name: {name}\nsteps:\n{steps}");
        let body = json!({ "name": name, "version": version, "yaml": yaml, "manifest": full });
        self.put(
            &format!("workflows/{name}"),
            &self.sign(Kind::Workflow, &body),
        );
        sj::hash(&body).unwrap()
    }

    pub fn proposal(&self, workflow: &str, hash: &str, input: Value) -> Value {
        json!({ "id": hex32(), "workflow": workflow, "workflow_hash": hash, "input": input,
            "from": at(-30), "until": at(500) })
    }

    /// Sends a signed request, and gives its id.
    pub fn request(&self, workflow: &str, hash: &str, input: Value) -> String {
        self.send(&self.proposal(workflow, hash, input))
    }

    pub fn send(&self, proposal: &Value) -> String {
        let request = approved(proposal, &self.grant, &[&self.alice]);
        self.put_request(proposal, &request)
    }

    pub fn put_request(&self, proposal: &Value, request: &Value) -> String {
        let id = proposal["id"].as_str().unwrap().to_string();
        self.put(&format!("requests/{id}"), request);
        id
    }

    /// Someone cuts off the last layer of `grant`: `revokes/<layer id>.json`.
    pub fn take_back(&self, grant: &Grant, by: &SecretKey) {
        let id = grant.id();
        let org = "test".into();
        let mut revoke = Signed::new(Revoke { org, id }).unwrap();
        revoke.add(by.sign(revoke.message()));
        let bytes = grant.with_revoke(&revoke).unwrap();
        self.put(&format!("revokes/{id}"), &sj::parse(&bytes).unwrap());
    }

    /// The number of the organization's list that the runner says it has.
    pub fn held(&self) -> Option<u64> {
        self.told("revocations")
    }

    /// A number in the runner's signed `info`.
    pub fn told(&self, what: &str) -> Option<u64> {
        let info = self.get("info")?;
        let info = sr_trust::runner::open(RunnerKind::Info, "lsp", &self.sign_key, &info);
        info.unwrap()[what].as_u64()
    }

    pub fn get(&self, key: &str) -> Option<Vec<u8>> {
        let key = format!("servers/lsp/{key}.json");
        self.store.objects.lock().unwrap().get(&key).cloned()
    }

    /// A result that is not `running`, its signature checked.
    pub fn result(&self, id: &str) -> Option<Value> {
        let bytes = self.get(&format!("results/{id}"))?;
        let body =
            sr_trust::runner::open(RunnerKind::Result, "lsp", &self.sign_key, &bytes).unwrap();
        assert_eq!(body["id"], id);
        (body["status"] != "running").then_some(body)
    }

    pub fn wait_result(&self, id: &str) -> Value {
        until("result", || self.result(id))
    }

    /// Every report in the store, after checking that they are a whole chain.
    pub fn reports(&self) -> Vec<Value> {
        let objects = self.store.objects.lock().unwrap();
        let all = objects
            .iter()
            .filter(|(k, _)| k.starts_with("servers/lsp/reports/"));
        let mut prev = String::new();
        let mut bodies = Vec::new();
        for (key, bytes) in all {
            let body =
                sr_trust::runner::open(RunnerKind::Report, "lsp", &self.sign_key, bytes).unwrap();
            assert_eq!(body["seq"], bodies.len() as u64 + 1, "a gap before {key}");
            assert_eq!(body["prev"], prev, "{key} doesn't follow the one before");
            prev = sj::hash(&sj::parse(bytes).unwrap()).unwrap();
            bodies.push(body);
        }
        bodies
    }

    pub fn reports_of(&self, kind: &str) -> Vec<Value> {
        let all = self.reports().into_iter().filter(|r| r["type"] == kind);
        all.map(|r| r["data"].clone()).collect()
    }

    /// What `state/set` keeps for a workflow.
    pub fn state(&self, workflow: &str) -> Value {
        let path = self.dir.join(format!("data/state/{workflow}.json"));
        fs::read(path).map_or(json!({}), |b| serde_json::from_slice(&b).unwrap())
    }
}

/// The running program. It is killed, not asked to stop, when dropped.
pub struct Runner(pub Child);

impl Runner {
    pub fn kill(mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
