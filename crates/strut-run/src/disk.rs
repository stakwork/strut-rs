//! Everything the runner remembers, in one folder:
//!
//! | | |
//! | --- | --- |
//! | `keys.json` | its private keys (`sr-trust`) |
//! | `lock` | held while it runs: two runners could run one id twice |
//! | `requests/<id>.json` | a request that was taken, and its signed result |
//! | `seen.json` | highest versions, and every revoked permission |
//! | `objects/` | the signed workflows and secrets in use, for a start without the store |
//! | `macs.json` | the signed list of who else may use the tunnel |
//! | `offers/<name>.json` | what `offer` signed, for the store |
//! | `chain.json`, `reports/` | the last report's place and hash, and reports not sent yet |
//! | `alerts.json` | alerts that are open: as reported, and as pushed |
//! | `state/<workflow>.json` | what `state/set` keeps |
//!
//! A file is replaced whole and synced, so a crash leaves the old one or the
//! new one. One lock covers it all: that is what makes two files change
//! together as far as the sender can see.
//!
//! When the disk is full, nothing a person asked for starts. What was already
//! known still counts: revocations, how a run ended, and alerts to push all
//! work from memory, and are written once there is room.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use anyhow::{Context, Result, bail, ensure};
use baklava::{Id, Recorded, Revoked, Trust, Use, Used};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sr_core::{StateStore, StepError};
use sr_trust::json::{MAX_BYTES, hash, is_id, is_name};
use sr_trust::{Heard, Refusal, RunnerKeys, RunnerKind, check_version, time};
use tokio::sync::Notify;

use crate::crash;

const HOUR: i64 = 60 * 60;
const DAY: i64 = 24 * HOUR;
/// An id can only run within ten minutes. Keeping it far longer covers a
/// clock that was set back.
const KEEP_RUN: i64 = 30 * DAY;
/// A store drops a request after a day, so a refusal needn't outlive two.
const KEEP_REFUSAL: i64 = 2 * DAY;
/// When there are too many: still an hour past the last moment it could run.
const KEEP_RUN_IF_FULL: i64 = HOUR;
/// Of runs, and as many again of refusals.
const MAX_REQUESTS: usize = if cfg!(test) { 40 } else { 50_000 };
const MAX_UNSENT: usize = 10_000;
const MAX_UNSENT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_STATE: usize = 1024 * 1024;

pub struct Disk {
    dir: PathBuf,
    server: String,
    keys: RunnerKeys,
    inner: Mutex<Inner>,
    /// Rung when there is something to send.
    pub unsent: Notify,
    /// The same, for the alerts that are open.
    pub alerts_changed: Notify,
    _lock: File,
}

struct Inner {
    requests: BTreeMap<String, Known>,
    seen: Seen,
    /// Its `macs` is newer than what is on the disk.
    macs_owed: bool,
    /// The same as `seen.revoked`, once this process read or wrote it.
    heard: Option<Heard>,
    chain: Chain,
    /// Reports not sent yet: kind and size, by `seq`.
    reports: BTreeMap<u64, (String, u64)>,
    reports_bytes: u64,
    alerts: Alerts,
    /// Requests the disk had no room for.
    unwritten: BTreeMap<String, Request>,
}

impl Inner {
    fn count(&self, refused: bool) -> usize {
        let same = |k: &&Known| k.refused == refused;
        self.requests.values().filter(same).count()
    }
}

/// `requests/<id>.json`.
#[derive(Clone, Serialize, Deserialize)]
struct Request {
    /// When it stops being valid, or was refused: unix seconds.
    exp: i64,
    /// The signed result, as the store gets it.
    result: Value,
    sent: bool,
}

#[derive(Clone, Copy)]
struct Known {
    exp: i64,
    refused: bool,
    sent: bool,
}

type Versions = BTreeMap<String, (u64, String)>;

#[derive(Clone, Default, Serialize, Deserialize)]
struct Seen {
    workflows: Versions,
    secrets: Versions,
    /// None before the first start with an organization.
    revoked: Option<Kept>,
    /// Of `macs.json`.
    #[serde(default)]
    macs: Option<(u64, String)>,
    /// The id of the record it was all signed under.
    #[serde(default)]
    trust: Option<String>,
    /// What was seen of the ones before, by the id of theirs: whoever comes back
    /// must not find old versions and what was taken back good again.
    #[serde(default)]
    before: BTreeMap<String, Before>,
    /// The latest end of any run whose id was forgotten, in unix seconds. An
    /// id that ends by then may be one of those.
    forgotten: i64,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Before {
    workflows: Versions,
    secrets: Versions,
    revoked: Option<Kept>,
    macs: Option<(u64, String)>,
}

impl Seen {
    fn versions(&mut self, place: Place) -> &mut Versions {
        match place {
            Place::Workflows => &mut self.workflows,
            Place::Secrets => &mut self.secrets,
        }
    }
}

/// [`Heard`], as a file has it.
#[derive(Clone, Serialize, Deserialize)]
struct Kept {
    org: String,
    seq: u64,
    from: u64,
    ids: BTreeMap<String, u64>,
    one_by_one: BTreeMap<String, Vec<String>>,
}

impl From<&Heard> for Kept {
    fn from(heard: &Heard) -> Self {
        let Revoked {
            org,
            ids,
            seq,
            from,
        } = &heard.revoked;
        let one = |(id, under): (&Id, &Vec<Id>)| {
            let under = under.iter().map(Id::to_string).collect();
            (id.to_string(), under)
        };
        Self {
            org: org.clone(),
            seq: *seq,
            from: *from,
            ids: ids.iter().map(|(id, u)| (id.to_string(), *u)).collect(),
            one_by_one: heard.one_by_one.iter().map(one).collect(),
        }
    }
}

impl Kept {
    /// What another record of the same organization had taken back is gone here
    /// too. Not its number, which is that record's own.
    fn add(&mut self, other: &Self) {
        for (id, until) in &other.ids {
            let mine = self.ids.entry(id.clone()).or_default();
            *mine = (*mine).max(*until);
        }
    }

    fn read(self) -> Option<Heard> {
        let ids = self.ids.iter().map(|(id, u)| Some((Id::parse(id)?, *u)));
        let one = |(id, under): (&String, &Vec<String>)| {
            let under: Option<_> = under.iter().map(|id| Id::parse(id)).collect();
            Some((Id::parse(id)?, under?))
        };
        Some(Heard {
            revoked: Revoked {
                ids: ids.collect::<Option<_>>()?,
                org: self.org,
                seq: self.seq,
                from: self.from,
            },
            one_by_one: self.one_by_one.iter().map(one).collect::<Option<_>>()?,
        })
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Chain {
    seq: u64,
    prev: String,
}

#[derive(Default, Serialize, Deserialize)]
struct Alerts {
    /// Those reported: workflow, then alert key, then severity.
    open: BTreeMap<String, BTreeMap<String, String>>,
    /// Those open right now, whole, by workflow: what is pushed, which takes no
    /// disk. Kept, as a runner that starts would else say that all is over.
    #[serde(default)]
    now: BTreeMap<String, Vec<Value>>,
    /// Always empty: the runner before this one can't read the file without it.
    #[serde(default)]
    push: Vec<Value>,
}

/// For `offer`, which works beside the program that holds the folder: it reads,
/// and writes only the offers.
pub struct Offers {
    dir: PathBuf,
    pub keys: RunnerKeys,
}

impl Offers {
    pub fn open(dir: &Path) -> Result<Self> {
        ensure!(dir.join("keys.json").exists(), "run `init` first");
        make_dir(&dir.join("offers"))?;
        let keys = RunnerKeys::load_or_create(&dir.join("keys.json")).context("keys.json")?;
        Ok(Self {
            dir: dir.into(),
            keys,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join("offers").join(format!("{name}.json"))
    }

    pub fn last(&self, name: &str) -> Result<Option<Vec<u8>>> {
        read_bytes(&self.path(name))
    }

    /// The highest version of a secret that was ever taken.
    pub fn seen(&self, name: &str) -> Result<u64> {
        let mut seen: Seen = read(&self.dir.join("seen.json"))?.unwrap_or_default();
        Ok(seen.versions(Place::Secrets).get(name).map_or(0, |v| v.0))
    }

    pub fn put(&self, name: &str, bytes: &[u8]) -> Result<()> {
        Ok(replace(&self.path(name), bytes)?)
    }
}

/// What the runner keeps signed copies of.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    Workflows,
    Secrets,
}

impl Place {
    pub fn as_str(self) -> &'static str {
        match self {
            Place::Workflows => "workflows",
            Place::Secrets => "secrets",
        }
    }
}

/// How a run or a request ended.
pub enum Outcome {
    Done(Value),
    Failed(Problem),
    Refused(Problem),
    /// It started, and nobody can say how it ended.
    Unknown,
}

/// The `error` of a result or a report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub code: String,
    pub message: String,
}

impl Problem {
    pub fn new(code: &str, message: &str) -> Self {
        let clean = |c: char| if c.is_control() { ' ' } else { c };
        let message: String = message.chars().take(500).map(clean).collect();
        Self {
            code: code.into(),
            message: if message.is_empty() {
                code.into()
            } else {
                message
            },
        }
    }

    pub fn json(&self) -> Value {
        json!({ "code": self.code, "message": self.message })
    }
}

impl From<&Refusal> for Problem {
    fn from(r: &Refusal) -> Self {
        Self::new(r.code.as_str(), &r.detail)
    }
}

impl From<&StepError> for Problem {
    fn from(e: &StepError) -> Self {
        Self::new(e.code, &e.message)
    }
}

impl Disk {
    /// Makes the keys if there are none, and gives them.
    pub fn init(dir: &Path) -> Result<RunnerKeys> {
        make_dir(dir)?;
        RunnerKeys::load_or_create(&dir.join("keys.json")).context("keys.json")
    }

    /// Opens the folder, and settles what a crash cut short: a run that has
    /// no end becomes `unknown`, and is never run again.
    pub fn open(dir: &Path, server: &str) -> Result<Self> {
        let keys_file = dir.join("keys.json");
        if !keys_file.exists() {
            bail!("{} is missing: run `init` first", keys_file.display());
        }
        let keys = RunnerKeys::load_or_create(&keys_file).context("keys.json")?;
        let lock = options()
            .create(true)
            .truncate(false)
            .open(dir.join("lock"))?;
        if lock.try_lock().is_err() {
            bail!("another strut-run is using {}", dir.display());
        }
        for sub in [
            "requests",
            "objects/workflows",
            "objects/secrets",
            "offers",
            "reports",
            "state",
        ] {
            make_dir(&dir.join(sub))?;
        }

        let mut inner = Inner {
            requests: BTreeMap::new(),
            seen: read(&dir.join("seen.json"))?.unwrap_or_default(),
            macs_owed: false,
            heard: None,
            chain: read(&dir.join("chain.json"))?.unwrap_or_default(),
            reports: BTreeMap::new(),
            reports_bytes: 0,
            alerts: read(&dir.join("alerts.json"))?.unwrap_or_default(),
            unwritten: BTreeMap::new(),
        };
        for (name, path) in files(&dir.join("reports"), "json")? {
            let parts = name
                .split_once('-')
                .and_then(|(s, k)| Some((s.parse().ok()?, k)));
            let (seq, kind): (u64, _) = parts.with_context(|| path.display().to_string())?;
            // Written, but the crash came before `chain.json`.
            if seq > inner.chain.seq {
                let report: Value = read(&path)?.context("a report vanished")?;
                inner.chain = Chain {
                    seq,
                    prev: hash(&report)?,
                };
            }
            let size = fs::metadata(&path)?.len();
            inner.reports.insert(seq, (kind.into(), size));
            inner.reports_bytes += size;
        }
        let disk = Self {
            dir: dir.into(),
            server: server.into(),
            keys,
            inner: Mutex::new(inner),
            unsent: Notify::new(),
            alerts_changed: Notify::new(),
            _lock: lock,
        };
        disk.settle()?;
        Ok(disk)
    }

    fn settle(&self) -> Result<()> {
        let mut inner = self.lock();
        for (id, path) in files(&self.dir.join("requests"), "json")? {
            if !is_id(&id) {
                bail!("{} doesn't belong here", path.display());
            }
            // A file cut off half way through still means the id was taken.
            let found: Option<Request> = read(&path).unwrap_or_default();
            let status = found.as_ref().map(|r| r.result["body"]["status"].clone());
            match found {
                Some(r) if status != Some("running".into()) => {
                    inner.requests.insert(id, r.known());
                }
                cut => {
                    let workflow = cut
                        .as_ref()
                        .and_then(|r| r.result["body"]["workflow"].as_str());
                    let result = self.result(&id, workflow, &Outcome::Unknown)?;
                    let exp = cut.as_ref().map_or_else(now, |r| r.exp);
                    let settled = Request {
                        exp,
                        result,
                        sent: false,
                    };
                    self.keep(&mut inner, &id, settled);
                }
            }
        }
        Ok(())
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether there is nothing here of another organization's. A folder from
    /// before it kept the record's id has only a name to go by, which anyone
    /// can give theirs: that doesn't count.
    pub fn is_of(&self, trust: &Trust) -> bool {
        let seen = &self.lock().seen;
        match (&seen.trust, &seen.revoked) {
            (Some(id), _) => *id == trust.id().to_string(),
            (None, Some(_)) => false,
            (None, None) => true,
        }
    }

    /// Notes the record it runs under, by its id.
    pub fn keep_trust(&self, trust: &str) -> Result<()> {
        let mut inner = self.lock();
        if inner.seen.trust.as_deref() == Some(trust) {
            return Ok(());
        }
        let mut seen = inner.seen.clone();
        seen.trust = Some(trust.into());
        self.write("seen.json", &seen)?;
        inner.seen = seen;
        Ok(())
    }

    /// Puts away the organization it belonged to, and what that one signed. Not
    /// its keys, and not the ids that ran.
    pub fn start_over(&self, trust: &Trust) -> Result<()> {
        let mut inner = self.lock();
        for place in [Place::Workflows, Place::Secrets] {
            for path in files(&self.objects(place), "json")?.into_values() {
                fs::remove_file(path)?;
            }
        }
        match fs::remove_file(self.dir.join("macs.json")) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            done => done?,
        }
        // Last: cut short before this, it is still the old one's, and this can
        // be done again.
        let old = inner.seen.clone();
        let (new, mut before) = (trust.id().to_string(), old.before);
        let past = Before {
            workflows: old.workflows,
            secrets: old.secrets,
            revoked: old.revoked,
            macs: old.macs,
        };
        let mut now = match old.trust {
            Some(id) => {
                before.insert(id, past);
                before.remove(&new).unwrap_or_default()
            }
            // From before the id was kept: maybe this very one, by its name.
            None if past.revoked.as_ref().is_some_and(|k| k.org == trust.org()) => past,
            None => Before::default(),
        };
        // A new key, say, makes a new record of the same organization.
        for kept in before.values().filter_map(|b| b.revoked.as_ref()) {
            if kept.org == trust.org() {
                let mine = now
                    .revoked
                    .get_or_insert_with(|| Kept::from(&Heard::new(trust.org())));
                mine.add(kept);
            }
        }
        let seen = Seen {
            workflows: now.workflows,
            secrets: now.secrets,
            revoked: now.revoked,
            macs: now.macs,
            trust: Some(new),
            before,
            forgotten: old.forgotten,
        };
        self.write("seen.json", &seen)?;
        inner.seen = seen;
        inner.heard = None;
        Ok(())
    }

    pub fn keys(&self) -> &RunnerKeys {
        &self.keys
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    // ── Requests ───────────────────────────────────────────────────────────

    /// Whether a request was already taken or refused.
    pub fn knows(&self, id: &str) -> bool {
        self.lock().requests.contains_key(id)
    }

    /// More runs than anyone would ask for: take no more until some age out.
    /// Refusals don't count, since it takes no signature to cause one.
    pub fn is_full(&self) -> bool {
        self.lock().count(false) >= MAX_REQUESTS
    }

    /// Takes an id, for good. Only `Ok(true)` may be followed by a run: by
    /// then the id is on the disk itself, whatever happens next.
    pub fn take(&self, id: &str, workflow: &str, exp: i64) -> Result<bool> {
        let mut inner = self.lock();
        if inner.requests.contains_key(id) || exp <= inner.seen.forgotten {
            return Ok(false);
        }
        let result = self.signed_result(json!({
            "id": id, "workflow": workflow, "status": "running", "at": time::format(time::now()),
        }))?;
        let request = Request {
            exp,
            result,
            sent: false,
        };
        let path = self.request_path(id);
        crash::point("before the id");
        // `create_new` also refuses an id this process somehow missed.
        let mut file = match options().create_new(true).open(&path) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => return Ok(false),
            file => file?,
        };
        // From here on the id counts as used, even if a write fails.
        inner.requests.insert(id.into(), request.known());
        crash::point("id made");
        file.write_all(&serde_json::to_vec(&request)?)?;
        file.sync_all()?;
        sync_dir(&path)?;
        crash::point("id synced");
        self.unsent.notify_one();
        Ok(true)
    }

    /// Keeps how a taken request ended.
    pub fn finish(&self, id: &str, workflow: &str, outcome: &Outcome) -> Result<()> {
        let mut inner = self.lock();
        let exp = inner.requests.get(id).map_or_else(now, |k| k.exp);
        crash::point("run ended");
        let result = self.result(id, Some(workflow), outcome)?;
        self.keep(
            &mut inner,
            id,
            Request {
                exp,
                result,
                sent: false,
            },
        );
        crash::point("result kept");
        Ok(())
    }

    /// Answers a request that will not run, once.
    pub fn refuse(&self, id: &str, workflow: Option<&str>, why: &Problem) -> Result<()> {
        let mut inner = self.lock();
        // Past the limit they get no answer, and use up nothing.
        if inner.requests.contains_key(id) || inner.count(true) >= MAX_REQUESTS {
            return Ok(());
        }
        let result = self.result(id, workflow, &Outcome::Refused(why.clone()))?;
        self.keep(
            &mut inner,
            id,
            Request {
                exp: now(),
                result,
                sent: false,
            },
        );
        let mut data = json!({ "id": id, "error": why.json() });
        if let Some(w) = workflow {
            data["workflow"] = w.into();
        }
        self.write_report(&mut inner, "refused", data)
    }

    /// Keeps a request whose id is used up, in memory if it has to be: how it
    /// ended is worth telling even when it can't be written.
    fn keep(&self, inner: &mut Inner, id: &str, request: Request) {
        inner.requests.insert(id.into(), request.known());
        if !request.sent {
            self.unsent.notify_one();
        }
        let written = serde_json::to_vec(&request)
            .map_err(io::Error::from)
            .and_then(|bytes| replace(&self.request_path(id), &bytes));
        match written {
            Ok(()) => inner.unwritten.remove(id),
            Err(_) => inner.unwritten.insert(id.into(), request),
        };
    }

    /// Tries once more to write what there was no room for.
    pub fn write_again(&self) {
        let mut inner = self.lock();
        while let Some((id, request)) = inner.unwritten.pop_first() {
            self.keep(&mut inner, &id, request);
            if inner.unwritten.contains_key(&id) {
                return;
            }
        }
    }

    fn request_path(&self, id: &str) -> PathBuf {
        self.dir.join("requests").join(format!("{id}.json"))
    }

    fn result(&self, id: &str, workflow: Option<&str>, outcome: &Outcome) -> Result<Value> {
        let mut body = json!({ "id": id, "at": time::format(time::now()) });
        if let Some(w) = workflow {
            body["workflow"] = w.into();
        }
        let (status, error) = match outcome {
            Outcome::Done(output) => {
                let mut full = body.clone();
                full["status"] = "done".into();
                if let Some(output) = without_nulls(output) {
                    full["output"] = output;
                }
                // It did run, so an output that can't be signed is left out.
                if let Ok(signed) = self.signed_result(full) {
                    return Ok(signed);
                }
                let why = "It ran, but its output can't be reported";
                ("done", Some(Problem::new("bad_output", why)))
            }
            Outcome::Failed(e) => ("failed", Some(e.clone())),
            Outcome::Refused(e) => ("refused", Some(e.clone())),
            Outcome::Unknown => {
                let why =
                    "The runner stopped during the run, so it may or may not have taken effect";
                ("unknown", Some(Problem::new("cut_short", why)))
            }
        };
        body["status"] = status.into();
        if let Some(e) = error {
            body["error"] = e.json();
        }
        self.signed_result(body)
    }

    fn signed_result(&self, body: Value) -> Result<Value> {
        let signed = self.keys.sign(RunnerKind::Result, &self.server, &body)?;
        if signed.to_string().len() > MAX_BYTES {
            bail!("the result is too large");
        }
        Ok(signed)
    }

    /// Results the store doesn't have yet.
    pub fn unsent_results(&self) -> Vec<(String, Value)> {
        let inner = self.lock();
        let ids = inner
            .requests
            .iter()
            .filter(|(_, k)| !k.sent)
            .map(|(id, _)| id);
        ids.filter_map(|id| {
            if let Some(request) = inner.unwritten.get(id) {
                return Some((id.clone(), request.result.clone()));
            }
            let request: Request = read(&self.request_path(id)).ok()??;
            Some((id.clone(), request.result))
        })
        .collect()
    }

    /// Marks a result as sent, unless a newer one has taken its place.
    pub fn sent_result(&self, id: &str, result: &Value) -> Result<()> {
        crash::point("result sent");
        let mut inner = self.lock();
        let request = match inner.unwritten.get(id) {
            Some(request) => Some(request.clone()),
            None => read::<Request>(&self.request_path(id))?,
        };
        if let Some(mut request) = request
            && request.result == *result
        {
            request.sent = true;
            self.keep(&mut inner, id, request);
        }
        Ok(())
    }

    /// Forgets requests too old to matter. The clock may be wrong, now or
    /// later: so before the ids of runs go, the disk has the latest end among
    /// them, and [`Disk::take`] takes nothing that ends by then.
    pub fn prune(&self) -> Result<()> {
        let mut inner = self.lock();
        let now = now();
        let keep_run = if inner.count(false) >= MAX_REQUESTS {
            KEEP_RUN_IF_FULL
        } else {
            KEEP_RUN
        };
        let old =
            |k: &Known| k.sent && now - k.exp > if k.refused { KEEP_REFUSAL } else { keep_run };
        let gone = inner.requests.iter().filter(|(_, k)| old(k));
        let (refused, runs): (Vec<_>, Vec<_>) = gone
            .map(|(id, k)| (id.clone(), *k))
            .partition(|(_, k)| k.refused);
        // Those that never ran need no note, and may be what fills the disk.
        for (id, _) in refused {
            self.forget(&mut inner, &id)?;
        }
        let forgotten = runs.iter().map(|(_, k)| k.exp).max().unwrap_or_default();
        if forgotten > inner.seen.forgotten {
            let seen = Seen {
                forgotten,
                ..inner.seen.clone()
            };
            self.write("seen.json", &seen)?;
            inner.seen = seen;
        }
        for (id, _) in runs {
            self.forget(&mut inner, &id)?;
        }
        Ok(())
    }

    fn forget(&self, inner: &mut Inner, id: &str) -> Result<()> {
        match fs::remove_file(self.request_path(id)) {
            // It never got to the disk.
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            done => done?,
        }
        inner.unwritten.remove(id);
        inner.requests.remove(id);
        Ok(())
    }

    // ── What has been seen ─────────────────────────────────────────────────

    /// Refuses an old version, and remembers a new one before it is used.
    pub fn check_version(
        &self,
        place: Place,
        name: &str,
        version: u64,
        hash: &str,
    ) -> Result<Result<(), Refusal>> {
        let mut inner = self.lock();
        let mut seen = inner.seen.clone();
        let versions = seen.versions(place);
        let highest = versions.get(name).map(|(v, h)| (*v, h.as_str()));
        match check_version(highest, version, hash) {
            Err(refusal) => return Ok(Err(refusal)),
            Ok(false) => return Ok(Ok(())),
            Ok(true) => versions.insert(name.into(), (version, hash.into())),
        };
        self.write("seen.json", &seen)?;
        inner.seen = seen;
        Ok(Ok(()))
    }

    /// The same for the list of Macs, of which there is one.
    pub fn check_macs(&self, version: u64, hash: &str) -> Result<Result<(), Refusal>> {
        let mut inner = self.lock();
        let highest = inner.seen.macs.as_ref().map(|(v, h)| (*v, h.as_str()));
        match check_version(highest, version, hash) {
            Err(refusal) => return Ok(Err(refusal)),
            Ok(false) => return Ok(Ok(())),
            Ok(true) => {}
        }
        let mut seen = inner.seen.clone();
        seen.macs = Some((version, hash.into()));
        // It may take someone out, so it counts before it is on the disk.
        inner.seen = seen;
        inner.macs_owed = true;
        Ok(Ok(()))
    }

    /// Of the newest list that was ever taken, 0 for none: once it is on the
    /// disk, as a person is told by this that someone is out for good.
    pub fn macs_version(&self) -> u64 {
        let inner = self.lock();
        let kept = inner.seen.macs.as_ref().filter(|_| !inner.macs_owed);
        kept.map_or(0, |m| m.0)
    }

    pub fn keep_macs(&self, bytes: &[u8]) -> Result<()> {
        let mut inner = self.lock();
        if inner.macs_owed {
            self.write("seen.json", &inner.seen)?;
            inner.macs_owed = false;
        }
        Ok(replace(&self.dir.join("macs.json"), bytes)?)
    }

    pub fn kept_macs(&self) -> Result<Option<Vec<u8>>> {
        read_bytes(&self.dir.join("macs.json"))
    }

    // ── Offers ─────────────────────────────────────────────────────────────

    /// What `offer` has signed, by name. It writes beside the program that runs.
    pub fn offers(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let named = files(&self.dir.join("offers"), "json")?;
        named
            .into_iter()
            .filter(|(name, _)| is_name(name))
            .map(|(name, path)| Ok((name, fs::read(path)?)))
            .collect()
    }

    /// What was taken back, as far as this folder knows. It all belongs to one
    /// organization: versions seen of one say nothing about another's.
    pub fn heard(&self, org: &str) -> Result<Heard> {
        let mut inner = self.lock();
        let Some(kept) = inner.seen.revoked.clone() else {
            return Ok(Heard::new(org));
        };
        let theirs = &kept.org;
        ensure!(
            theirs == org,
            "{} is from organization {theirs}, not {org}",
            self.dir.display()
        );
        let heard = kept.read().context("seen.json: not a layer's id")?;
        // It is there already: a start writes nothing, so a full disk is no
        // reason not to start.
        inner.heard = Some(heard.clone());
        Ok(heard)
    }

    /// The highest number of the organization's lists that is on the disk.
    pub fn heard_seq(&self) -> u64 {
        self.lock().seen.revoked.as_ref().map_or(0, |r| r.seq)
    }

    /// Keeps all of it, and says whether that was news.
    pub fn keep_heard(&self, heard: &Heard) -> Result<bool> {
        let mut inner = self.lock();
        if inner.heard.as_ref() == Some(heard) {
            return Ok(false);
        }
        let seen = Seen {
            revoked: Some(Kept::from(heard)),
            ..inner.seen.clone()
        };
        self.write("seen.json", &seen)?;
        inner.seen = seen;
        inner.heard = Some(heard.clone());
        Ok(true)
    }

    pub fn keep_object(&self, place: Place, name: &str, bytes: &[u8]) -> Result<()> {
        let path = self.objects(place).join(format!("{name}.json"));
        if fs::read(&path).is_ok_and(|old| old == bytes) {
            return Ok(());
        }
        Ok(replace(&path, bytes)?)
    }

    /// The signed objects kept, to be checked again like any other.
    pub fn kept_objects(&self, place: Place) -> Result<Vec<(String, Vec<u8>)>> {
        let all = files(&self.objects(place), "json")?;
        let named = all.into_iter().filter(|(name, _)| is_name(name));
        named
            .map(|(name, path)| Ok((name, fs::read(path)?)))
            .collect()
    }

    fn objects(&self, place: Place) -> PathBuf {
        self.dir.join("objects").join(place.as_str())
    }

    // ── Reports and alerts ─────────────────────────────────────────────────

    /// Signs a report and queues it, in its place in the chain.
    pub fn report(&self, kind: &str, data: Value) -> Result<()> {
        self.write_report(&mut self.lock(), kind, data)
    }

    fn sign_report(&self, inner: &Inner, kind: &str, data: &Value) -> Result<(Chain, Vec<u8>)> {
        let seq = inner.chain.seq + 1;
        let body = json!({
            "seq": seq, "prev": inner.chain.prev, "at": time::format(time::now()),
            "type": kind, "data": data,
        });
        let signed = self.keys.sign(RunnerKind::Report, &self.server, &body)?;
        let bytes = signed.to_string().into_bytes();
        if bytes.len() > MAX_BYTES {
            bail!("the report is too large");
        }
        let prev = hash(&signed)?;
        Ok((Chain { seq, prev }, bytes))
    }

    fn write_report(&self, inner: &mut Inner, kind: &str, data: Value) -> Result<()> {
        let (chain, bytes) = self.sign_report(inner, kind, &data)?;
        let seq = chain.seq;
        // The report first: `open` can work the chain out from it, and the
        // sender waits for the lock, so it can't be gone before then.
        replace(&self.report_path(seq, kind), &bytes)?;
        crash::point("report kept");
        if let Err(e) = self.write("chain.json", &chain) {
            // Or the next report would share its number.
            fs::remove_file(self.report_path(seq, kind))?;
            return Err(e);
        }
        inner.chain = chain;
        inner.reports_bytes += bytes.len() as u64;
        inner.reports.insert(seq, (kind.into(), bytes.len() as u64));
        // A long outage: old states go first, and the gap shows in the chain.
        while inner.reports.len() > MAX_UNSENT || inner.reports_bytes > MAX_UNSENT_BYTES {
            let state = inner.reports.iter().find(|(_, (kind, _))| kind == "state");
            let Some(seq) = state.or(inner.reports.iter().next()).map(|(seq, _)| *seq) else {
                break;
            };
            self.drop_report(inner, seq)?;
        }
        self.unsent.notify_one();
        Ok(())
    }

    fn report_path(&self, seq: u64, kind: &str) -> PathBuf {
        self.dir
            .join("reports")
            .join(format!("{seq:012}-{kind}.json"))
    }

    fn drop_report(&self, inner: &mut Inner, seq: u64) -> io::Result<()> {
        if let Some((kind, size)) = inner.reports.remove(&seq) {
            inner.reports_bytes -= size;
            fs::remove_file(self.report_path(seq, &kind))?;
        }
        Ok(())
    }

    /// The oldest report the store doesn't have.
    pub fn unsent_report(&self) -> Result<Option<(u64, Vec<u8>)>> {
        let inner = self.lock();
        let Some((seq, (kind, _))) = inner.reports.iter().next() else {
            return Ok(None);
        };
        Ok(Some((*seq, fs::read(self.report_path(*seq, kind))?)))
    }

    pub fn sent_report(&self, seq: u64) -> Result<()> {
        Ok(self.drop_report(&mut self.lock(), seq)?)
    }

    /// Takes every alert a workflow has right now, and reports what changed:
    /// alerts that are new (or now of another severity), and keys that are
    /// gone. Gives those two lists of keys. What is open is changed first: it is
    /// pushed even if the rest fails for want of room.
    pub fn alerts(&self, from: &str, alerts: &[Value]) -> Result<(Vec<String>, Vec<String>)> {
        let mut inner = self.lock();
        let mut current = BTreeMap::new();
        for a in alerts {
            let (Some(key), Some(severity)) = (a["key"].as_str(), a["severity"].as_str()) else {
                bail!("an alert has a key and a severity");
            };
            if current
                .insert(key.to_string(), severity.to_string())
                .is_some()
            {
                bail!("two alerts have the key {key}");
            }
        }
        // Signing checks their shape, so nothing odd is pushed either.
        self.sign_report(&inner, "alert", &json!({ "alerts": alerts, "cleared": [] }))?;
        let empty = BTreeMap::new();
        let not_in = |known: &BTreeMap<String, String>| -> Vec<Value> {
            let is_new = |a: &&Value| {
                let old = a["key"].as_str().and_then(|k| known.get(k));
                old.map(String::as_str) != a["severity"].as_str()
            };
            alerts.iter().filter(is_new).cloned().collect()
        };
        let now = inner.alerts.now.get(from).map_or(&[][..], Vec::as_slice);
        let changed = now.len() != alerts.len() || now.iter().any(|a| !same(a, &current));
        inner.alerts.now.insert(from.into(), alerts.to_vec());
        // Its words may change from look to look, which is no news.
        if changed {
            self.alerts_changed.notify_one();
        }
        let open = inner.alerts.open.get(from).unwrap_or(&empty);
        let new = not_in(open);
        let cleared: Vec<String> = open
            .keys()
            .filter(|k| !current.contains_key(*k))
            .cloned()
            .collect();
        let keys = new
            .iter()
            .filter_map(|a| Some(a["key"].as_str()?.to_string()))
            .collect();
        if new.is_empty() && cleared.is_empty() {
            if changed {
                self.write("alerts.json", &inner.alerts)?;
            }
            return Ok((keys, cleared));
        }
        // The report first: a crash in between repeats an alert, and the other
        // way round would lose it.
        self.write_report(
            &mut inner,
            "alert",
            json!({ "alerts": new, "cleared": cleared }),
        )?;
        inner.alerts.open.insert(from.into(), current);
        self.write("alerts.json", &inner.alerts)?;
        Ok((keys, cleared))
    }

    /// Whether the store has every result and report.
    pub fn all_sent(&self) -> bool {
        let inner = self.lock();
        inner.reports.is_empty() && inner.requests.values().all(|k| k.sent)
    }

    /// Every alert that is open, each with the workflow it is of. Not its detail:
    /// it has amounts and names, and those are for whoever may read the reports.
    pub fn open_alerts(&self) -> Vec<Value> {
        let inner = self.lock();
        let of = |(from, alerts): (&String, &Vec<Value>)| {
            let workflow = from.trim_start_matches('$').to_owned();
            alerts.clone().into_iter().map(move |mut a| {
                a["workflow"] = workflow.clone().into();
                a.as_object_mut().map(|a| a.remove("detail"));
                a
            })
        };
        inner.alerts.now.iter().flat_map(of).collect()
    }

    fn write(&self, name: &str, value: &impl Serialize) -> Result<()> {
        Ok(replace(&self.dir.join(name), &serde_json::to_vec(value)?)?)
    }

    fn state_of(&self, workflow: &str) -> Result<(PathBuf, BTreeMap<String, Value>)> {
        if !is_name(workflow) {
            bail!("not a workflow's name");
        }
        let path = self.dir.join("state").join(format!("{workflow}.json"));
        let state = read(&path)?.unwrap_or_default();
        Ok((path, state))
    }
}

/// Whether this alert is among these, keys with their severities.
fn same(alert: &Value, among: &BTreeMap<String, String>) -> bool {
    let known = alert["key"].as_str().and_then(|k| among.get(k));
    known.map(String::as_str) == alert["severity"].as_str()
}

/// Baklava's record of actions used once: the request's own file.
pub struct Taking<'a> {
    pub disk: &'a Disk,
    pub workflow: &'a str,
}

impl Used for Taking<'_> {
    type Error = anyhow::Error;

    fn record(&mut self, this: &Use<'_>) -> Result<Recorded> {
        let until = i64::try_from(this.keep_until)?;
        let new = self.disk.take(&this.id.to_string(), self.workflow, until)?;
        Ok(if new { Recorded::New } else { Recorded::Known })
    }
}

/// `state/set` is on the disk before the step ends, so another workflow, and
/// the next run after a crash, both see it.
impl StateStore for Disk {
    fn get(&self, workflow: &str, key: &str) -> Result<Option<Value>, StepError> {
        let _inner = self.lock();
        let state = self.state_of(workflow);
        Ok(state.map_err(state_error)?.1.remove(key))
    }

    fn set(&self, workflow: &str, key: &str, value: &Value) -> Result<(), StepError> {
        let _inner = self.lock();
        let (path, mut state) = self.state_of(workflow).map_err(state_error)?;
        state.insert(key.into(), value.clone());
        let bytes = serde_json::to_vec(&state).map_err(state_error)?;
        if bytes.len() > MAX_STATE {
            return Err(StepError::new(
                "state_too_large",
                "The workflow keeps over 1 MiB of state",
            ));
        }
        replace(&path, &bytes).map_err(|e| disk_failed(&e))
    }
}

/// Says so in the push, too: this is what `run-failed` tells.
pub fn disk_failed(e: &io::Error) -> StepError {
    let why = format!("The runner's disk can't be written: {}", e.kind());
    StepError::new("disk_failed", why)
}

fn state_error<E>(_: E) -> StepError {
    StepError::new("state_failed", "The state could not be read or written")
}

impl Request {
    fn known(&self) -> Known {
        Known {
            exp: self.exp,
            refused: self.result["body"]["status"] == "refused",
            sent: self.sent,
        }
    }
}

/// A value with its null fields left out, since signed JSON has no null.
pub fn without_nulls(v: &Value) -> Option<Value> {
    match v {
        Value::Null => None,
        Value::Object(o) => {
            let kept = o
                .iter()
                .filter_map(|(k, v)| Some((k.clone(), without_nulls(v)?)));
            Some(Value::Object(kept.collect()))
        }
        // Dropping an item would move the others, so signing refuses it.
        Value::Array(a) => Some(
            a.iter()
                .map(|v| without_nulls(v).unwrap_or(Value::Null))
                .collect(),
        ),
        v => Some(v.clone()),
    }
}

pub fn now() -> i64 {
    time::now().unix_timestamp()
}

// ── Files ──────────────────────────────────────────────────────────────────

fn options() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.write(true).mode(0o600);
    o
}

fn make_dir(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    let made = builder.recursive(true).mode(0o700).create(dir);
    made.with_context(|| dir.display().to_string())
}

fn sync_dir(file: &Path) -> io::Result<()> {
    match file.parent() {
        Some(dir) => File::open(dir)?.sync_all(),
        None => Ok(()),
    }
}

/// Writes what is public where others may read it.
pub fn write_public(path: &Path, text: &str) -> io::Result<()> {
    // A full disk must not stop a start that has nothing new to say.
    if fs::read(path).is_ok_and(|old| old == text.as_bytes()) {
        return Ok(());
    }
    replace(path, text.as_bytes())?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))
}

/// Replaces a file whole, and returns once the disk has it.
fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut file = options().create(true).truncate(true).open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&tmp, path)?;
    sync_dir(path)
}

/// Reads a JSON file. None: there is no such file. One that doesn't parse is
/// an error, since forgetting what it held could let something run twice.
fn read_bytes(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        bytes => Ok(Some(bytes.with_context(|| path.display().to_string())?)),
    }
}

fn read<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        bytes => {
            let at = || path.display().to_string();
            Ok(Some(
                serde_json::from_slice(&bytes.with_context(at)?).with_context(at)?,
            ))
        }
    }
}

/// The files with this extension, by name without it, in order.
fn files(dir: &Path, extension: &str) -> Result<BTreeMap<String, PathBuf>> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == extension)
            && let Some(name) = path.file_stem().and_then(|n| n.to_str())
        {
            out.insert(name.to_string(), path);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(i: usize) -> String {
        format!("{i:032x}")
    }

    fn disk(name: &str) -> Disk {
        let dir = std::env::temp_dir().join(format!("strut-run-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Disk::init(&dir).unwrap();
        Disk::open(&dir, "lsp").unwrap()
    }

    fn sent(d: &Disk) {
        for (id, result) in d.unsent_results() {
            d.sent_result(&id, &result).unwrap();
        }
    }

    /// Whoever has the store's token can write ids nobody signed.
    #[test]
    fn junk_leaves_room_for_a_real_request() {
        let d = disk("junk");
        for i in 0..MAX_REQUESTS + 5 {
            d.refuse(&id(i), None, &Problem::new("bad", "x")).unwrap();
        }
        assert!(!d.is_full());
        assert!(d.take(&id(9_999_999), "rescue", now() + 600).unwrap());
        assert!(d.lock().requests.len() <= MAX_REQUESTS + 1);
        fs::remove_dir_all(d.dir()).unwrap();
    }

    #[test]
    fn what_was_heard_is_read_back_whole() {
        let d = disk("heard");
        let layer = |n: u8| Id::parse(&format!("{n:02x}").repeat(32)).unwrap();
        let mut heard = d.heard("test").unwrap();
        assert!(d.keep_heard(&heard).unwrap());
        (heard.revoked.seq, heard.revoked.from) = (7, 1_797_000_000);
        for n in 1..4 {
            heard.revoked.ids.insert(layer(n), u64::from(n));
        }
        heard.one_by_one.insert(layer(2), vec![layer(8), layer(9)]);
        heard.one_by_one.insert(layer(3), vec![]);
        assert!(d.keep_heard(&heard).unwrap() && !d.keep_heard(&heard).unwrap());
        let dir = d.dir().to_path_buf();
        drop(d);
        let d = Disk::open(&dir, "lsp").unwrap();
        assert_eq!((d.heard("test").unwrap(), d.heard_seq()), (heard, 7));
        assert!(d.heard("another").is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Nor can someone who may only look use the place up with real runs.
    #[test]
    fn old_runs_make_room() {
        let d = disk("runs");
        let run = |i: usize, exp: i64| {
            assert!(d.take(&id(i), "state", exp).unwrap());
            d.finish(&id(i), "state", &Outcome::Done(json!({})))
                .unwrap();
        };
        run(0, now() - 2 * HOUR);
        run(1, now() - 29 * DAY);
        run(2, now() - 31 * DAY);
        sent(&d);
        d.prune().unwrap();
        assert!(
            d.knows(&id(0)) && d.knows(&id(1)),
            "kept while there is room"
        );
        assert!(!d.knows(&id(2)), "for a month");
        for i in 2..MAX_REQUESTS {
            run(i, now());
        }
        assert!(d.is_full());
        sent(&d);
        d.prune().unwrap();
        assert!(!d.is_full() && !d.knows(&id(0)));
        // One that could still be valid is never forgotten.
        assert!(d.knows(&id(2)));
        // And were the clock set back now, what was forgotten doesn't run again.
        let dir = d.dir().to_path_buf();
        drop(d);
        let d = Disk::open(&dir, "lsp").unwrap();
        assert!(!d.knows(&id(0)));
        assert!(!d.take(&id(0), "state", now() - 2 * HOUR - 60).unwrap());
        assert!(d.take(&id(MAX_REQUESTS), "state", now() - HOUR).unwrap());
        fs::remove_dir_all(d.dir()).unwrap();
    }
}
