//! The loop: read the store, check what is there, run it, say how it went.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use baklava::{Id, NotRecorded};
use serde_json::{Value, json};
use sr_core::{
    Engine, Grant, Limits, RunOptions, Schedule, Secret, Secrets, StateGet, StateSet, Step,
    StepError, UnitLimits,
};
use sr_trust::json::{is_hash, is_id, is_name};
use sr_trust::store::MAX_LIST;
use sr_trust::{
    Code, Heard, Level, Macs, Refusal, RunnerKind, SealedSecret, Standing, Workflow, time,
};

use crate::config::Config;
use crate::crash;
use crate::disk::{self, Disk, Outcome, Place, Problem, Taking};
use crate::log::{Log, RunEvents};
use crate::packages::Packages;
use crate::steps::{Alert, Report};

/// How often workflows, secrets and revocations are read when no request
/// asks for it sooner.
const SYNC: Duration = Duration::from_secs(15);
const MAX_REQUESTS_AT_ONCE: usize = 8;
const MAX_NAMES: usize = 200;
const MAX_PAGES: usize = 100;
/// Objects refused that are remembered, so as not to be told again. Past this
/// many in one folder no more are told: they are junk.
const MAX_REFUSED: usize = 10_000;

pub struct Runner {
    pub config: Config,
    pub disk: Arc<Disk>,
    engine: Arc<Engine>,
    /// `ids` in `info`: who the runner is to what each package manages.
    ids: BTreeMap<String, String>,
    log: Arc<Log>,
    live: Mutex<Live>,
    info: AtomicBool,
    stopping: AtomicBool,
    /// Runs someone asked for that are going on now.
    asked: AtomicUsize,
}

/// What may run now, as last read.
struct Live {
    workflows: BTreeMap<String, Loaded>,
    secrets: BTreeMap<String, Standing<SealedSecret>>,
    macs: Option<Standing<Macs>>,
    /// The offers the store has, by name.
    offered: BTreeMap<String, Vec<u8>>,
    heard: Heard,
    schedule: Schedule,
    /// The bytes behind each object in use, so it is read only once.
    accepted: HashMap<(&'static str, String), Vec<u8>>,
    /// Why each object was last refused, by folder and name, so it is told
    /// only once.
    refused: HashMap<&'static str, HashMap<String, String>>,
    /// The last name looked at in a folder with too many for one look.
    looked: HashMap<&'static str, String>,
    /// How each scheduled workflow last ended, to report only a change.
    ended: HashMap<String, String>,
}

struct Loaded {
    signed: Arc<Standing<Workflow>>,
    flow: Arc<sr_core::Workflow>,
}

/// Opens a run's secrets, by the rules of its manifest and their own.
struct RunSecrets {
    runner: Arc<Runner>,
    allowed: Vec<String>,
}

impl Secrets for RunSecrets {
    fn open(&self, name: &str, step_kind: &str) -> Result<Secret, StepError> {
        let no = |m: &str| StepError::new("secret_refused", m);
        if !self.allowed.iter().any(|a| a == name) {
            return Err(no("The workflow's manifest doesn't list that secret"));
        }
        let live = self.runner.live();
        let secret = live
            .secrets
            .get(name)
            .ok_or_else(|| no("The server doesn't have that secret"))?;
        let told = |r: Refusal| StepError::new(r.code.as_str(), r.detail);
        let reader = &self.runner.config.reader;
        reader
            .check_again(secret, time::unix(), &live.heard.revoked)
            .map_err(told)?;
        let value = secret
            .open(self.runner.disk.keys(), step_kind)
            .map_err(told)?;
        Ok(Secret::new(value.to_string(), secret.binding.clone()))
    }
}

impl Runner {
    pub fn new(config: Config, disk: Disk, packages: Packages) -> Result<Arc<Self>> {
        let disk = Arc::new(disk);
        // From the first start on, the folder is this organization's.
        let heard = disk.heard(config.reader.org())?;
        disk.keep_heard(&heard)?;
        disk.keep_trust(&config.reader.trust_id())?;
        let mut steps: Vec<Arc<dyn Step>> = vec![
            Arc::new(StateGet(disk.clone())),
            Arc::new(StateSet(disk.clone())),
            Arc::new(Report(disk.clone())),
            Arc::new(Alert {
                disk: disk.clone(),
                push: config.push_url.is_some(),
            }),
        ];
        steps.extend(packages.steps);
        let runner = Arc::new(Self {
            engine: Arc::new(Engine::new(steps, Limits::default())),
            ids: packages.ids,
            log: Arc::new(Log::new(disk.dir().join("runs.log"))),
            live: Mutex::new(Live {
                workflows: BTreeMap::new(),
                secrets: BTreeMap::new(),
                macs: None,
                offered: BTreeMap::new(),
                heard,
                schedule: Schedule::default(),
                accepted: HashMap::new(),
                refused: HashMap::new(),
                looked: HashMap::new(),
                ended: HashMap::new(),
            }),
            config,
            disk,
            info: AtomicBool::new(true),
            stopping: AtomicBool::new(false),
            asked: AtomicUsize::new(0),
        });
        // Start from the copies on the disk, so an outage doesn't matter.
        // They are checked in full, as if they came from the store.
        for place in [Place::Secrets, Place::Workflows] {
            for (name, bytes) in runner.disk.kept_objects(place)? {
                // One that can't be taken stops neither the others nor the start.
                if let Err(e) = runner.consider(place, &name, bytes) {
                    eprintln!("{} {name} can't be used: {e}", place.as_str());
                }
            }
        }
        if let Some(bytes) = runner.disk.kept_macs()?
            && let Err(e) = runner.consider_macs(bytes)
        {
            eprintln!("the list of Macs can't be used: {e}");
        }
        runner.let_in();
        Ok(runner)
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn info_changed(&self) {
        self.info.store(true, Ordering::SeqCst);
        self.disk.unsent.notify_one();
    }

    /// `info.json`, signed, if it changed since it was last taken.
    pub fn unsent_info(&self) -> Result<Option<Value>> {
        if !self.info.swap(false, Ordering::SeqCst) {
            return Ok(None);
        }
        let keys = self.disk.keys();
        let live = self.live();
        let workflows = live.workflows.values().map(|l| -> &Workflow { &l.signed });
        let body = keys.info(
            &self.ids,
            workflows,
            self.disk.heard_seq(),
            self.disk.macs_version(),
            time::now(),
        );
        Ok(Some(keys.sign(
            RunnerKind::Info,
            self.config.reader.server(),
            &body,
        )?))
    }

    // ── Reading the store ──────────────────────────────────────────────────

    /// Reads the store until told to stop.
    pub async fn poll(self: Arc<Self>) {
        let mut synced: Option<Instant> = None;
        let mut down = false;
        while !self.stopping() {
            let polled = self.poll_once(&mut synced).await;
            if let Err(e) = &polled
                && !down
            {
                eprintln!("the store can't be read or taken in, scheduled runs go on: {e}");
            }
            if polled.is_ok() && down {
                println!("the store can be read again");
            }
            down = polled.is_err();
            tokio::time::sleep(Duration::from_secs(self.config.poll_seconds)).await;
        }
    }

    async fn poll_once(self: &Arc<Self>, synced: &mut Option<Instant>) -> Result<()> {
        // Listed before the workflows are read: whoever signs a request has
        // seen its workflow in the store, so we will too.
        let ids: Vec<_> = self.names("requests", is_id).await?;
        if self.has_new_offer()? {
            self.disk.unsent.notify_one();
        }
        let new: Vec<_> = ids.into_iter().filter(|id| !self.disk.knows(id)).collect();
        let due = !new.is_empty() || synced.is_none_or(|t| t.elapsed() > SYNC);
        let heard = match due {
            true => self.sync_revoked().await,
            false => Ok(()),
        };
        // At once, whatever goes wrong before or after. It counts already.
        // Until it is on the disk it stops every run, but no refusal.
        let kept = self.keep_heard(&self.live().heard);
        heard?;
        if due {
            self.sync().await?;
            *synced = Some(Instant::now());
        }
        for id in new {
            if self.disk.is_full() {
                self.disk.prune()?;
            }
            // The rest at the next look, which first hears what is revoked by
            // then: a long queue must not keep that waiting.
            let late = synced.is_none_or(|t| t.elapsed() > SYNC);
            if self.stopping() || self.disk.is_full() || late {
                break;
            }
            let key = self.key(&format!("requests/{id}"));
            match self.config.store.get(&key).await {
                Ok(Some(bytes)) => self.request(&id, &bytes)?,
                Ok(None) => {}
                // An object the store itself makes unreadable, not an outage.
                Err(e) if e.code == Code::TooLarge => self.disk.refuse(&id, None, &(&e).into())?,
                Err(e) => return Err(e.into()),
            }
        }
        kept
    }

    fn key(&self, rest: &str) -> String {
        format!("servers/{}/{rest}.json", self.config.reader.server())
    }

    /// The names of the objects in one folder, paged to the end.
    async fn names(&self, folder: &str, ok: fn(&str) -> bool) -> Result<Vec<String>> {
        let prefix = format!("servers/{}/{folder}/", self.config.reader.server());
        let mut names = Vec::new();
        let mut after: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let page = self
                .config
                .store
                .list(&prefix, after.as_deref(), MAX_LIST)
                .await?;
            let named = page
                .iter()
                .filter_map(|k| k.strip_prefix(&prefix)?.strip_suffix(".json"));
            names.extend(named.filter(|n| ok(n)).map(String::from));
            if page.len() < MAX_LIST {
                break;
            }
            after = page.last().cloned();
        }
        Ok(names)
    }

    /// As many of a folder's names as one look takes, going on where the last
    /// one ended. So junk can keep a good object waiting, and not hide it.
    fn turn(&self, folder: &'static str, mut names: Vec<String>) -> Vec<String> {
        if names.len() <= MAX_NAMES {
            return names;
        }
        names.sort();
        let looked = &mut self.live().looked;
        let last = looked.entry(folder).or_default();
        let next = names.partition_point(|n| n <= last);
        names.rotate_left(next);
        names.truncate(MAX_NAMES);
        last.clone_from(&names[MAX_NAMES - 1]);
        names
    }

    /// Reads secrets and workflows. Revocations came first, so nothing revoked
    /// is taken after them. An object that is gone from the store proves
    /// nothing: what we have stays.
    async fn sync(&self) -> Result<()> {
        for place in [Place::Secrets, Place::Workflows] {
            let names = self.names(place.as_str(), is_name).await?;
            for name in self.turn(place.as_str(), names) {
                let key = self.key(&format!("{}/{name}", place.as_str()));
                match self.config.store.get(&key).await {
                    Ok(Some(bytes)) => self.consider(place, &name, bytes)?,
                    Ok(None) => {}
                    Err(e) if e.code == Code::TooLarge => {
                        self.object_refused(place.as_str(), &name, &(&e).into())
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        if self.config.macs_file.is_some() {
            let read = match self.config.store.get(&self.key("macs")).await {
                Ok(Some(bytes)) => self.consider_macs(bytes),
                Ok(None) => Ok(()),
                Err(e) if e.code == Code::TooLarge => {
                    self.object_refused("macs", "", &(&e).into());
                    Ok(())
                }
                Err(e) => Err(e.into()),
            };
            self.let_in();
            read?;
        }
        Ok(())
    }

    /// Takes a list of Macs into use, if everything about it is right.
    fn consider_macs(&self, bytes: Vec<u8>) -> Result<()> {
        let at = ("macs", String::new());
        let mut live = self.live();
        if live.accepted.get(&at) == Some(&bytes) {
            return Ok(());
        }
        let read = self
            .config
            .reader
            .macs(&bytes, time::unix(), &live.heard.revoked);
        let taken = match read {
            Ok(macs) => self
                .disk
                .check_macs(macs.version, &macs.hash)?
                .map(|()| macs),
            Err(e) => Err(e),
        };
        match taken {
            Ok(macs) => {
                // It counts already, also when the disk is full.
                println!("using a list of {} Macs", macs.macs.len());
                live.macs = Some(macs);
                drop(live);
                // Until it is written, it is looked at again.
                self.disk.keep_macs(&bytes)?;
                self.info_changed();
                self.live().accepted.insert(at, bytes);
            }
            Err(e) => {
                drop(live);
                self.object_refused(at.0, "", &(&e).into());
            }
        }
        Ok(())
    }

    /// Tells the door who may use the tunnel. Nobody, once whoever signed the
    /// list may not any more.
    fn let_in(&self) {
        let Some(file) = &self.config.macs_file else {
            return;
        };
        let live = self.live();
        let good = live.macs.as_ref().filter(|macs| {
            let reader = &self.config.reader;
            let still = reader.check_again(macs, time::unix(), &live.heard.revoked);
            still.is_ok()
        });
        let lines = good.map_or_else(String::new, |macs| macs.lines());
        if let Err(e) = disk::write_public(file, &lines) {
            eprintln!("the door can't be told of the Macs: {e}");
        }
    }

    // ── Offers ─────────────────────────────────────────────────────────────

    fn has_new_offer(&self) -> Result<bool> {
        let offers = self.disk.offers()?;
        let live = self.live();
        Ok(offers.iter().any(|(n, o)| live.offered.get(n) != Some(o)))
    }

    /// The offers the store doesn't have.
    pub fn unsent_offers(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let mut offers = self.disk.offers()?;
        let live = self.live();
        offers.retain(|(n, o)| live.offered.get(n) != Some(o));
        Ok(offers)
    }

    pub fn sent_offer(&self, name: String, offer: Vec<u8>) {
        self.live().offered.insert(name, offer);
    }

    /// The store may have lost them.
    pub fn offers_again(&self) {
        self.live().offered.clear();
    }

    /// The organization's list, then each permission taken back by itself.
    async fn sync_revoked(&self) -> Result<()> {
        if let Some(bytes) = self.config.store.get(&self.key("revoked")).await? {
            self.revoked_list(bytes);
        }
        let mut names = self.names("revokes", is_hash).await?;
        {
            let live = self.live();
            let known = &live.heard.revoked.ids;
            names.retain(|n| Id::parse(n).is_some_and(|id| !known.contains_key(&id)));
        }
        for id in self.turn("revokes", names) {
            let key = self.key(&format!("revokes/{id}"));
            match self.config.store.get(&key).await {
                Ok(Some(bytes)) => self.revoke(&id, &bytes),
                Ok(None) => {}
                Err(e) if e.code == Code::TooLarge => {
                    self.object_refused("revokes", &id, &(&e).into())
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Puts what was heard on the disk. Only then does `info` say so: a restart
    /// would forget the rest, and the store need not say it twice.
    fn keep_heard(&self, heard: &Heard) -> Result<()> {
        if self.disk.keep_heard(heard)? {
            self.info_changed();
        }
        Ok(())
    }

    fn revoked_list(&self, bytes: Vec<u8>) {
        let at = ("revoked", String::new());
        let mut live = self.live();
        if live.accepted.get(&at) == Some(&bytes) {
            return;
        }
        if let Err(e) = live.heard.list(&self.config.reader, &bytes, time::unix()) {
            drop(live);
            self.object_refused(at.0, "", &(&e).into());
        } else {
            live.accepted.insert(at, bytes);
        }
    }

    fn revoke(&self, id: &str, bytes: &[u8]) {
        // A statement of its own: what follows takes the lock again.
        let taken = self.live().heard.one(&self.config.reader, id, bytes);
        match taken {
            Ok(true) => println!("permission {id} was taken back"),
            Ok(false) => {}
            Err(e) => self.object_refused("revokes", id, &(&e).into()),
        }
    }

    /// Takes a workflow or a secret into use, if everything about it is right.
    fn consider(&self, place: Place, name: &str, bytes: Vec<u8>) -> Result<()> {
        let at = (place.as_str(), name.to_string());
        if self.live().accepted.get(&at) == Some(&bytes) {
            return Ok(());
        }
        let taken = match place {
            Place::Workflows => self.take_workflow(name, &bytes)?,
            Place::Secrets => self.take_secret(name, &bytes)?,
        };
        if let Err(why) = taken {
            self.object_refused(at.0, name, &why);
            return Ok(());
        }
        self.disk.keep_object(place, name, &bytes)?;
        println!("using {} {name}", place.as_str().trim_end_matches('s'));
        let mut live = self.live();
        if let Some(refused) = live.refused.get_mut(at.0) {
            refused.remove(name);
        }
        live.accepted.insert(at, bytes);
        Ok(())
    }

    fn take_workflow(&self, name: &str, bytes: &[u8]) -> Result<Result<(), Problem>> {
        let mut live = self.live();
        let signed =
            match self
                .config
                .reader
                .workflow(name, bytes, time::unix(), &live.heard.revoked)
            {
                Ok(w) => w,
                Err(e) => return Ok(Err((&e).into())),
            };
        let flow = match self.engine.load(&signed.yaml) {
            Ok(f) => f,
            Err(e) => return Ok(Err(Problem::new("bad_yaml", &e))),
        };
        if flow.name != name {
            return Ok(Err(Problem::new("bad_yaml", "The YAML has another name")));
        }
        let listed = &signed.manifest.steps;
        if let Some(s) = flow
            .step_types()
            .into_iter()
            .find(|s| !listed.iter().any(|l| l == s))
        {
            let why = format!("The manifest doesn't list the step {s}");
            return Ok(Err(Problem::new("bad_manifest", &why)));
        }
        if let Err(why) = self.check_steps(&signed) {
            return Ok(Err(Problem::new("bad_manifest", &why)));
        }
        if let Err(why) = self.check_limits(&signed.limits) {
            return Ok(Err(why));
        }
        if let Err(e) =
            self.disk
                .check_version(Place::Workflows, name, signed.version, &signed.hash)?
        {
            return Ok(Err((&e).into()));
        }
        let every = signed.manifest.every.map(Duration::from_secs);
        live.schedule.set(name, every, Instant::now());
        let (signed, flow) = (Arc::new(signed), Arc::new(flow));
        live.workflows.insert(name.into(), Loaded { signed, flow });
        drop(live);
        self.info_changed();
        Ok(Ok(()))
    }

    /// What the manifest says of its steps, against what they are.
    fn check_steps(&self, signed: &Workflow) -> Result<(), String> {
        let m = &signed.manifest;
        for step in &m.steps {
            // An agent that may only look can't be handed more by a
            // mislabelled workflow.
            if !self.engine.looks(step) && m.level == Level::Look {
                return Err(format!("{step} is not for a look workflow"));
            }
            // Nor a person be shown less than what would happen.
            if self.engine.looks(step) == m.does.contains_key(step) {
                return Err(format!(
                    "`does` must name each step that changes something, and no other: see {step}"
                ));
            }
        }
        Ok(())
    }

    /// A limit no step here counts is one nobody would keep to.
    fn check_limits(&self, limits: &UnitLimits) -> Result<(), Problem> {
        match limits.keys().find(|unit| !self.engine.counts(unit)) {
            Some(unit) => {
                let why = format!("This server has no step that keeps to a limit on {unit}");
                Err(Problem::new("unknown_limit", &why))
            }
            None => Ok(()),
        }
    }

    fn take_secret(&self, name: &str, bytes: &[u8]) -> Result<Result<(), Problem>> {
        let mut live = self.live();
        let secret = match self
            .config
            .reader
            .secret(name, bytes, time::unix(), &live.heard.revoked)
        {
            Ok(s) => s,
            Err(e) => return Ok(Err((&e).into())),
        };
        if let Err(e) =
            self.disk
                .check_version(Place::Secrets, name, secret.version, &secret.hash)?
        {
            return Ok(Err((&e).into()));
        }
        live.secrets.insert(name.into(), secret);
        Ok(Ok(()))
    }

    /// Reports an object that was refused, once for each reason. A disk with no
    /// room for the report is no reason to stop: what comes after it in the
    /// store may be a permission taken back.
    fn object_refused(&self, folder: &'static str, name: &str, why: &Problem) {
        let reason = format!("{}: {}", why.code, why.message);
        {
            let mut live = self.live();
            let refused = live.refused.entry(folder).or_default();
            let many = refused.len() >= MAX_REFUSED && !refused.contains_key(name);
            if many || refused.insert(name.into(), reason.clone()).as_ref() == Some(&reason) {
                return;
            }
        }
        eprintln!("refused {folder}/{name}: {reason}");
        let mut data = json!({ "error": why.json() });
        if folder == Place::Workflows.as_str() {
            data["workflow"] = name.into();
        } else {
            let message = format!("{folder} {name}: {}", why.message);
            data["error"] = Problem::new(&why.code, &message).json();
        }
        if let Err(e) = self.disk.report("refused", data) {
            eprintln!("that can't be reported: {e}");
        }
    }

    // ── Running ────────────────────────────────────────────────────────────

    /// Runs a request, refuses it, or leaves it for the next look when its
    /// workflow is busy.
    fn request(self: &Arc<Self>, id: &str, bytes: &[u8]) -> Result<()> {
        let mut live = self.live();
        let all = live.workflows.iter();
        let all = all.map(|(name, l)| (name.clone(), l.signed.clone()));
        let reader = &self.config.reader;
        let request =
            match reader.request(id, bytes, time::unix(), &live.heard.revoked, all.collect()) {
                Ok(Some(r)) => r,
                // More of a group has to sign it. It is looked at again until it
                // is over, and then refused.
                Ok(None) => return Ok(()),
                Err(e) => {
                    drop(live);
                    eprintln!("refused request {id}: {e}");
                    return self.disk.refuse(id, None, &(&e).into());
                }
            };
        let workflow = request.run().workflow.name.clone();
        if self.asked.load(Ordering::SeqCst) >= MAX_REQUESTS_AT_ONCE {
            return Ok(());
        }
        let Some(loaded) = live.workflows.get(&workflow) else {
            return Ok(());
        };
        if let Err(why) = self.check_limits(&request.run().limits) {
            drop(live);
            eprintln!("refused request {id}: {}", why.message);
            return self.disk.refuse(id, Some(&workflow), &why);
        }
        let flow = loaded.flow.clone();
        self.keep_heard(&live.heard)?;
        if !live.schedule.begin(&workflow, None) {
            return Ok(());
        }
        drop(live);

        let mut taking = Taking {
            disk: &self.disk,
            workflow: &workflow,
        };
        let run = match request.record(time::unix(), &mut taking) {
            Ok(run) => run,
            Err(no) => {
                self.live().schedule.end(&workflow);
                return self.not_recorded(id, &workflow, no);
            }
        };
        println!("running {workflow} for {}, request {id}", run.who);
        self.asked.fetch_add(1, Ordering::SeqCst);
        let (this, id) = (self.clone(), id.to_string());
        tokio::spawn(async move {
            let secrets = run.workflow.manifest.secrets.clone();
            let outcome = this
                .run(&flow, run.input.into(), id.clone(), run.limits, secrets)
                .await;
            if let Err(e) = this.disk.finish(&id, &workflow, &outcome) {
                eprintln!("the result of {id} can't be kept: {e}");
            }
            println!("{workflow}, request {id}: {}", outcome.word());
            this.live().schedule.end(&workflow);
            this.asked.fetch_sub(1, Ordering::SeqCst);
        });
        Ok(())
    }

    /// The last check of a request, just before it would run, said no.
    fn not_recorded(&self, id: &str, workflow: &str, no: NotRecorded<anyhow::Error>) -> Result<()> {
        match no {
            // The first use has the answer, and it stays.
            NotRecorded::Refused(r) if r.code == baklava::Code::AlreadyUsed => Ok(()),
            NotRecorded::Refused(r) => {
                let why = Refusal::from(r);
                self.disk.refuse(id, Some(workflow), &(&why).into())
            }
            NotRecorded::Failed(e) => {
                // Nothing ran, and with its id used up nothing will.
                if self.disk.knows(id) {
                    let why = Problem::new("disk_failed", "The runner could not write to its disk");
                    self.disk.finish(id, workflow, &Outcome::Failed(why))?;
                }
                Err(e)
            }
        }
    }

    async fn run(
        self: &Arc<Self>,
        flow: &Arc<sr_core::Workflow>,
        input: Value,
        run_id: String,
        limits: UnitLimits,
        allowed: Vec<String>,
    ) -> Outcome {
        crash::point("before the run");
        let options = RunOptions {
            run_id: run_id.clone(),
            grant: Grant::new(limits),
            secrets: Arc::new(RunSecrets {
                runner: self.clone(),
                allowed,
            }),
            log: Arc::new(RunEvents {
                log: self.log.clone(),
                run_id,
            }),
        };
        let (engine, flow) = (self.engine.clone(), flow.clone());
        // In a task of its own, so that even a panic has an outcome.
        match tokio::spawn(async move { engine.run(&flow, &input, options).await }).await {
            Ok(Ok(output)) => Outcome::Done(output),
            Ok(Err(e)) => Outcome::Failed((&e.error).into()),
            Err(_) => Outcome::Unknown,
        }
    }

    /// Starts scheduled runs until told to stop. It needs nothing from the
    /// store, so an outage there doesn't reach it.
    pub async fn schedule(self: Arc<Self>) {
        let mut pruned: Option<Instant> = None;
        let mut told: Option<Instant> = None;
        while !self.stopping() {
            // Here, where no store is needed: a list ends, whatever that does.
            if told.is_none_or(|t| t.elapsed() > Duration::from_secs(5)) {
                self.let_in();
                told = Some(Instant::now());
            }
            // Not in the `for` itself, which would hold the lock all through.
            let due = self.live().schedule.due(Instant::now());
            for name in due {
                if let Err(e) = self.scheduled(&name) {
                    eprintln!("the scheduled run of {name} can't start: {e}");
                }
            }
            if pruned.is_none_or(|t| t.elapsed() > Duration::from_secs(3600)) {
                if let Err(e) = self.disk.prune() {
                    eprintln!("old requests can't be removed: {e}");
                }
                pruned = Some(Instant::now());
            }
            self.disk.write_again();
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    fn scheduled(self: &Arc<Self>, name: &str) -> Result<()> {
        let mut live = self.live();
        let loaded = live.workflows.get(name).context("it is not loaded")?;
        let (now, reader) = (time::unix(), &self.config.reader);
        // The signed workflow is the authority, for as long as it is good.
        if let Err(e) = reader.check_again(&loaded.signed, now, &live.heard.revoked) {
            // Tried again at its next turn: a clock that was wrong gets right.
            if live.schedule.begin(name, Some(Instant::now())) {
                live.schedule.end(name);
            }
            drop(live);
            let title = format!("The scheduled check \"{name}\" has stopped");
            return self.ended(name, &Outcome::Refused((&e).into()), &title);
        }
        let limits = loaded.signed.limits.clone();
        let (flow, secrets) = (loaded.flow.clone(), loaded.signed.manifest.secrets.clone());
        if !live.schedule.begin(name, Some(Instant::now())) {
            return Ok(());
        }
        drop(live);
        let (this, name) = (self.clone(), name.to_string());
        tokio::spawn(async move {
            let run_id = scheduled_id(&name, now);
            let outcome = this.run(&flow, json!({}), run_id, limits, secrets).await;
            let title = format!("The scheduled check \"{name}\" is failing");
            if let Err(e) = this.ended(&name, &outcome, &title) {
                eprintln!("the outcome of {name} can't be reported: {e}");
            }
            this.live().schedule.end(&name);
        });
        Ok(())
    }

    /// Reports how a scheduled run ended if that is news, and keeps an alert
    /// open while it isn't `done`: a check that can't run sees nothing.
    fn ended(&self, name: &str, outcome: &Outcome, title: &str) -> Result<()> {
        let problem = match outcome {
            Outcome::Done(_) => None,
            Outcome::Failed(e) | Outcome::Refused(e) => Some(e.clone()),
            Outcome::Unknown => Some(Problem::new("crashed", "The run crashed")),
        };
        let word = match &problem {
            None => "done".into(),
            Some(e) => format!("{} ({}: {})", outcome.word(), e.code, e.message),
        };
        let alert = problem.as_ref().map(|e| {
            json!({ "key": format!("run-failed:{name}"), "severity": "high", "title": title, "detail": e.message })
        });
        let alerts: Vec<_> = alert.into_iter().collect();
        // `$` can't be in a workflow's name, so these never mix with its own.
        let from = format!("${name}");
        let alerted = self
            .disk
            .alerts(&from, &alerts, self.config.push_url.is_some());
        if self.live().ended.get(name) != Some(&word) {
            println!("{name}, scheduled: {word}");
            let mut data = json!({ "workflow": name, "status": outcome.word() });
            if let Some(e) = &problem {
                data["error"] = e.json();
            }
            self.disk.report("run", data)?;
            self.live().ended.insert(name.into(), word);
        }
        alerted.map(|_| ())
    }

    // ── Stopping ───────────────────────────────────────────────────────────

    fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// Starts nothing more, and waits for the runs someone asked for.
    pub async fn stop(&self, at_most: Duration) {
        self.stopping.store(true, Ordering::SeqCst);
        let started = Instant::now();
        while self.asked.load(Ordering::SeqCst) > 0 && started.elapsed() < at_most {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

impl Outcome {
    fn word(&self) -> &'static str {
        match self {
            Outcome::Done(_) => "done",
            Outcome::Failed(_) => "failed",
            Outcome::Refused(_) => "refused",
            Outcome::Unknown => "unknown",
        }
    }
}

fn scheduled_id(name: &str, now: u64) -> String {
    format!("{name}-{now}")
}
