//! What the runner signs: `info`, reports, results and offers. And its keys.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use baklava::{Alg, PublicKey};
use ed25519_dalek::{Signer as _, SigningKey};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::app::Level;
use crate::error::{Code, Refusal, Result, refuse};
use crate::json::{self, Fields, is_hash, is_hex, is_id, is_label, is_name, is_plain};
use crate::workflow::Workflow;
use crate::{Time, seal};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunnerKind {
    Info,
    Report,
    Result,
    /// A credential it was given, for a person to approve.
    Offer,
}

impl RunnerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RunnerKind::Info => "info",
            RunnerKind::Report => "report",
            RunnerKind::Result => "result",
            RunnerKind::Offer => "offer",
        }
    }
}

/// The runner's own keys: one signs what it reports, one opens secrets, and
/// one makes a key for each package.
#[derive(Clone, Debug)]
pub struct RunnerKeys {
    /// The seed of an Ed25519 key.
    sign: SecretBytes,
    /// An X25519 key. Only its bytes are kept here.
    pub(crate) seal: SecretBytes,
    /// Never used itself: `package_key` makes a key from it for each package.
    packages: SecretBytes,
}

#[derive(Clone)]
pub(crate) struct SecretBytes(pub Zeroizing<[u8; 32]>);

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[key]")
    }
}

impl RunnerKeys {
    pub fn generate() -> Result<Self> {
        let random = || -> Result<_> {
            let mut bytes = Zeroizing::new([0; 32]);
            getrandom::fill(&mut *bytes)
                .map_err(|_| Refusal::new(Code::BadKey, "no randomness"))?;
            Ok(bytes)
        };
        Ok(Self {
            sign: SecretBytes(random()?),
            seal: SecretBytes(random()?),
            packages: SecretBytes(random()?),
        })
    }

    pub fn from_hex(sign: &str, seal: &str, packages: &str) -> Result<Self> {
        let read = |hex: &str| {
            let mut bytes = Zeroizing::new([0; 32]);
            match hex::decode_to_slice(hex, &mut *bytes) {
                Ok(()) => Ok(bytes),
                Err(_) => refuse(Code::BadKey, "a private key is 64 hex characters"),
            }
        };
        Ok(Self {
            sign: SecretBytes(read(sign)?),
            seal: SecretBytes(read(seal)?),
            packages: SecretBytes(read(packages)?),
        })
    }

    /// Reads the keys at `path`, or makes them on the first start. Only the
    /// owner may read the file; one that others can read is refused.
    pub fn load_or_create(path: &Path) -> io::Result<Self> {
        let bad = |e: Refusal| io::Error::new(io::ErrorKind::InvalidData, e);
        match fs::metadata(path) {
            Ok(meta) => {
                if meta.permissions().mode() & 0o077 != 0 {
                    let why = "other users can read the runner's keys";
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, why));
                }
                let bytes = Zeroizing::new(fs::read(path)?);
                Self::from_file(&bytes).map_err(bad)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let keys = Self::generate().map_err(bad)?;
                keys.save(path)?;
                Ok(keys)
            }
            Err(e) => Err(e),
        }
    }

    fn from_file(bytes: &[u8]) -> Result<Self> {
        let value = json::parse(bytes)?;
        let f = Fields::new(&value, "keys", &["v", "sign", "seal", "packages"])?;
        if f.get("v")?.as_u64() != Some(1) {
            return f.bad("v", "1");
        }
        Self::from_hex(f.text("sign")?, f.text("seal")?, f.text("packages")?)
    }

    // Written whole beside its place and linked in, so a crash can't leave
    // half a file and two starts can't both win.
    fn save(&self, path: &Path) -> io::Result<()> {
        let dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let tmp = path.with_extension(format!("new-{}", std::process::id()));
        let text = Zeroizing::new(format!(
            "{{\"v\":1,\"sign\":\"{}\",\"seal\":\"{}\",\"packages\":\"{}\"}}\n",
            *Zeroizing::new(hex::encode(*self.sign.0)),
            *Zeroizing::new(hex::encode(*self.seal.0)),
            *Zeroizing::new(hex::encode(*self.packages.0)),
        ));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        let done = file
            .write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
            .and_then(|()| fs::hard_link(&tmp, path));
        fs::remove_file(&tmp)?;
        done?;
        fs::File::open(dir)?.sync_all()
    }

    fn signing(&self) -> SigningKey {
        SigningKey::from_bytes(&self.sign.0)
    }

    /// The Ed25519 public key its answers are signed with, as hex.
    pub fn sign_key(&self) -> String {
        hex::encode(self.signing().verifying_key().to_bytes())
    }

    /// The key of one package: the same at every start, and one that says
    /// nothing about another package's. HMAC-SHA256 of its name.
    pub fn package_key(&self, name: &str) -> Zeroizing<[u8; 32]> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&*self.packages.0)
            .expect("HMAC takes a key of any length");
        mac.update(b"strut-run/v1/package\n");
        mac.update(name.as_bytes());
        Zeroizing::new(mac.finalize().into_bytes().into())
    }

    /// The X25519 public key secrets are sealed to, as hex.
    pub fn seal_key(&self) -> String {
        hex::encode(seal::public(&self.seal.0))
    }

    /// The body of `info.json`.
    pub fn info<'a>(
        &self,
        ids: &BTreeMap<String, String>,
        workflows: impl IntoIterator<Item = &'a Workflow>,
        revocations: u64,
        macs: u64,
        at: Time,
    ) -> Value {
        let list: Vec<_> = workflows
            .into_iter()
            .map(|w| {
                json!({ "name": w.name, "version": w.version, "hash": w.hash,
                        "level": w.manifest.level.as_str() })
            })
            .collect();
        json!({
            "sign_key": self.sign_key(), "seal_key": self.seal_key(), "ids": ids,
            "workflows": list, "revocations": revocations, "macs": macs, "at": crate::time::format(at),
        })
    }

    /// Signs a body, once its shape is right. Nulls and fractions are refused
    /// here too, so leave a missing value out.
    pub fn sign(&self, kind: RunnerKind, server: &str, body: &Value) -> Result<Value> {
        check_body(kind, body)?;
        let sig = self.signing().sign(&signing_bytes(kind, server, body)?);
        let sig = hex::encode(sig.to_bytes());
        Ok(json!({ "v": 1, "kind": kind.as_str(), "server": server, "body": body, "sig": sig }))
    }
}

/// The bytes a runner's `sig` covers.
pub fn signing_bytes(kind: RunnerKind, server: &str, body: &Value) -> Result<Vec<u8>> {
    let mut out = format!("strut-run/v1/{}\n", kind.as_str()).into_bytes();
    out.extend(json::jcs(&json!({ "server": server, "body": body }))?);
    Ok(out)
}

/// Checks an object a runner signed and returns its body. `sign_key` is the
/// key pinned for that server, in hex, never one read from the store.
pub fn open(kind: RunnerKind, server: &str, sign_key: &str, bytes: &[u8]) -> Result<Value> {
    let key = PublicKey::from_hex(Alg::Ed25519, sign_key)?;
    let object = json::parse(bytes)?;
    let f = Fields::new(&object, "object", &["v", "kind", "server", "body", "sig"])?;
    if f.get("v")?.as_u64() != Some(1) {
        return f.bad("v", "1");
    }
    if f.text("kind")? != kind.as_str() {
        return refuse(Code::WrongKind, format!("not a {}", kind.as_str()));
    }
    if f.text("server")? != server {
        return refuse(Code::WrongServer, "it is for another server");
    }
    let body = f.get("body")?;
    let msg = signing_bytes(kind, server, body)?;
    let sig = hex::decode(f.shaped("sig", is_hex, "lowercase hex")?).unwrap_or_default();
    if !key.verifies(&msg, &sig) {
        return refuse(Code::BadSignature, "the runner didn't sign this");
    }
    check_body(kind, body)?;
    Ok(body.clone())
}

fn check_body(kind: RunnerKind, body: &Value) -> Result<()> {
    match kind {
        RunnerKind::Offer => {
            let f = Fields::new(body, "offer", &["secret", "limits", "trust", "at"])?;
            // Its server is the one the whole object is for.
            seal::SealedSecret::from_body("", f.object("secret")?)?;
            f.get("limits")?;
            f.shaped("trust", is_hash, "the id of a trust record")?;
            f.time("at")?;
        }
        RunnerKind::Info => {
            let known = [
                "sign_key",
                "seal_key",
                "ids",
                "workflows",
                "revocations",
                "macs",
                "at",
            ];
            let f = Fields::new(body, "info", &known)?;
            f.shaped("sign_key", is_hash, "64 hex characters")?;
            f.shaped("seal_key", is_hash, "64 hex characters")?;
            let id =
                |(name, id): (&String, &Value)| is_name(name) && id.as_str().is_some_and(is_label);
            if !f.object("ids")?.iter().all(id) {
                return f.bad("ids", "a short plain id for each package");
            }
            if f.get("revocations")?.as_u64().is_none() {
                return f.bad("revocations", "a whole number, 0 for none");
            }
            // An older runner has none.
            if f.opt("macs").is_some_and(|v| v.as_u64().is_none()) {
                return f.bad("macs", "a whole number, 0 for none");
            }
            f.time("at")?;
            for w in f.array("workflows")? {
                let f = Fields::new(w, "workflows", &["name", "version", "hash", "level"])?;
                f.shaped("name", is_name, "a workflow's name")?;
                f.count("version")?;
                f.shaped("hash", is_hash, "a SHA-256 in hex")?;
                f.shaped("level", is_run_level, "look or fix")?;
            }
        }
        RunnerKind::Report => {
            let f = Fields::new(body, "report", &["seq", "prev", "at", "type", "data"])?;
            let seq = f.count("seq")?;
            f.time("at")?;
            let prev = f.get("prev")?.as_str().unwrap_or("-");
            if !(is_hash(prev) || prev.is_empty() && seq == 1) {
                return f.bad(
                    "prev",
                    "the hash of the report before, or \"\" for the first",
                );
            }
            f.object("data")?;
            match f.text("type")? {
                "state" | "run" | "refused" => {}
                "alert" => check_alerts(f.get("data")?)?,
                _ => return f.bad("type", "state, alert, run or refused"),
            }
        }
        RunnerKind::Result => {
            let known = ["id", "workflow", "status", "at", "output", "error"];
            let f = Fields::new(body, "result", &known)?;
            f.shaped("id", is_id, "32 hex characters")?;
            f.time("at")?;
            if f.opt("workflow").is_some() {
                f.shaped("workflow", is_name, "a workflow's name")?;
            }
            let statuses = ["running", "done", "failed", "refused", "unknown"];
            if !statuses.contains(&f.text("status")?) {
                return f.bad("status", "running, done, failed, refused or unknown");
            }
            if let Some(e) = f.opt("error") {
                let e = Fields::new(e, "error", &["code", "message"])?;
                e.shaped("code", is_label, "a short code")?;
                e.text("message")?;
            }
        }
    }
    Ok(())
}

fn is_run_level(s: &str) -> bool {
    matches!(Level::parse(s), Some(Level::Look | Level::Fix))
}

/// `{ alerts: [{ key, severity, title, detail }], cleared: [key] }`.
fn check_alerts(value: &Value) -> Result<()> {
    let f = Fields::new(value, "data", &["alerts", "cleared"])?;
    f.list("cleared", is_alert_key)?;
    for alert in f.array("alerts")? {
        let f = Fields::new(alert, "alert", &["key", "severity", "title", "detail"])?;
        f.shaped("key", is_alert_key, "a short plain name")?;
        if !["high", "low"].contains(&f.text("severity")?) {
            return f.bad("severity", "high or low");
        }
        f.text("title")?;
        f.text("detail")?;
    }
    Ok(())
}

fn is_alert_key(s: &str) -> bool {
    (1..=200).contains(&s.len()) && is_plain(s)
}

/// The key of a report: `seq` as 12 digits.
pub fn report_key(server: &str, seq: u64) -> String {
    format!("servers/{server}/reports/{seq:012}.json")
}
