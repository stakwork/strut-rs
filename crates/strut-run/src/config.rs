//! The one config file. It is read once, at the start.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use baklava::Trust;
use serde::Deserialize;
use sr_trust::{Reader, Store};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub server: String,
    /// The organization's trust record: whose signatures count here. Read at
    /// the start and never changed from outside: new keys are put here by hand.
    trust_file: PathBuf,
    /// The one folder the program writes to.
    pub data: PathBuf,
    store: StoreFile,
    /// Where `init` writes the public keys, for whoever sets up the org.
    pub public_file: Option<PathBuf>,
    /// Where the door reads who else may use the tunnel. Without it no such
    /// list is taken.
    pub macs_file: Option<PathBuf>,
    /// Gets each new alert, as a POST.
    push_url: Option<String>,
    #[serde(default = "three")]
    poll_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreFile {
    url: String,
    token_file: PathBuf,
    /// For a store on the same machine or test network.
    #[serde(default)]
    allow_http: bool,
}

fn three() -> u64 {
    3
}

/// What `run` works with, all of it checked.
pub struct Config {
    pub reader: Reader,
    pub store: Store,
    pub push_url: Option<String>,
    pub poll_seconds: u64,
    pub macs_file: Option<PathBuf>,
}

impl File {
    pub fn read(path: &Path) -> Result<Self> {
        let at = || path.display().to_string();
        serde_json::from_str(&text(path)?).with_context(at)
    }

    /// Setup writes the trust file last, whole, so the token is there as well.
    pub async fn wait_for_trust(&self) {
        if !self.trust_file.exists() {
            println!("waiting for {}", self.trust_file.display());
        }
        while !self.trust_file.exists() {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    pub fn trust(&self) -> Result<Trust> {
        let at = || self.trust_file.display().to_string();
        // Written by hand, so laid out as anyone likes. What it says is held to
        // the same rules as any record.
        let record = sr_trust::json::parse(text(&self.trust_file)?.as_bytes()).with_context(at)?;
        Trust::from_value(&record).with_context(at)
    }

    pub fn check(&self) -> Result<Config> {
        let trust = self.trust()?;
        let token = text(&self.store.token_file)?;
        ensure!(
            (1..=60).contains(&self.poll_seconds),
            "poll_seconds is 1 to 60"
        );
        if let Some(url) = &self.push_url {
            let http = self.store.allow_http && url.starts_with("http://");
            ensure!(
                http || url.starts_with("https://"),
                "push_url must be https"
            );
        }
        Ok(Config {
            reader: Reader::new(trust, &self.server)?,
            store: Store::new(&self.store.url, token.trim(), self.store.allow_http)?,
            push_url: self.push_url.clone(),
            poll_seconds: self.poll_seconds,
            macs_file: self.macs_file.clone(),
        })
    }
}

fn text(path: &Path) -> Result<String> {
    fs::read_to_string(path).with_context(|| path.display().to_string())
}
