//! The client of a store nobody trusts (docs/FORMATS.md, "The store").
//!
//! It only moves bytes. Whoever reads them checks them with [`crate::Trust`].

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::error::{Code, Refusal, Result, refuse};
use crate::json::{self, Fields, MAX_BYTES};

const TIMEOUT: Duration = Duration::from_secs(15);
/// The most keys one `list` call asks for, or accepts.
pub const MAX_LIST: usize = 1000;
const MAX_KEY: usize = 300;

/// One store, reached with one token. Clones share connections.
#[derive(Clone)]
pub struct Store {
    agent: ureq::Agent,
    base: String,
    auth: Arc<Zeroizing<String>>,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Store({})", self.base)
    }
}

impl Store {
    /// `url` is an origin, such as `https://store.example.com`. Plain http is
    /// refused unless `allow_http`, which is for a store on the same machine.
    pub fn new(url: &str, token: &str, allow_http: bool) -> Result<Self> {
        let base = url.strip_suffix('/').unwrap_or(url);
        let host = match base.strip_prefix("https://") {
            Some(h) => h,
            None => match base.strip_prefix("http://") {
                Some(h) if allow_http => h,
                _ => return refuse(Code::Malformed, "the store's address must be https"),
            },
        };
        let host_ok = |b: u8| b.is_ascii_alphanumeric() || b".-:[]".contains(&b);
        if host.is_empty() || !host.bytes().all(host_ok) {
            return refuse(
                Code::Malformed,
                "the store's address is a host and a port only",
            );
        }
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return refuse(Code::Malformed, "the store's token is not one word");
        }
        // No redirects and no proxy from the environment: either would send
        // the token somewhere the config doesn't name.
        let config = ureq::Agent::config_builder()
            .https_only(!allow_http)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .proxy(None)
            .timeout_global(Some(TIMEOUT))
            .user_agent("strut-run")
            .build();
        Ok(Self {
            agent: config.new_agent(),
            base: base.into(),
            auth: Arc::new(Zeroizing::new(format!("Bearer {token}"))),
        })
    }

    /// The object, or `None` if the store says it has none.
    pub async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        check_key(key)?;
        let (status, body) = self.call(format!("/o/{key}"), None).await?;
        match status {
            200 => Ok(Some(body)),
            404 => Ok(None),
            _ => bad_status(status),
        }
    }

    /// Writes the object, over any other under that key.
    pub async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<()> {
        check_key(key)?;
        if bytes.len() > MAX_BYTES {
            return refuse(Code::TooLarge, "over 1 MiB");
        }
        match self.call(format!("/o/{key}"), Some(bytes)).await? {
            (204, _) => Ok(()),
            (status, _) => bad_status(status),
        }
    }

    /// Writes a signed object, or any other JSON.
    pub async fn put_json(&self, key: &str, value: &Value) -> Result<()> {
        self.put(key, value.to_string().into_bytes()).await
    }

    /// Up to `limit` keys (at most 1000) that start with `prefix` and sort
    /// after `after`. A full page means there may be more.
    pub async fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>> {
        let limit = limit.clamp(1, MAX_LIST);
        if prefix.len() > MAX_KEY || !prefix.bytes().all(|b| key_byte(b) || b == b'/') {
            return refuse(Code::Malformed, "not the start of a key");
        }
        let mut path = format!("/l?prefix={prefix}&limit={limit}");
        if let Some(after) = after {
            check_key(after)?;
            path = format!("{path}&after={after}");
        }
        let (status, body) = self.call(path, None).await?;
        if status != 200 {
            return bad_status(status);
        }
        read_list(&body, prefix, after, limit)
            .ok_or_else(|| Refusal::new(Code::StoreBadAnswer, "the store sent a bad list"))
    }

    async fn call(&self, path: String, put: Option<Vec<u8>>) -> Result<(u16, Vec<u8>)> {
        let this = self.clone();
        let done = tokio::task::spawn_blocking(move || this.call_now(&path, put)).await;
        done.unwrap_or_else(|_| refuse(Code::StoreUnreachable, "the call was cut short"))
    }

    fn call_now(&self, path: &str, put: Option<Vec<u8>>) -> Result<(u16, Vec<u8>)> {
        let url = format!("{}{path}", self.base);
        let auth = self.auth.as_str();
        let sent = match put {
            Some(bytes) => self
                .agent
                .put(&url)
                .header("authorization", auth)
                .header("content-type", "application/json")
                .send(&bytes[..]),
            None => self.agent.get(&url).header("authorization", auth).call(),
        };
        let mut answer = sent.map_err(|e| match e {
            ureq::Error::Timeout(_) => {
                Refusal::new(Code::StoreUnreachable, "the store was too slow")
            }
            _ => Refusal::new(Code::StoreUnreachable, "the store can't be reached"),
        })?;
        let body = answer
            .body_mut()
            .with_config()
            .limit(MAX_BYTES as u64)
            .read_to_vec()
            .map_err(|e| match e {
                ureq::Error::BodyExceedsLimit(_) => Refusal::new(Code::TooLarge, "over 1 MiB"),
                _ => Refusal::new(Code::StoreUnreachable, "the answer was cut short"),
            })?;
        Ok((answer.status().as_u16(), body))
    }
}

fn bad_status<T>(status: u16) -> Result<T> {
    refuse(Code::StoreBadAnswer, format!("the store answered {status}"))
}

fn read_list(body: &[u8], prefix: &str, after: Option<&str>, limit: usize) -> Option<Vec<String>> {
    let value = json::parse(body).ok()?;
    let f = Fields::new(&value, "list", &["keys"]).ok()?;
    let mut keys: Vec<String> = Vec::new();
    for key in f.array("keys").ok()? {
        let key = key.as_str()?;
        let last = keys.last().map(String::as_str).or(after);
        let sorted = last.is_none_or(|l| l < key);
        if check_key(key).is_err() || !key.starts_with(prefix) || !sorted {
            return None;
        }
        keys.push(key.into());
    }
    (keys.len() <= limit).then_some(keys)
}

fn key_byte(b: u8) -> bool {
    matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-')
}

/// `[a-z0-9._-]+(/[a-z0-9._-]+)*`, with no `.` or `..` segment, at most 300
/// bytes.
pub fn check_key(key: &str) -> Result<()> {
    let segment = |s: &str| !s.is_empty() && s != "." && s != ".." && s.bytes().all(key_byte);
    if key.len() <= MAX_KEY && key.split('/').all(segment) {
        return Ok(());
    }
    refuse(Code::Malformed, "not a store key")
}
