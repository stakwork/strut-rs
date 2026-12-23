//! The door: the store of docs/FORMATS.md, on the runner's own server. One file
//! for each object. It holds no key and no rune, and nothing trusts it.
//!
//! It takes two tokens. The runner's writes what the runner signs, people's
//! writes the rest, and both read everything. So a stolen Mac can't write over
//! the reports that would show a theft.

use std::collections::HashMap;
use std::fs;
use std::io::{ErrorKind, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path as UrlPath, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use serde_json::json;
use sha2::{Digest, Sha256};
use sr_trust::json::MAX_BYTES;
use sr_trust::store::{MAX_LIST, check_key};

/// Half-written files wait here. `+` can't be in a key.
const UNFINISHED: &str = "+unfinished";

/// Whose token it was.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Who {
    Runner,
    Person,
}

/// Came in as a Mac that a signed list let in: its address in the tunnel, which
/// is its key's, is 100 or above. Everyone has the same token, so without this
/// it could put an old list back over the one that takes it off.
#[derive(Clone, Copy)]
struct Guest(bool);

impl Who {
    /// Whose a key is to write: one side's, or nobody's when it is none of what
    /// docs/FORMATS.md lists for this server. So there are only ever a few
    /// folders, which no limit counts.
    fn writes(server: &str, key: &str) -> Option<Self> {
        let rest = key.strip_prefix("servers/")?.strip_prefix(server)?;
        let file = |name: &str| name.len() <= 200 && name.ends_with(".json");
        match rest.split('/').collect::<Vec<_>>()[..] {
            ["", "info.json"] => Some(Self::Runner),
            ["", "revoked.json" | "macs.json"] => Some(Self::Person),
            ["", "reports" | "results" | "offers", name] if file(name) => Some(Self::Runner),
            [
                "",
                "workflows" | "secrets" | "revokes" | "proposals" | "declined" | "requests",
                name,
            ] if file(name) => Some(Self::Person),
            _ => None,
        }
    }

    /// Whether a guest may write it: what it asks for, and nothing that stands.
    fn for_guests(key: &str) -> bool {
        let folder = key.split('/').nth(2);
        matches!(folder, Some("proposals" | "requests" | "declined"))
    }

    /// The disk is the node's too, and a full one stops it. A month of reports
    /// of 70 channels, one a minute, is about 2 GB; what people write is small.
    const fn most(self) -> u64 {
        match self {
            Self::Runner => 2 << 30,
            Self::Person => 32 << 20,
        }
    }
}

/// A file takes whole blocks, so many tiny ones fill a disk as well.
fn on_disk(bytes: u64) -> u64 {
    bytes.div_ceil(4096).max(1) * 4096
}

struct Files {
    dir: PathBuf,
    /// The one server it is the store of.
    server: String,
    /// The tunnel's first three numbers.
    net: [u8; 3],
    runner: [u8; 32],
    person: [u8; 32],
    next: AtomicU64,
    /// What each side's objects take, the runner's first. Held while an object
    /// is put in place, so two writes can't both take the last room.
    used: Mutex<[u64; 2]>,
}

/// The door, and what keeps it small: spawn that beside it.
pub struct Door {
    files: Arc<Files>,
}

impl Door {
    pub fn new(
        dir: &Path,
        server: &str,
        net: [u8; 3],
        runner: &str,
        person: &str,
    ) -> std::io::Result<Self> {
        // What a crash left half-written.
        let unfinished = dir.join(UNFINISHED);
        if unfinished.exists() {
            fs::remove_dir_all(&unfinished)?;
        }
        fs::create_dir_all(unfinished)?;
        let files = Files {
            dir: dir.into(),
            server: server.into(),
            net,
            runner: Sha256::digest(runner).into(),
            person: Sha256::digest(person).into(),
            next: AtomicU64::new(0),
            used: Mutex::new(used(dir, server)?),
        };
        Ok(Self {
            files: Arc::new(files),
        })
    }

    pub fn app(&self) -> Router {
        let files = self.files.clone();
        Router::new()
            .route("/o/{*key}", get(read).put(write))
            .route("/l", get(list))
            .layer(DefaultBodyLimit::max(MAX_BYTES))
            .layer(middleware::from_fn_with_state(files.clone(), check_token))
            .with_state(files)
    }

    /// Drops what is too old: now, and every hour.
    pub async fn keep_short(self) {
        let mut hourly = tokio::time::interval(Duration::from_secs(3600));
        loop {
            hourly.tick().await;
            let files = self.files.clone();
            let done = tokio::task::spawn_blocking(move || {
                let mut room = files.used.lock().unwrap_or_else(PoisonError::into_inner);
                let dropped = drop_old(&files.dir, SystemTime::now())?;
                *room = used(&files.dir, &files.server)?;
                std::io::Result::Ok(dropped)
            });
            match done.await {
                Ok(Ok(0)) | Err(_) => {}
                Ok(Ok(n)) => println!("dropped {n} old objects"),
                Ok(Err(e)) => eprintln!("door: {e}"),
            }
        }
    }
}

fn used(dir: &Path, server: &str) -> std::io::Result<[u64; 2]> {
    let (mut keys, mut used) = (Vec::new(), [0; 2]);
    walk(dir, "", &mut keys)?;
    for key in keys {
        let side = usize::from(Who::writes(server, &key) != Some(Who::Runner));
        used[side] += on_disk(fs::metadata(dir.join(key))?.len());
    }
    Ok(used)
}

async fn check_token(
    State(files): State<Arc<Files>>,
    headers: HeaderMap,
    mut request: Request,
    next: Next,
) -> Response {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    // Comparing hashes tells nothing about the token by how long it takes.
    let given = token.map(|t| <[u8; 32]>::from(Sha256::digest(t)));
    let who = match given {
        Some(t) if t == files.runner => Who::Runner,
        Some(t) if t == files.person => Who::Person,
        _ => return StatusCode::UNAUTHORIZED.into_response(),
    };
    let from = request.extensions().get::<ConnectInfo<SocketAddr>>();
    // Whoever can't be told is one.
    let guest = from.is_none_or(|ConnectInfo(at)| match at.ip().to_canonical() {
        IpAddr::V4(ip) => ip.octets()[..3] == files.net && ip.octets()[3] >= 100,
        IpAddr::V6(_) => false,
    });
    request.extensions_mut().insert(who);
    request.extensions_mut().insert(Guest(guest));
    next.run(request).await
}

type Answer<T> = Result<T, StatusCode>;

async fn read(State(files): State<Arc<Files>>, UrlPath(key): UrlPath<String>) -> Answer<Response> {
    check_key(&key).map_err(|_| StatusCode::BAD_REQUEST)?;
    let path = files.dir.join(&key);
    if !path.is_file() {
        return Err(StatusCode::NOT_FOUND);
    }
    let bytes = fs::read(path).map_err(failed)?;
    Ok(([(header::CONTENT_TYPE, "application/json")], bytes).into_response())
}

async fn write(
    State(files): State<Arc<Files>>,
    Extension(who): Extension<Who>,
    Extension(Guest(guest)): Extension<Guest>,
    UrlPath(key): UrlPath<String>,
    body: Bytes,
) -> Answer<StatusCode> {
    check_key(&key).map_err(|_| StatusCode::BAD_REQUEST)?;
    let may = Who::writes(&files.server, &key) == Some(who);
    if !may || guest && !Who::for_guests(&key) {
        return Err(StatusCode::FORBIDDEN);
    }
    let path = files.dir.join(&key);
    let n = files.next.fetch_add(1, Ordering::Relaxed);
    let tmp = files.dir.join(UNFINISHED).join(n.to_string());
    let mut used = files.used.lock().unwrap_or_else(PoisonError::into_inner);
    let room = &mut used[who as usize];
    let before = fs::metadata(&path).map_or(0, |m| if m.is_file() { on_disk(m.len()) } else { 0 });
    let new = on_disk(body.len() as u64);
    if who == Who::Runner && *room - before.min(*room) + new > who.most() {
        // What the node does now counts for more than what it did weeks ago.
        // Some at a time, so it isn't done for every report.
        *room -= drop_oldest(&files, &path, who.most() / 20 + new)
            .map_err(failed)?
            .min(*room);
    }
    let after = *room - before.min(*room) + new;
    // Half is kept from guests, so that they can't leave the owner no room.
    if after > who.most() / if guest { 2 } else { 1 } {
        return Err(StatusCode::INSUFFICIENT_STORAGE);
    }
    let done = (|| {
        fs::create_dir_all(path.parent().unwrap_or(&files.dir))?;
        let mut file = fs::File::create(&tmp)?;
        file.write_all(&body)?;
        file.sync_all()?;
        fs::rename(&tmp, &path)
    })();
    if done.is_ok() {
        *room = after;
    } else {
        let _ = fs::remove_file(&tmp);
    }
    done.map(|()| StatusCode::NO_CONTENT)
        .map_err(|e| match e.kind() {
            // A key can't be both an object and the start of another's name.
            ErrorKind::NotADirectory | ErrorKind::IsADirectory | ErrorKind::AlreadyExists => {
                StatusCode::CONFLICT
            }
            _ => failed(e),
        })
}

async fn list(
    State(files): State<Arc<Files>>,
    Query(query): Query<HashMap<String, String>>,
) -> Answer<Json<serde_json::Value>> {
    let text = |name: &str| query.get(name).map_or("", String::as_str);
    let (prefix, after) = (text("prefix"), text("after"));
    let limit = match query.get("limit") {
        Some(n) => n.parse().map_err(|_| StatusCode::BAD_REQUEST)?,
        None => MAX_LIST,
    };
    // Only the folder the prefix names has to be walked.
    let folder = prefix.rsplit_once('/').map_or("", |(folder, _)| folder);
    if !folder.is_empty() && check_key(folder).is_err() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut keys = Vec::new();
    walk(&files.dir.join(folder), folder, &mut keys).map_err(failed)?;
    keys.retain(|k| k.starts_with(prefix) && k.as_str() > after);
    keys.sort();
    keys.truncate(limit.min(MAX_LIST));
    Ok(Json(json!({ "keys": keys })))
}

fn walk(dir: &Path, at: &str, keys: &mut Vec<String>) -> std::io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let key = if at.is_empty() {
            name
        } else {
            format!("{at}/{name}")
        };
        if check_key(&key).is_err() {
            continue;
        }
        let kind = entry.file_type()?;
        if kind.is_dir() {
            walk(&entry.path(), &key, keys)?;
        } else if kind.is_file() {
            keys.push(key);
        }
    }
    Ok(())
}

fn failed(e: std::io::Error) -> StatusCode {
    eprintln!("door: {e}");
    StatusCode::INTERNAL_SERVER_ERROR
}

/// How long an object is kept, by its folder. `None` is for good: `info`,
/// offers, workflows, secrets, revocations and whatever we don't know.
fn kept_for(key: &str) -> Option<Duration> {
    const DAY: Duration = Duration::from_secs(24 * 3600);
    match key.split('/').collect::<Vec<_>>()[..] {
        ["servers", _, "proposals" | "requests" | "declined", _] => Some(DAY),
        ["servers", _, "results" | "reports", _] => Some(30 * DAY),
        _ => None,
    }
}

/// Drops the oldest reports and results until `bytes` are free. How many were.
fn drop_oldest(files: &Files, but: &Path, bytes: u64) -> std::io::Result<u64> {
    let mut all = Vec::new();
    for folder in ["reports", "results"] {
        let (at, mut keys) = (format!("servers/{}/{folder}", files.server), Vec::new());
        walk(&files.dir.join(&at), &at, &mut keys)?;
        for key in keys {
            let path = files.dir.join(&key);
            let about = fs::metadata(&path)?;
            all.push((about.modified()?, key, on_disk(about.len()), path));
        }
    }
    all.sort();
    let mut freed = 0;
    for (_, _, size, path) in all {
        if freed >= bytes {
            break;
        }
        if path != but {
            fs::remove_file(path)?;
            freed += size;
        }
    }
    println!("full: dropped the oldest reports, {} MB", freed >> 20);
    Ok(freed)
}

/// Drops what is too old, by when it was last written.
fn drop_old(dir: &Path, now: SystemTime) -> std::io::Result<usize> {
    let (mut keys, mut dropped) = (Vec::new(), 0);
    walk(dir, "", &mut keys)?;
    for key in keys {
        let Some(limit) = kept_for(&key) else {
            continue;
        };
        let path = dir.join(&key);
        let written = fs::metadata(&path)?.modified()?;
        if now.duration_since(written).is_ok_and(|age| age > limit) {
            fs::remove_file(path)?;
            dropped += 1;
        }
    }
    Ok(dropped)
}

#[cfg(any(test, feature = "testing"))]
/// Shared with the tests of other programs that use the store.
pub mod testing {
    use super::*;

    /// A folder that goes away with the test.
    pub struct Dir(pub PathBuf);

    impl Dir {
        pub fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("sr-dev-{name}-{}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub const NET: [u8; 3] = [10, 77, 0];

    /// The door of the server `lsp`, which takes `token` as people's, and with
    /// `-runner` after it as the runner's.
    pub fn app(dir: &Path, token: &str) -> std::io::Result<Router> {
        Ok(Door::new(dir, "lsp", NET, &format!("{token}-runner"), token)?.app())
    }

    pub async fn serve(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = app.into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{Dir, NET, app, serve};
    use super::*;
    use sr_trust::{Code, Store};

    #[tokio::test]
    async fn each_side_writes_its_own() {
        let dir = Dir::new("sides");
        let url = serve(app(&dir.0, "t").unwrap()).await;
        let person = Store::new(&url, "t", true).unwrap();
        let runner = Store::new(&url, "t-runner", true).unwrap();
        let runners = ["info.json", "reports/000000000001.json", "results/a.json"];
        let peoples = [
            "proposals/a.json",
            "requests/a.json",
            "declined/a.json",
            "workflows/a.json",
            "secrets/a.json",
            "revoked.json",
            "revokes/a.json",
        ];
        for (may, not, keys) in [
            (&runner, &person, &runners[..]),
            (&person, &runner, &peoples),
        ] {
            for name in keys {
                let key = format!("servers/lsp/{name}");
                assert!(not.put(&key, b"bad".to_vec()).await.is_err(), "{key}");
                may.put(&key, b"good".to_vec()).await.unwrap();
                assert_eq!(not.get(&key).await.unwrap().unwrap(), b"good");
            }
        }
    }

    fn folders(dir: &Path) -> usize {
        let all = fs::read_dir(dir).unwrap().map(|e| e.unwrap().path());
        all.filter(|p| p.is_dir()).map(|p| 1 + folders(&p)).sum()
    }

    /// A folder takes room that no limit counts, and stays.
    #[tokio::test]
    async fn no_key_makes_a_folder_of_its_own() {
        let dir = Dir::new("folders");
        let url = serve(app(&dir.0, "t").unwrap()).await;
        let before = folders(&dir.0);
        let long = "x".repeat(256);
        for key in [
            "a.json",
            "servers/lsp",
            "servers/lsp/a.json",
            "servers/other/proposals/a.json",
            "servers/lsp2/proposals/a.json",
            "servers/lsp/proposals",
            "servers/lsp/proposals/a",
            "servers/lsp/proposals/a/b.json",
            "servers/lsp/revoked.json/a.json",
            &format!("servers/lsp/proposals/{long}.json"),
            &format!("0/1/a/a/a/a/{long}"),
        ] {
            for token in ["t", "t-runner"] {
                let store = Store::new(&url, token, true).unwrap();
                assert!(store.put(key, vec![]).await.is_err(), "{key}");
            }
        }
        assert_eq!(folders(&dir.0), before);
    }

    #[tokio::test]
    async fn a_full_runners_side_loses_its_oldest() {
        let dir = Dir::new("oldest");
        let door = Door::new(&dir.0, "lsp", NET, "r", "p").unwrap();
        let runner = Store::new(&serve(door.app()).await, "r", true).unwrap();
        let key = |n: usize| format!("servers/lsp/reports/{n:012}.json");
        for n in 0..4 {
            runner.put(&key(n), b"1".to_vec()).await.unwrap();
            let file = fs::File::options().append(true).open(dir.0.join(key(n)));
            let at = SystemTime::now() - Duration::from_secs(100 - n as u64);
            file.unwrap().set_modified(at).unwrap();
        }
        assert_eq!(
            drop_oldest(&door.files, &dir.0.join(key(0)), 5000).unwrap(),
            8192
        );
        assert_eq!(runner.list("", None, 9).await.unwrap(), [key(0), key(3)]);
        // And so a new one always gets in.
        door.files.used.lock().unwrap()[0] = Who::Runner.most();
        for n in 0..8 {
            let file = fs::File::create(dir.0.join(key(n))).unwrap();
            // Holes: the size, and nothing on this disk.
            file.set_len(Who::Runner.most() / 8).unwrap();
        }
        runner.put(&key(9), b"1".to_vec()).await.unwrap();
        assert_eq!(runner.get(&key(9)).await.unwrap().unwrap(), b"1");
        assert!(door.files.used.lock().unwrap()[0] < Who::Runner.most());
    }

    #[tokio::test]
    async fn a_full_side_leaves_the_other_its_room() {
        let dir = Dir::new("full");
        let door = Door::new(&dir.0, "lsp", NET, "r", "p").unwrap();
        let url = serve(door.app()).await;
        let person = Store::new(&url, "p", true).unwrap();
        let runner = Store::new(&url, "r", true).unwrap();
        let (a, b) = ("servers/lsp/requests/a.json", "servers/lsp/requests/b.json");
        door.files.used.lock().unwrap()[1] = Who::Person.most() - 4096;
        person.put(a, b"1".to_vec()).await.unwrap();
        assert!(person.put(b, vec![]).await.is_err(), "an empty one counts");
        // The same key again takes no more room.
        person.put(a, b"2".to_vec()).await.unwrap();
        assert!(person.put(a, vec![b' '; 5000]).await.is_err());
        assert_eq!(person.get(a).await.unwrap().unwrap(), b"2");
        runner
            .put("servers/lsp/info.json", b"1".to_vec())
            .await
            .unwrap();

        // Started again, it counts what is there.
        let again = Door::new(&dir.0, "lsp", NET, "r", "p").unwrap();
        assert_eq!(*again.files.used.lock().unwrap(), [4096, 4096]);
    }

    /// A Mac on the signed list has the token everyone has.
    #[tokio::test]
    async fn a_guest_writes_nothing_that_stands() {
        let dir = Dir::new("guest");
        let door = Door::new(&dir.0, "lsp", NET, "r", "p").unwrap();
        let from = |ip: &str| {
            let at: SocketAddr = format!("{ip}:5000").parse().unwrap();
            door.app().layer(Extension(ConnectInfo(at)))
        };
        let stands = ["macs", "revoked", "workflows/a", "secrets/a", "revokes/a"];
        let asks = ["proposals/a", "requests/a", "declined/a"];
        for (ip, guest) in [
            ("10.77.0.100", true),
            ("10.77.0.254", true),
            ("[::ffff:10.77.0.100]", true),
            ("10.77.0.2", false),
            ("10.77.0.99", false),
            ("10.78.0.100", false),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let app = from(ip);
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let store = Store::new(&url, "p", true).unwrap();
            for name in stands {
                let key = format!("servers/lsp/{name}.json");
                let put = store.put(&key, b"1".to_vec()).await;
                assert_eq!(put.is_ok(), !guest, "{ip} {name}");
            }
            for name in asks {
                let key = format!("servers/lsp/{name}.json");
                store.put(&key, b"1".to_vec()).await.unwrap();
                assert_eq!(store.get(&key).await.unwrap().unwrap(), b"1");
            }
            // It leaves the owner room.
            door.files.used.lock().unwrap()[1] = Who::Person.most() / 2;
            let more = store.put("servers/lsp/requests/more.json", b"1".to_vec());
            assert_eq!(more.await.is_ok(), !guest, "{ip}");
            let _ = fs::remove_file(dir.0.join("servers/lsp/requests/more.json"));
            door.files.used.lock().unwrap()[1] = 0;
        }
    }

    #[tokio::test]
    async fn the_client_and_the_store_agree() {
        let dir = Dir::new("store");
        let url = serve(app(&dir.0, "token").unwrap()).await;
        let store = Store::new(&url, "token", true).unwrap();
        let at = |name: &str| format!("servers/lsp/{name}.json");
        assert_eq!(store.get(&at("secrets/a")).await, Ok(None));
        for name in [
            "secrets/b",
            "secrets/a.b",
            "secrets/a-b",
            "secrets/a",
            "revoked",
        ] {
            store.put(&at(name), name.into()).await.unwrap();
        }
        store.put(&at("secrets/a"), b"new".to_vec()).await.unwrap();
        assert_eq!(store.get(&at("secrets/a")).await, Ok(Some(b"new".to_vec())));
        let list = |prefix, after, limit| store.list(prefix, after, limit);
        // By bytes: `-` comes before `.`, and `.b` before `.j`.
        let secrets = ["secrets/a-b", "secrets/a.b", "secrets/a", "secrets/b"].map(at);
        let all = [&[at("revoked")][..], &secrets].concat();
        assert_eq!(list("", None, 9).await.unwrap(), all);
        let folder = "servers/lsp/secrets/";
        assert_eq!(list(folder, None, 2).await.unwrap(), secrets[..2]);
        let rest = list(folder, Some(&secrets[1]), 9).await.unwrap();
        assert_eq!(rest, secrets[2..]);
        assert_eq!(list("nothing/", None, 2).await.unwrap(), [""; 0]);

        let big = vec![b' '; MAX_BYTES];
        store.put(&secrets[0], big.clone()).await.unwrap();
        let back = store.get(&secrets[0]).await.unwrap().unwrap();
        assert_eq!(back.len(), MAX_BYTES);
        let over = store.put(&secrets[0], [big, vec![b' ']].concat()).await;
        assert_eq!(over.unwrap_err().code, Code::TooLarge);
        for key in ["../x", "a//b", "/a", "a/", "A", "", "a/./b", "a%2fb"] {
            assert_eq!(
                store.get(key).await.unwrap_err().code,
                Code::Malformed,
                "{key}"
            );
        }
        let stranger = Store::new(&url, "other", true).unwrap();
        assert_eq!(
            stranger.get(&secrets[0]).await.unwrap_err().code,
            Code::StoreBadAnswer
        );
        assert_eq!(fs::read_dir(dir.0.join(UNFINISHED)).unwrap().count(), 0);
    }

    #[test]
    fn old_objects_go() {
        let dir = Dir::new("old");
        let now = SystemTime::now();
        let day = ["declined/a", "proposals/a", "requests/a"];
        let month = ["reports/a", "results/a"];
        let always = [
            "info.json",
            "macs.json",
            "offers/a",
            "revoked.json",
            "revokes/a",
            "secrets/a",
            "workflows/a",
        ];
        let ages = [23, 25, 29 * 24, 31 * 24, 9999 * 24];
        for age in ages {
            for name in [&day[..], &month, &always].concat() {
                let path = dir.0.join(format!("servers/s{age}/{name}"));
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                let file = fs::File::create(path).unwrap();
                file.set_modified(now - Duration::from_secs(age * 3600))
                    .unwrap();
            }
        }
        assert_eq!(
            drop_old(&dir.0, now).unwrap(),
            4 * day.len() + 2 * month.len()
        );
        for age in ages {
            let mut left = Vec::new();
            walk(&dir.0.join(format!("servers/s{age}")), "", &mut left).unwrap();
            left.sort();
            let mut want = always.to_vec();
            want.extend(day.iter().filter(|_| age <= 24));
            want.extend(month.iter().filter(|_| age <= 30 * 24));
            want.sort();
            assert_eq!(left, want, "{age} hours");
        }
        assert_eq!(drop_old(&dir.0, now).unwrap(), 0);
    }

    /// A store that means harm.
    #[tokio::test]
    async fn the_client_does_not_trust_the_store() {
        let moved = || async { (StatusCode::FOUND, [(header::LOCATION, "/o/there")]) };
        let bad = Router::new()
            .route("/o/moved", get(moved))
            .route("/o/there", get(|| async { "stolen" }))
            .route("/o/big", get(|| async { vec![b' '; MAX_BYTES + 1] }))
            .route("/o/broken", get(|| async { StatusCode::BAD_GATEWAY }))
            .route(
                "/l",
                get(|Query(q): Query<HashMap<String, String>>| async move {
                    match q["prefix"].as_str() {
                        "order" => r#"{"keys":["order2","order1"]}"#,
                        "twice" => r#"{"keys":["twice","twice"]}"#,
                        "other" => r#"{"keys":["elsewhere"]}"#,
                        "up" => r#"{"keys":["up/../x"]}"#,
                        "many" => r#"{"keys":["many1","many2","many3"]}"#,
                        "again" => r#"{"keys":["again1"]}"#,
                        "extra" => r#"{"keys":[],"more":true}"#,
                        _ => "<html>",
                    }
                }),
            );
        let store = Store::new(&serve(bad).await, "token", true).unwrap();
        assert_eq!(
            store.get("moved").await.unwrap_err().code,
            Code::StoreBadAnswer
        );
        assert_eq!(store.get("big").await.unwrap_err().code, Code::TooLarge);
        assert_eq!(
            store.get("broken").await.unwrap_err().code,
            Code::StoreBadAnswer
        );
        for prefix in [
            "order", "twice", "other", "up", "many", "again", "extra", "html",
        ] {
            let got = store.list(prefix, Some("again1"), 2).await;
            let bad_answer = got.as_ref().is_err_and(|e| e.code == Code::StoreBadAnswer);
            assert!(bad_answer, "{prefix}: {got:?}");
        }
        let nobody = Store::new("http://127.0.0.1:1", "token", true).unwrap();
        assert_eq!(
            nobody.get("a").await.unwrap_err().code,
            Code::StoreUnreachable
        );
        for url in [
            "http://a.example",
            "ftp://a",
            "https://a/b",
            "https://u:p@a",
            "https://",
        ] {
            assert!(Store::new(url, "token", false).is_err(), "{url}");
        }
        assert!(Store::new("https://a.example", "a b", false).is_err());
    }
}
