//! `offer`: takes a credential from this server's own setup, and offers it to a
//! person. It goes nowhere in the clear: it comes in through a pipe, is checked
//! against what the package says it may do, and is sealed to the runner's key.

use std::io::Read;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sr_core::{Package, Pass};
use sr_trust::json::parse;
use sr_trust::runner::{self, RunnerKind};
use sr_trust::{Zeroizing, seal, time};

use crate::config::File;
use crate::disk::Offers;
use crate::packages::Packages;

/// More than a credential and where it is used ever take.
const MOST: u64 = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Given {
    /// Where it may be used, in the package's words.
    binding: Map<String, Value>,
    value: String,
}

/// Reads `{ "binding": {}, "value": "..." }`, and signs what it is.
pub fn new(file: &File, packages: &[Package], name: &str, from: impl Read) -> Result<()> {
    let mut bytes = Zeroizing::new(Vec::new());
    from.take(MOST + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MOST, "that is no credential");
    ensure!(!bytes.is_empty(), "it was given nothing to offer");
    let offers = Offers::open(&file.data)?;
    let packages = Packages::open(packages, &offers.keys)?;
    let found = packages.passes.iter().find(|(pass, _)| pass.name == name);
    let (pass, id) = found.with_context(|| format!("this runner asks for no {name}"))?;

    // Serde's own words could quote the credential.
    let given: Result<Given, _> = serde_json::from_slice(&bytes);
    let Ok(Given { binding, value }) = given else {
        bail!("bad_pass: it takes {{ \"binding\": {{}}, \"value\": \"...\" }}");
    };
    let value = Zeroizing::new(value);
    let limits = check(pass, id, &value)?;

    // Above what was taken and what was offered: a person may be approving the
    // last offer right now.
    let last = last(file, &offers, name)?;
    let last = last.map_or(0, |o| o["secret"]["version"].as_u64().unwrap_or(0));
    let version = last.max(offers.seen(name)?) + 1;
    let steps: Vec<String> = pass.steps.iter().map(|s| (*s).into()).collect();
    let binding = Value::from(binding);
    let aad = seal::aad(&file.server, name, version, &steps, &binding)?;
    let sealed = seal::seal(&offers.keys.seal_key(), &aad, value.as_bytes())?;
    let secret = json!({ "name": name, "version": version, "steps": steps, "binding": binding, "sealed": sealed });
    put(file, &offers, name, &secret, &limits)
}

/// Offers the last one again, to the organization that is obeyed now. `false`:
/// there is none, or not for what this program may do, or not for the binding
/// that is read.
pub fn again(file: &File, packages: &[Package], name: &str, from: impl Read) -> Result<bool> {
    let mut binding = Vec::new();
    from.take(MOST).read_to_end(&mut binding)?;
    let binding = parse(&binding)?;
    let offers = Offers::open(&file.data)?;
    let packages = Packages::open(packages, &offers.keys)?;
    let Some((pass, _)) = packages.passes.iter().find(|(p, _)| p.name == name) else {
        return Ok(false);
    };
    let Some(offer) = last(file, &offers, name)? else {
        return Ok(false);
    };
    let (secret, limits) = (&offer["secret"], declared(pass)?);
    if secret["binding"] != binding
        || offer["limits"] != limits
        || secret["steps"] != json!(pass.steps)
    {
        return Ok(false);
    }
    put(file, &offers, name, secret, &limits)?;
    Ok(true)
}

fn declared(pass: &Pass) -> Result<Value> {
    Ok(parse(pass.limits.as_bytes())?)
}

/// What it may do, if that is exactly what the package says.
fn check(pass: &Pass, id: &str, value: &str) -> Result<Value> {
    let limits = declared(pass)?;
    match (pass.read)(value, id) {
        Some(can) if can == limits => Ok(limits),
        // Never what it can do instead: that would tell of the credential.
        Some(_) => bail!(
            "pass_too_strong: {} may do other things than it should",
            pass.name
        ),
        None => bail!(
            "bad_pass: {} can't be read, or is not locked to this runner",
            pass.name
        ),
    }
}

/// The body of the last offer, if it is ours and whole.
fn last(file: &File, offers: &Offers, name: &str) -> Result<Option<Value>> {
    let Some(bytes) = offers.last(name)? else {
        return Ok(None);
    };
    let key = offers.keys.sign_key();
    Ok(runner::open(RunnerKind::Offer, &file.server, &key, &bytes).ok())
}

fn put(file: &File, offers: &Offers, name: &str, secret: &Value, limits: &Value) -> Result<()> {
    let body = json!({
        "secret": secret, "limits": limits, "trust": file.trust()?.id().to_string(),
        "at": time::format(time::now()),
    });
    let signed = offers.keys.sign(RunnerKind::Offer, &file.server, &body)?;
    offers.put(name, signed.to_string().as_bytes())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use baklava::{Alg, SecretKey, Trust};
    use sr_core::Opened;

    use super::*;
    use crate::disk::Disk;

    /// A credential here is `<id>|<what it may do, as JSON>|<the secret part>`.
    const LOCK: Package = Package {
        name: "lock",
        open: |_| {
            Some(Opened {
                id: Some("runner-1".into()),
                steps: Vec::new(),
            })
        },
        passes: &[Pass {
            name: "read",
            steps: &["lock/look"],
            limits: r#"[["look"], ["never", "open"]]"#,
            read: |value, id| {
                let rest = value.strip_prefix(id)?.strip_prefix('|')?;
                parse(rest.split_once('|')?.0.as_bytes()).ok()
            },
        }],
    };
    const HERE: &[u8] = br#"{"at":"here"}"#;
    const GOOD: &str = r#"runner-1|[["look"],["never","open"]]|hush"#;

    fn trust(org: &str, key: u8) -> Trust {
        let key = SecretKey::from_bytes(Alg::Ed25519, &[key; 32]).unwrap();
        Trust::first(org, key.public().into(), key.public().into()).unwrap()
    }

    fn setup(name: &str) -> (PathBuf, File) {
        let dir = std::env::temp_dir().join(format!("sr-offer-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("trust.json"),
            trust("one", 1).to_value().to_string(),
        )
        .unwrap();
        fs::write(dir.join("token"), "t").unwrap();
        let config = json!({ "server": "lsp", "trust_file": dir.join("trust.json"), "data": dir.join("data"),
            "store": { "url": "http://127.0.0.1:1", "token_file": dir.join("token"), "allow_http": true } });
        fs::write(dir.join("config.json"), config.to_string()).unwrap();
        let file = File::read(&dir.join("config.json")).unwrap();
        Disk::init(&file.data).unwrap();
        (dir, file)
    }

    fn give(file: &File, value: &str) -> Result<()> {
        let given = json!({ "binding": { "at": "here" }, "value": value }).to_string();
        new(file, &[LOCK], "read", given.as_bytes())
    }

    fn offered(file: &File) -> Value {
        let offers = Offers::open(&file.data).unwrap();
        let bytes = offers.last("read").unwrap().unwrap();
        assert!(!String::from_utf8(bytes.clone()).unwrap().contains("hush"));
        runner::open(RunnerKind::Offer, "lsp", &offers.keys.sign_key(), &bytes).unwrap()
    }

    #[test]
    fn it_offers_what_the_package_asks_for() {
        let (dir, file) = setup("good");
        give(&file, GOOD).unwrap();
        let offer = offered(&file);
        assert_eq!(offer["limits"], json!([["look"], ["never", "open"]]));
        assert_eq!(offer["trust"], json!(trust("one", 1).id().to_string()));
        assert_eq!(offer["secret"]["steps"], json!(["lock/look"]));
        assert_eq!(offer["secret"]["version"], 1);
        // A person may be approving the first one: the next is above it.
        give(&file, GOOD).unwrap();
        assert_eq!(offered(&file)["secret"]["version"], 2);
        let disk = Disk::open(&file.data, "lsp").unwrap();
        let taken = disk.check_version(crate::disk::Place::Secrets, "read", 9, "x");
        assert!(taken.unwrap().is_ok());
        give(&file, GOOD).unwrap();
        assert_eq!(offered(&file)["secret"]["version"], 10);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn it_refuses_any_other_and_never_quotes_it() {
        let (dir, file) = setup("bad");
        for (value, code) in [
            (r#"runner-1|[["look"]]|hush"#, "pass_too_strong"),
            (r#"runner-1|[]|hush"#, "pass_too_strong"),
            (
                r#"runner-1|[["look"],["never","open"],["x"]]|hush"#,
                "pass_too_strong",
            ),
            (r#"runner-2|[["look"],["never","open"]]|hush"#, "bad_pass"),
            ("hush", "bad_pass"),
            ("", "bad_pass"),
        ] {
            let why = format!("{:#}", give(&file, value).unwrap_err());
            assert!(why.starts_with(code), "{value}: {why}");
            assert!(!why.contains("hush"), "{why}");
        }
        for text in [
            r#"{"value":"hush"}"#,
            r#"{"binding":"hush","value":"hush"}"#,
            r#"{"binding":{},"value":["hush"]}"#,
            r#"{"binding":{},"value":"x","hush":1}"#,
            "hush",
        ] {
            let why = format!(
                "{:#}",
                new(&file, &[LOCK], "read", text.as_bytes()).unwrap_err()
            );
            assert!(!why.contains("hush"), "{why}");
        }
        let big = vec![b' '; MOST as usize + 1];
        assert!(new(&file, &[LOCK], "read", &big[..]).is_err());
        assert!(new(&file, &[LOCK], "pay", GOOD.as_bytes()).is_err());
        assert!(
            Offers::open(&file.data)
                .unwrap()
                .last("read")
                .unwrap()
                .is_none()
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_new_organization_gets_the_same_one() {
        let (dir, file) = setup("again");
        assert!(!again(&file, &[LOCK], "read", HERE).unwrap());
        give(&file, GOOD).unwrap();
        let first = offered(&file);
        let two = trust("two", 2);
        fs::write(dir.join("trust.json"), two.to_value().to_string()).unwrap();
        assert!(again(&file, &[LOCK], "read", HERE).unwrap());
        let then = offered(&file);
        assert_eq!(then["secret"], first["secret"]);
        assert_eq!(then["trust"], json!(two.id().to_string()));
        assert!(!again(&file, &[LOCK], "pay", HERE).unwrap());
        // It is for another place: a new one is needed.
        let there = &br#"{"at":"there"}"#[..];
        assert!(!again(&file, &[LOCK], "read", there).unwrap());
        // A program that asks for something else now.
        const OTHER: Package = Package {
            passes: &[Pass {
                limits: "[]",
                ..LOCK.passes[0]
            }],
            ..LOCK
        };
        assert!(!again(&file, &[OTHER], "read", HERE).unwrap());
        fs::remove_dir_all(dir).unwrap();
    }
}
