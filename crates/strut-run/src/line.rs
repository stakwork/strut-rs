//! `read-line`: what is in the text that Peel puts at the end of the line a
//! person pastes. Read here and not by a shell, which would run what it can't
//! read right.

use anyhow::{Result, bail, ensure};
use baklava::Trust;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sr_trust::json::{is_name, parse};
use sr_trust::macs::is_tunnel_key;

/// Gives one value a line, each safe in any shell: the server's name, where a
/// Mac reaches it, the Mac's name and key, the organization, and its record.
pub fn read(text: &str) -> Result<String> {
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(text) else {
        bail!("the line was cut short or changed: copy all of it again");
    };
    let all = parse(&bytes)?;
    let fields = |v: &Value, names: &[&str]| {
        let known = |o: &serde_json::Map<String, Value>| {
            o.len() == names.len() && names.iter().all(|n| o.contains_key(*n))
        };
        v.as_object().is_some_and(known)
    };
    ensure!(
        fields(&all, &["v", "server", "endpoint", "trust", "mac"])
            && fields(&all["mac"], &["name", "key"])
            && all["v"] == json!(1),
        "this line is for another version of this program"
    );
    let word = |v: &Value, ok: fn(&str) -> bool, what: &str| match v.as_str() {
        Some(s) if ok(s) => Ok(s.to_owned()),
        _ => bail!("the line has no {what}"),
    };
    let trust = Trust::from_value(&all["trust"])?;
    let lines = [
        word(&all["server"], is_name, "name for the server")?,
        word(&all["endpoint"], is_endpoint, "address of the server")?,
        word(&all["mac"]["name"], is_name, "name for the Mac")?,
        word(&all["mac"]["key"], is_tunnel_key, "key of the Mac")?,
        trust.org().to_owned(),
        trust.to_value().to_string(),
    ];
    Ok(lines.join("\n"))
}

/// `host:port`, as WireGuard takes it.
fn is_endpoint(s: &str) -> bool {
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    let name = |c: char| c.is_ascii_alphanumeric() || c == '.' || c == '-';
    let v6 = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    let good = match v6 {
        Some(ip) => ip.parse::<std::net::Ipv6Addr>().is_ok(),
        None => (1..=253).contains(&host.len()) && host.chars().all(name) && !host.starts_with('-'),
    };
    good && port
        .parse::<u16>()
        .is_ok_and(|p| p > 0 && p.to_string() == port)
}

#[cfg(test)]
mod tests {
    use baklava::{Alg, SecretKey};

    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=";

    fn good() -> Value {
        let key = SecretKey::from_bytes(Alg::Ed25519, &[1; 32])
            .unwrap()
            .public();
        let trust = Trust::first("home", key.clone().into(), key.into()).unwrap();
        json!({ "v": 1, "server": "lsp", "endpoint": "node.example.com:51820",
            "trust": trust.to_value(), "mac": { "name": "my-mac", "key": KEY } })
    }

    fn text(v: &Value) -> String {
        URL_SAFE_NO_PAD.encode(v.to_string())
    }

    #[test]
    fn it_says_what_is_in_the_line() {
        let said = read(&text(&good())).unwrap();
        let said: Vec<_> = said.lines().collect();
        assert_eq!(
            said[..5],
            ["lsp", "node.example.com:51820", "my-mac", KEY, "home"]
        );
        assert_eq!(parse(said[5].as_bytes()).unwrap(), good()["trust"]);
        for endpoint in ["1.2.3.4:1", "[2001:db8::1]:51820"] {
            let mut v = good();
            v["endpoint"] = endpoint.into();
            read(&text(&v)).unwrap();
        }
    }

    #[test]
    fn it_takes_nothing_a_shell_could_trip_over() {
        for (at, bad) in [
            ("/server", json!("a b")),
            ("/server", json!("$(id)")),
            ("/server", json!("a\nb")),
            ("/endpoint", json!("node.example.com")),
            ("/endpoint", json!("node.example.com:0")),
            ("/endpoint", json!("node.example.com:051")),
            ("/endpoint", json!("-x:1")),
            ("/endpoint", json!("a;id:1")),
            ("/endpoint", json!("[1.2.3.4]:1")),
            ("/mac/name", json!("My Mac")),
            ("/mac/key", json!("x")),
            ("/trust", json!({})),
            ("/v", json!(2)),
        ] {
            let mut v = good();
            *v.pointer_mut(at).unwrap() = bad;
            assert!(read(&text(&v)).is_err(), "{at}");
        }
        let mut more = good();
        more["also"] = json!(1);
        assert!(read(&text(&more)).is_err());
        let whole = text(&good());
        assert!(read(&whole[..whole.len() - 9]).is_err());
        assert!(read("").is_err());
    }
}
