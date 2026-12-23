//! `macs.json`: who may use the tunnel besides whoever set the server up.

use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value};

use crate::error::Result;
use crate::json::{self, Fields, is_name};

/// The last number of the addresses a list may give. Those below are the
/// server's own to give, by hand.
pub const HOSTS: std::ops::RangeInclusive<u64> = 100..=254;

/// The whole list: whoever is not in it is out.
#[derive(Clone, Debug)]
pub struct Macs {
    pub version: u64,
    pub macs: Vec<Mac>,
    /// Of the signed `body`, for `check_version`.
    pub hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mac {
    pub name: String,
    /// Its WireGuard public key, as WireGuard writes it.
    pub key: String,
    /// The last number of its address in the tunnel.
    pub host: u64,
}

impl Macs {
    pub(crate) fn from_body(body: &Map<String, Value>) -> Result<Self> {
        let f = Fields::of(body, "macs", &["version", "macs"])?;
        let mut macs = Vec::new();
        for mac in f.array("macs")? {
            let f = Fields::new(mac, "mac", &["name", "key", "host"])?;
            let host = f.count("host")?;
            if !HOSTS.contains(&host) {
                return f.bad("host", "100 to 254");
            }
            macs.push(Mac {
                name: f.shaped("name", is_name, "a-z, 0-9 and -")?.into(),
                key: f.shaped("key", is_tunnel_key, "a WireGuard key")?.into(),
                host,
            });
        }
        let names: BTreeSet<_> = macs.iter().map(|m| &m.name).collect();
        let keys: BTreeSet<_> = macs.iter().map(|m| &m.key).collect();
        let hosts: BTreeSet<_> = macs.iter().map(|m| m.host).collect();
        if [names.len(), keys.len(), hosts.len()] != [macs.len(); 3] {
            return f.bad("macs", "a name, a key and an address of its own for each");
        }
        Ok(Self {
            version: f.count("version")?,
            macs,
            hash: json::hash(&body.clone().into())?,
        })
    }

    /// One line for each, as the door reads them: `name key host`.
    pub fn lines(&self) -> String {
        let line = |m: &Mac| format!("{} {} {}\n", m.name, m.key, m.host);
        self.macs.iter().map(line).collect()
    }
}

/// 32 bytes, in the one way base64 has to write them.
pub fn is_tunnel_key(s: &str) -> bool {
    STANDARD
        .decode(s)
        .is_ok_and(|b| b.len() == 32 && STANDARD.encode(b) == s)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const ANA: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=";
    const BEN: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI=";

    fn read(macs: &[(&str, &str, u64)]) -> Result<Macs> {
        let mac = |(name, key, host): &(&str, &str, u64)| json!({ "name": name, "key": key, "host": host });
        let macs: Vec<_> = macs.iter().map(mac).collect();
        Macs::from_body(json!({ "version": 1, "macs": macs }).as_object().unwrap())
    }

    #[test]
    fn the_door_gets_plain_lines() {
        let good = read(&[("ana", ANA, 100), ("ben", BEN, 254)]).unwrap();
        assert_eq!(good.lines(), format!("ana {ANA} 100\nben {BEN} 254\n"));
        assert_eq!(read(&[]).unwrap().lines(), "");
    }

    #[test]
    fn a_list_that_is_not_right_is_refused_whole() {
        // The same 32 bytes as ANA, written another way.
        let other = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAF=";
        for bad in [
            &[("ana", ANA, 99)][..],
            &[("ana", ANA, 255)],
            &[("ana", ANA, 100), ("ana", BEN, 101)],
            &[("ana", ANA, 100), ("ben", ANA, 101)],
            &[("ana", ANA, 100), ("ben", BEN, 100)],
            &[("ana\nben", ANA, 100)],
            &[("", ANA, 100)],
            &[("ana", other, 100)],
            &[("ana", "x 1.2.3.4/0", 100)],
            &[("ana", "", 100)],
        ] {
            assert!(read(bad).is_err(), "{bad:?}");
        }
        for bad in [
            json!({ "version": 1 }),
            json!({ "version": 1, "macs": [], "all": true }),
        ] {
            assert!(Macs::from_body(bad.as_object().unwrap()).is_err(), "{bad}");
        }
    }
}
