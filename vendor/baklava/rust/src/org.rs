//! Section 11: the organization's keys, and taking a permission back.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::error::{Code, Result, refuse};
use crate::json::{Fields, Hex, Id};
use crate::keys::Alg;
use crate::signed::sealed::Content as _;
use crate::signed::{Content, Kind, Message, Signed, sealed, to_map};
use crate::signer::{Signer, check_each};

/// The trust record: whose word a verifier takes for one organization.
///
/// The first is put there by hand. A verifier MUST keep the last one it took
/// where it survives a restart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trust {
    org: String,
    seq: u64,
    prev: Option<Id>,
    grants: Signer,
    changes: Signer,
    id: Id,
}

impl Trust {
    /// An organization's first record. `grants` signs first layers and
    /// revocations, `changes` only the next record: they should differ.
    pub fn first(org: &str, grants: Signer, changes: Signer) -> Result<Self> {
        let trust = Self::made(org.into(), 1, None, grants, changes)?;
        Self::from_value(&trust.to_value())
    }

    fn made(
        org: String,
        seq: u64,
        prev: Option<Id>,
        grants: Signer,
        changes: Signer,
    ) -> Result<Self> {
        let mut trust = Self {
            org,
            seq,
            prev,
            grants,
            changes,
            id: Hex([0; 32]),
        };
        trust.id = Message::new(Self::KIND, &trust.to_value())?.id();
        Ok(trust)
    }

    /// Reads a record this verifier already trusts: from its own config or
    /// disk, never from outside. It has no `sigs`.
    pub fn from_value(value: &Value) -> Result<Self> {
        crate::signed::read(value, &[], Alg::ALL)
    }

    pub fn to_value(&self) -> Value {
        Value::Object(to_map(self))
    }

    /// The next record, not signed yet. This one's `changes` and both of the
    /// new signers must sign it.
    pub fn next(&self, grants: Signer, changes: Signer) -> Result<Signed<Self>> {
        let (org, prev) = (self.org.clone(), Some(self.id));
        Signed::new(Self::made(org, self.seq + 1, prev, grants, changes)?)
    }

    /// The next record, if it is signed as it must be and follows this one.
    pub(crate) fn take_next(&self, next: Signed<Self>) -> Result<Self> {
        let new = next.content();
        if new.org != self.org {
            return refuse(Code::WrongOrg, "the record is another organization's");
        }
        if new.seq != self.seq + 1 || new.prev != Some(self.id) {
            let detail = "it was signed to follow another record";
            return refuse(Code::BadSignature, detail);
        }
        let three = [&self.changes, &new.grants, &new.changes];
        check_each(&three, next.message(), next.sigs())?;
        for signer in three {
            signer.check_enough(next.sigs())?;
        }
        Ok(new.clone())
    }

    /// What the next record names as its `prev`.
    pub fn id(&self) -> Id {
        self.id
    }

    pub fn org(&self) -> &str {
        &self.org
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn grants(&self) -> &Signer {
        &self.grants
    }

    pub fn changes(&self) -> &Signer {
        &self.changes
    }
}

impl Content for Trust {}

impl sealed::Content for Trust {
    const KIND: Kind = Kind::Root;
    const AT: &'static str = "record";
    const FIELDS: &'static [&'static str] = &["org", "seq", "prev", "grants", "changes"];

    fn read(f: &Fields, algs: &[Alg]) -> Result<Self> {
        let seq = seq(f)?;
        let prev = match f.text("prev")? {
            "" => None,
            _ => Some(f.hex("prev")?),
        };
        if (seq == 1) != prev.is_none() {
            return f.bad("prev", "\"\" in the first record, and in no other");
        }
        let grants = Signer::read(f.get("grants")?, algs)?;
        let changes = Signer::read(f.get("changes")?, algs)?;
        Self::made(f.name("org")?, seq, prev, grants, changes)
    }

    fn fields(&self) -> Map<String, Value> {
        let prev = self.prev.map(|id| id.to_string()).unwrap_or_default();
        let fields = [
            ("org", self.org.as_str().into()),
            ("seq", self.seq.into()),
            ("prev", prev.into()),
            ("grants", self.grants.to_value()),
            ("changes", self.changes.to_value()),
        ];
        fields
            .map(|(k, v)| (k.to_string(), v))
            .into_iter()
            .collect()
    }
}

/// Counted from 1.
fn seq(f: &Fields) -> Result<u64> {
    match f.whole("seq")? {
        0 => f.bad("seq", "1 or more"),
        seq => Ok(seq),
    }
}

/// Takes back one layer, and everything above it. Send it with the grant:
/// [`Grant::with_revoke`](crate::Grant::with_revoke).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revoke {
    pub org: String,
    /// The layer's.
    pub id: Id,
}

impl Content for Revoke {}

impl sealed::Content for Revoke {
    const KIND: Kind = Kind::Revoke;
    const AT: &'static str = "revoke";
    const FIELDS: &'static [&'static str] = &["org", "id"];

    fn read(f: &Fields, _: &[Alg]) -> Result<Self> {
        Ok(Self {
            org: f.name("org")?,
            id: f.hex("id")?,
        })
    }

    fn fields(&self) -> Map<String, Value> {
        let fields = [
            ("org", self.org.as_str().into()),
            ("id", self.id.to_string().into()),
        ];
        fields
            .map(|(k, v)| (k.to_string(), v))
            .into_iter()
            .collect()
    }
}

/// The organization's own list of every layer that is revoked and could still
/// be in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedList {
    pub org: String,
    /// Only goes up.
    pub seq: u64,
    pub from: u64,
    /// Each layer's id, and its `until`.
    pub ids: BTreeMap<Id, u64>,
}

impl Content for RevokedList {}

impl sealed::Content for RevokedList {
    const KIND: Kind = Kind::Revoked;
    const AT: &'static str = "list";
    const FIELDS: &'static [&'static str] = &["org", "seq", "from", "ids"];

    fn read(f: &Fields, _: &[Alg]) -> Result<Self> {
        let mut ids = BTreeMap::new();
        for entry in f.list("ids")? {
            let e = Fields::new(entry, "entry", &["id", "until"])?;
            let id = e.hex("id")?;
            if ids.last_key_value().is_some_and(|(last, _)| *last >= id) {
                return f.bad("ids", "sorted by id, each once");
            }
            ids.insert(id, e.whole("until")?);
        }
        Ok(Self {
            org: f.name("org")?,
            seq: seq(f)?,
            from: f.whole("from")?,
            ids,
        })
    }

    fn fields(&self) -> Map<String, Value> {
        // By the bytes, which is the order of their hex.
        let one = |(id, until): (&Id, &u64)| json!({ "id": id.to_string(), "until": until });
        let fields = [
            ("org", self.org.as_str().into()),
            ("seq", self.seq.into()),
            ("from", self.from.into()),
            ("ids", Value::Array(self.ids.iter().map(one).collect())),
        ];
        fields
            .map(|(k, v)| (k.to_string(), v))
            .into_iter()
            .collect()
    }
}

/// What a verifier has heard about revoked layers of one organization, single
/// ones and lists together. Plain data: keep it where it survives a restart.
///
/// It only ever grows, but for [`forget`](Self::forget): a later list that
/// leaves a layer out does not bring it back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revoked {
    /// Whose layers these are. A verifier of another organization refuses it.
    pub org: String,
    /// Each layer's id, and until when it has to be remembered.
    pub ids: BTreeMap<Id, u64>,
    /// The highest `seq` of the lists taken so far; 0 for none.
    pub seq: u64,
    /// The latest `from` of those lists: how fresh the organization's word is.
    pub from: u64,
}

impl Revoked {
    /// For a verifier that has heard nothing yet.
    pub fn new(org: impl Into<String>) -> Self {
        Self {
            org: org.into(),
            ids: BTreeMap::new(),
            seq: 0,
            from: 0,
        }
    }

    pub(crate) fn add(&mut self, id: Id, until: u64) {
        let kept = self.ids.entry(id).or_insert(until);
        *kept = until.max(*kept);
    }

    pub(crate) fn take_list(&mut self, list: &RevokedList) -> Result<()> {
        if list.seq < self.seq {
            return refuse(Code::ListTooOld, "a newer list has been seen");
        }
        self.seq = list.seq;
        self.from = self.from.max(list.from);
        list.ids
            .iter()
            .for_each(|(id, until)| self.add(*id, *until));
        Ok(())
    }

    /// Drops what has ended by itself, so that this does not grow for ever.
    pub fn forget(&mut self, now: u64) {
        self.ids.retain(|_, until| *until > now);
    }
}
