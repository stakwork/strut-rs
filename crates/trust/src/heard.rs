//! What was taken back, as far as whoever reads the store has heard.

use std::collections::BTreeMap;

use baklava::{Id, Revoked};

use crate::error::{Code, Result, refuse};
use crate::reader::Reader;

/// How many layers can be taken back one by one that stand on one first layer.
/// On one second layer it is half of that, on one third layer a third, and so
/// on. A holder can hand on, and take back, as many layers of their own as they
/// like: this way they never use up the room of whoever let them in, nor that
/// of anyone else who was let in there.
pub const MOST_ONE_BY_ONE: usize = 4096;

/// It only grows, but for what stands on a layer that is gone itself. It never
/// goes by the clock: one that is wrong for a moment brings nothing back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heard {
    /// All of it: what a [`Reader`] is given.
    pub revoked: Revoked,
    /// Those of them that no list of the organization has named, each with the
    /// layers it stood on, the first layer first.
    pub one_by_one: BTreeMap<Id, Vec<Id>>,
}

impl Heard {
    /// Nothing yet.
    pub fn new(org: &str) -> Self {
        Self {
            revoked: Revoked::new(org),
            one_by_one: BTreeMap::new(),
        }
    }

    /// Takes `revoked.json`, the organization's own list.
    pub fn list(&mut self, reader: &Reader, bytes: &[u8], now: u64) -> Result<()> {
        let mut list = Revoked::new(reader.org());
        reader.revoked_list(bytes, now, &mut list)?;
        reader.revoked_list(bytes, now, &mut self.revoked)?;
        // From now on these are the organization's word.
        self.one_by_one.retain(|id, _| !list.ids.contains_key(id));
        self.drop_above(|id| list.ids.contains_key(id));
        Ok(())
    }

    /// Takes `revokes/<name>.json`, one layer. `false`: it was gone already,
    /// by itself or with a layer it stood on.
    pub fn one(&mut self, reader: &Reader, name: &str, bytes: &[u8]) -> Result<bool> {
        let it = reader.revoke(name, bytes)?;
        let gone = |id: &Id| self.revoked.ids.contains_key(id);
        if gone(&it.id) || it.under.iter().any(gone) {
            return Ok(false);
        }
        // Before there is a question of room: whoever filled it stands on this.
        self.drop_above(|id| *id == it.id);
        for (below, layer) in it.under.iter().enumerate() {
            let on_it = self.one_by_one.values().filter(|u| u.contains(layer));
            if on_it.count() >= MOST_ONE_BY_ONE / (below + 1) {
                let detail = "too many were taken back one by one here: the organization's list \
                              has room, or take back the layer they stand on";
                return refuse(Code::TooMany, detail);
            }
        }
        self.revoked.ids.insert(it.id, it.until);
        self.one_by_one.insert(it.id, it.under);
        Ok(true)
    }

    /// What stands on a layer that is gone is gone with it, and needs no
    /// remembering of its own.
    fn drop_above(&mut self, gone: impl Fn(&Id) -> bool) {
        let all = &mut self.revoked.ids;
        self.one_by_one.retain(|id, under| {
            let stays = !under.iter().any(&gone);
            if !stays {
                all.remove(id);
            }
            stays
        });
    }
}
