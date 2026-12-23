//! When each workflow runs next. It holds no clock and starts nothing, so
//! the caller decides both; what it promises is that one workflow never has
//! two runs at once, scheduled or asked for.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct Schedule {
    entries: BTreeMap<String, Entry>,
}

#[derive(Default)]
struct Entry {
    every: Option<Duration>,
    next: Option<Instant>,
    running: bool,
}

impl Schedule {
    /// Sets how often a workflow runs. One that is new, or changed, is due at
    /// once.
    pub fn set(&mut self, name: &str, every: Option<Duration>, now: Instant) {
        let e = self.entries.entry(name.into()).or_default();
        if e.every != every {
            e.every = every;
            e.next = every.map(|_| now);
        }
    }

    /// The workflows whose turn it is and which aren't running.
    pub fn due(&self, now: Instant) -> Vec<String> {
        let due = |e: &Entry| !e.running && e.next.is_some_and(|t| t <= now);
        let names = self.entries.iter().filter(|(_, e)| due(e));
        names.map(|(n, _)| n.clone()).collect()
    }

    /// Claims a workflow for one run. False: it is running already. `turn` is
    /// the time now for a scheduled run, and None for one that was asked for.
    #[must_use]
    pub fn begin(&mut self, name: &str, turn: Option<Instant>) -> bool {
        let e = self.entries.entry(name.into()).or_default();
        if e.running {
            return false;
        }
        e.running = true;
        // Turns missed during a long run are dropped, not made up for.
        if let Some(now) = turn {
            e.next = e.every.map(|every| now + every);
        }
        true
    }

    pub fn end(&mut self, name: &str) {
        if let Some(e) = self.entries.get_mut(name) {
            e.running = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_run_at_a_time_and_no_catching_up() {
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        let mut s = Schedule::default();
        s.set("watch", Some(Duration::from_secs(60)), t0);
        s.set("open", None, t0);
        assert_eq!(s.due(t0), ["watch"]);
        assert!(s.begin("watch", Some(t0)));
        assert!(!s.begin("watch", Some(t0)));
        assert!(s.due(at(200)).is_empty());
        s.end("watch");
        assert_eq!(s.due(at(200)), ["watch"]);
        assert!(s.begin("watch", Some(at(200))));
        s.end("watch");
        assert!(s.due(at(259)).is_empty());
        assert_eq!(s.due(at(260)), ["watch"]);
        // The same setting again doesn't make it due sooner.
        s.set("watch", Some(Duration::from_secs(60)), at(210));
        assert!(s.due(at(211)).is_empty());
        s.set("watch", None, at(300));
        assert!(s.due(at(999)).is_empty());
    }

    /// Or whoever may ask for `watch` could keep its own turn from coming.
    #[test]
    fn a_run_someone_asked_for_is_not_its_turn() {
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        let mut s = Schedule::default();
        s.set("watch", Some(Duration::from_secs(60)), t0);
        assert!(s.begin("watch", Some(t0)));
        s.end("watch");
        for _ in 0..5 {
            assert!(s.begin("watch", None));
            assert!(s.due(at(60)).is_empty());
            s.end("watch");
        }
        assert!(s.due(at(59)).is_empty());
        assert_eq!(s.due(at(60)), ["watch"]);
    }
}
