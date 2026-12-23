//! What a built-in step is. Steps are compiled in: there is no other kind.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use serde_json::Value;

/// One built-in step type. `config` arrives with its templates resolved.
#[async_trait]
pub trait Step: Send + Sync {
    /// The type as a workflow writes it, e.g. `cln/open`.
    fn kind(&self) -> &'static str;

    /// Whether it changes nothing outside the runner. Only such steps may be
    /// in a `look` workflow, which an agent runs with nobody asked. Say yes
    /// only when that is so for every config.
    fn looks(&self) -> bool {
        false
    }

    /// The units it counts against a permission's `limits`, e.g. `sats`. A
    /// limit in a unit that no step here counts would hold nobody back, so
    /// the runner refuses it.
    fn counts(&self) -> &'static [&'static str] {
        &[]
    }

    async fn run(&self, ctx: &StepCtx, config: Value) -> Result<Value, StepError>;
}

/// What a step may reach during one run.
#[derive(Clone)]
pub struct StepCtx {
    pub workflow: String,
    pub run_id: String,
    pub step_id: String,
    pub grant: Grant,
    pub secrets: Arc<dyn Secrets>,
}

/// The most of each unit one run may use: `{ "sats": 50000 }`.
pub type UnitLimits = BTreeMap<String, u64>;

/// What the run's signer allowed, over every layer of their permission.
#[derive(Clone, Debug, Default)]
pub struct Grant {
    limits: UnitLimits,
    /// What this run's steps have asked for. Clones share it.
    spent: Arc<Mutex<UnitLimits>>,
}

impl Grant {
    pub fn new(limits: UnitLimits) -> Self {
        Self {
            limits,
            spent: Arc::default(),
        }
    }

    /// The most of `unit` the run may use. `None`: nobody set a limit.
    pub fn limit(&self, unit: &str) -> Option<u64> {
        self.limits.get(unit).copied()
    }

    /// Counts what a step is about to use. False, and nothing counted: with
    /// the run's earlier steps it is over the limit.
    pub fn spend(&self, unit: &str, amount: u64) -> bool {
        let Some(max) = self.limit(unit) else {
            return true;
        };
        let mut spent = self.spent.lock().unwrap_or_else(PoisonError::into_inner);
        let before = spent.get(unit).copied().unwrap_or(0);
        let Some(all) = before.checked_add(amount).filter(|all| *all <= max) else {
            return false;
        };
        spent.insert(unit.into(), all);
        true
    }
}

/// Opens a secret for one step type. It refuses a name the workflow's
/// manifest doesn't list, or a step type the secret isn't sealed for.
pub trait Secrets: Send + Sync {
    fn open(&self, name: &str, step_kind: &str) -> Result<Secret, StepError>;
}

/// A secret's value. It prints as `[secret]` and cannot be serialized.
#[derive(Clone)]
pub struct Secret {
    value: String,
    /// The signed binding, e.g. the address it is for.
    pub binding: Value,
}

impl Secret {
    pub fn new(value: String, binding: Value) -> Self {
        Self { value, binding }
    }

    /// The value itself, for the one call it is for.
    pub fn expose(&self) -> &str {
        &self.value
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[secret]")
    }
}

/// A step's failure: a short code and a sentence a person can read. Never a
/// raw error from elsewhere, which could carry a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepError {
    pub code: &'static str,
    pub message: String,
}

impl StepError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for StepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for StepError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_never_prints() {
        let s = Secret::new("hunter2".into(), Value::Null);
        assert_eq!(format!("{s:?}"), "[secret]");
    }

    #[test]
    fn each_unit_has_a_limit_of_its_own() {
        let grant = Grant::new([("sats".into(), 10), ("servers".into(), 1)].into());
        // Two steps of one run: each has a copy.
        assert!(grant.clone().spend("sats", 6));
        assert!(!grant.clone().spend("sats", 6) && !grant.spend("sats", u64::MAX));
        assert!(grant.spend("servers", 1) && !grant.spend("servers", 1));
        assert!(grant.spend("sats", 4) && !grant.spend("sats", 1));
        assert!(grant.spend("other", u64::MAX) && grant.limit("other").is_none());
    }
}
