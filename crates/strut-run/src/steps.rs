//! `report` and `alert`: how a workflow says something.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};
use sr_core::{Step, StepCtx, StepError};

use crate::disk::{Disk, disk_failed, without_nulls};

/// `report`: signs `data` as a `state` report.
pub struct Report(pub Arc<Disk>);

/// `alert`: takes every alert that is true now, and tells what changed.
pub struct Alert {
    pub disk: Arc<Disk>,
    pub push: bool,
}

/// The one field a step takes.
fn only(config: Value, name: &str) -> Result<Value, StepError> {
    let bad = || StepError::new("bad_config", format!("the step takes `{name}` only"));
    let Value::Object(mut o) = config else {
        return Err(bad());
    };
    let value = o.remove(name).ok_or_else(bad)?;
    if o.is_empty() { Ok(value) } else { Err(bad()) }
}

fn refused(e: anyhow::Error) -> StepError {
    if let Some(e) = e.downcast_ref::<std::io::Error>() {
        return disk_failed(e);
    }
    // Ours, and it names fields only: see `sr_trust::Refusal`.
    StepError::new("bad_report", format!("It can't be reported: {e}"))
}

#[async_trait]
impl Step for Report {
    fn kind(&self) -> &'static str {
        "report"
    }

    fn looks(&self) -> bool {
        true
    }

    async fn run(&self, _: &StepCtx, config: Value) -> Result<Value, StepError> {
        let data = without_nulls(&only(config, "data")?).unwrap_or_default();
        self.0.report("state", data).map_err(refused)?;
        Ok(json!({}))
    }
}

#[async_trait]
impl Step for Alert {
    fn kind(&self) -> &'static str {
        "alert"
    }

    fn looks(&self) -> bool {
        true
    }

    async fn run(&self, ctx: &StepCtx, config: Value) -> Result<Value, StepError> {
        let Value::Array(alerts) = only(config, "alerts")? else {
            return Err(StepError::new("bad_config", "`alerts` must be a list"));
        };
        let changed = self.disk.alerts(&ctx.workflow, &alerts, self.push);
        let (new, cleared) = changed.map_err(refused)?;
        Ok(json!({ "new": new, "cleared": cleared }))
    }
}
