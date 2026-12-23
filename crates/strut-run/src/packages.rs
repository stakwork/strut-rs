//! The packages this program was built with, opened with their keys.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use sr_core::{Package, Step};
use sr_trust::RunnerKeys;

#[derive(Default)]
pub struct Packages {
    pub steps: Vec<Arc<dyn Step>>,
    pub ids: BTreeMap<String, String>,
}

impl Packages {
    pub fn open(packages: &[Package], keys: &RunnerKeys) -> Result<Self> {
        let mut all = Self::default();
        for Package { name, open } in packages {
            let opened = open(&keys.package_key(name))
                .with_context(|| format!("{name} can't use its key"))?;
            for step in &opened.steps {
                let (ours, kind) = (format!("{name}/"), step.kind());
                ensure!(kind.starts_with(&ours), "{kind} is not a step of {name}");
            }
            all.steps.extend(opened.steps);
            if let Some(id) = opened.id {
                all.ids.insert((*name).into(), id);
            }
        }
        Ok(all)
    }
}
