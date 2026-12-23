//! The packages this program was built with, opened with their keys.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use sr_core::{Package, Pass, Step};
use sr_trust::RunnerKeys;

#[derive(Default)]
pub struct Packages {
    pub steps: Vec<Arc<dyn Step>>,
    pub ids: BTreeMap<String, String>,
    /// Each with who the runner is to its package.
    pub passes: Vec<(Pass, String)>,
}

impl Packages {
    pub fn open(packages: &[Package], keys: &RunnerKeys) -> Result<Self> {
        let mut all = Self::default();
        for Package { name, open, passes } in packages {
            let opened = open(&keys.package_key(name))
                .with_context(|| format!("{name} can't use its key"))?;
            for step in &opened.steps {
                let (ours, kind) = (format!("{name}/"), step.kind());
                ensure!(kind.starts_with(&ours), "{kind} is not a step of {name}");
            }
            all.steps.extend(opened.steps);
            for pass in *passes {
                let id = opened.id.clone();
                let id = id.with_context(|| format!("{name} has no id to lock a pass to"))?;
                all.passes.push((*pass, id));
            }
            if let Some(id) = opened.id {
                all.ids.insert((*name).into(), id);
            }
        }
        Ok(all)
    }
}
