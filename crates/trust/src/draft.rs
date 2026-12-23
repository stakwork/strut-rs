//! A request: as the app proposes it, and as each approver signs it.

use baklava::{Action, Id, Nonce};
use serde_json::{Map, Value, json};

use crate::app::REQUEST_LASTS;
use crate::error::{Result, refuse};
use crate::json::{Fields, is_hash, is_id, is_name};
use crate::workflow::Workflow;
use crate::{Code, Kind};

/// What is asked for. Its shape is right; nothing else has been checked.
///
/// The id and the times are the proposal's own. Every approver signs exactly
/// those, never ones of their own: so two approvals of one proposal share one
/// id and one end, and the runner's record of the id outlives both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draft {
    pub id: Nonce,
    pub workflow: String,
    pub workflow_hash: String,
    pub input: Map<String, Value>,
    /// Unix seconds.
    pub from: u64,
    pub until: u64,
}

impl Draft {
    /// Reads `proposals/<id>.json`, which nobody signed.
    pub fn from_json(value: &Value) -> Result<Self> {
        let known = ["id", "workflow", "workflow_hash", "input", "from", "until"];
        let f = Fields::new(value, "proposal", &known)?;
        let id = Nonce::parse(f.shaped("id", is_id, "32 hex characters")?);
        let (Some(id), from, until) = (id, f.count("from")?, f.count("until")?) else {
            return f.bad("id", "32 hex characters");
        };
        if until <= from {
            return f.bad("until", "after from");
        }
        Self::read(&f, id, from, until)
    }

    /// Reads the body of a request.
    pub(crate) fn of(action: &Action) -> Result<Self> {
        let known = ["workflow", "workflow_hash", "input"];
        let f = Fields::of(&action.body, "body", &known)?;
        Self::read(&f, action.id, action.from, action.until)
    }

    fn read(f: &Fields, id: Nonce, from: u64, until: u64) -> Result<Self> {
        let hash = f.shaped("workflow_hash", is_hash, "a SHA-256 in hex")?;
        Ok(Self {
            id,
            workflow: f.shaped("workflow", is_name, "a workflow's name")?.into(),
            workflow_hash: hash.into(),
            input: f.object("input")?.clone(),
            from,
            until,
        })
    }

    pub fn to_json(&self) -> Value {
        let mut all = self.body();
        all.insert("id".into(), self.id.to_string().into());
        all.insert("from".into(), self.from.into());
        all.insert("until".into(), self.until.into());
        all.into()
    }

    fn body(&self) -> Map<String, Value> {
        let body = json!({
            "workflow": self.workflow, "workflow_hash": self.workflow_hash, "input": self.input,
        });
        body.as_object().cloned().unwrap_or_default()
    }

    /// What an approver signs, for a server, under the grant they hold.
    pub fn action(&self, server: &str, grant: Id) -> Action {
        Action {
            grant,
            at: server.into(),
            type_name: Kind::Request.as_str().into(),
            id: self.id,
            from: self.from,
            until: self.until,
            body: self.body(),
        }
    }

    /// Whether it may still be signed. The runner's own check of a request is
    /// Baklava's, by the same rules.
    pub fn check_time(&self, now: u64) -> Result<()> {
        let no = |code, detail: &str| refuse(Code::Baklava(code), detail);
        if self.until.saturating_sub(self.from) > REQUEST_LASTS {
            let detail = "a request lasts ten minutes at most";
            return no(baklava::Code::LastsTooLong, detail);
        }
        if now >= self.until {
            return no(baklava::Code::Expired, "the request has ended");
        }
        if self.from > now.saturating_add(baklava::AHEAD) {
            return no(baklava::Code::NotYet, "the request has not started");
        }
        Ok(())
    }

    /// Checks that `workflow` is the one meant, and takes this input.
    pub fn check_workflow(&self, workflow: &Workflow) -> Result<()> {
        self.check_version(workflow)?;
        workflow.manifest.check_input(&self.input)
    }

    pub(crate) fn check_version(&self, workflow: &Workflow) -> Result<()> {
        if workflow.hash != self.workflow_hash {
            let detail = "the workflow is not the version that was approved";
            return refuse(Code::WorkflowChanged, detail);
        }
        Ok(())
    }
}
