//! Reads what people and agents signed, for one server.

use std::ops::Deref;
use std::sync::Arc;

use baklava::{
    Action, Alg, Allowed, Checked, Grant, Id, NotRecorded, Revoked, SecretKey, Signed, Stack,
    Trust, Unrecorded, Used, Verifier,
};
use serde_json::{Map, Value};

use crate::app::{Allows, Ask, Limits, StrutRun, Workflows, tightest};
use crate::error::{Code, Refusal, Result, refuse};
use crate::macs::Macs;
use crate::seal::SealedSecret;
use crate::workflow::Workflow;

/// What a signed action is: its `type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Used once.
    Request,
    /// The rest stand until they end.
    Workflow,
    Secret,
    Macs,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Request => "request",
            Kind::Workflow => "workflow",
            Kind::Secret => "secret",
            Kind::Macs => "macs",
        }
    }
}

/// Whose word this runner takes, and which server it is. From its own config,
/// never from the store.
#[derive(Clone, Debug)]
pub struct Reader {
    trust: Trust,
    server: String,
}

/// A workflow, a secret or a list that was good when it was read. It may not be any
/// more: its signer may be cut off, and its permission ends. So ask
/// [`Reader::check_again`] at each use.
#[derive(Clone, Debug)]
pub struct Standing<T> {
    what: T,
    kind: Kind,
    /// The smallest its signer's permission sets, for each unit.
    pub limits: Limits,
    bytes: Vec<u8>,
}

impl<T> Deref for Standing<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.what
    }
}

/// One layer that is gone, and the layers it stood on, the first one first.
pub(crate) struct TakenBack {
    pub id: Id,
    pub until: u64,
    pub under: Vec<Id>,
}

/// A request that passed every check but the last: whether its id was used
/// before.
#[derive(Debug)]
pub struct Request {
    run: Run,
    unrecorded: Unrecorded<StrutRun>,
}

/// What to run.
#[derive(Debug)]
pub struct Run {
    pub id: String,
    pub workflow: Arc<Standing<Workflow>>,
    pub input: Map<String, Value>,
    /// Every limit there is: of who asked, and of the workflow's author.
    pub limits: Limits,
    /// Who asked, by the name in each layer, the organization's first.
    pub who: String,
    pub until: u64,
}

impl Request {
    /// To look at. It is not permission yet.
    pub fn run(&self) -> &Run {
        &self.run
    }

    /// Records its id, and only then gives what may run.
    pub fn record<U: Used>(
        self,
        now: u64,
        used: &mut U,
    ) -> std::result::Result<Run, NotRecorded<U::Error>> {
        self.unrecorded.record(now, used).map(|_| self.run)
    }
}

impl Reader {
    pub fn new(trust: Trust, server: &str) -> Result<Self> {
        if !crate::json::is_name(server) {
            return refuse(Code::Malformed, "a server's name is a-z, 0-9 and -");
        }
        let reader = Self {
            trust,
            server: server.into(),
        };
        reader.verifier(Kind::Request, Workflows::new())?;
        Ok(reader)
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    /// The organization's name.
    pub fn org(&self) -> &str {
        self.trust.org()
    }

    /// For the one kind of action that belongs in the place it was found.
    fn verifier(&self, takes: Kind, workflows: Workflows) -> Result<Verifier<StrutRun>> {
        let app = StrutRun {
            server: self.server.clone(),
            takes,
            workflows,
        };
        Ok(Verifier::new(app, self.trust.clone(), [&self.server])?)
    }

    /// Reads a grant by itself: what each of its layers allows. It proves
    /// nothing about whoever sent it.
    pub fn grant(&self, bytes: &[u8], now: u64, revoked: &Revoked) -> Result<Stack<Allows>> {
        let verifier = self.verifier(Kind::Request, Workflows::new())?;
        Ok(verifier.grant(bytes, now, revoked)?)
    }

    /// Reads `requests/<id>.json`, for one of `workflows`, whose own
    /// permission must still be good too. `None`: a group holds the grant, and
    /// not enough of it has signed yet.
    pub fn request(
        &self,
        id: &str,
        bytes: &[u8],
        now: u64,
        revoked: &Revoked,
        workflows: Workflows,
    ) -> Result<Option<Request>> {
        let verifier = self.verifier(Kind::Request, workflows)?;
        let unrecorded = match verifier.action(bytes, now, revoked) {
            Ok(Checked::Once(unrecorded)) => unrecorded,
            Ok(Checked::Standing(_)) => return other_kind(),
            Err(e) if e.code() == Some(baklava::Code::NotEnough) => {
                return match begun(&verifier, bytes, now, revoked) {
                    true => Ok(None),
                    false => Err(e.into()),
                };
            }
            Err(e) => return Err(e.into()),
        };
        let action = unrecorded.action();
        if action.id.to_string() != id {
            return refuse(Code::WrongName, "the request is stored under another id");
        }
        let Ask::Request { workflow, input } = unrecorded.ask() else {
            return other_kind();
        };
        self.check_again(workflow, now, revoked)
            .map_err(|e| Refusal::new(e.code, format!("its workflow: {}", e.detail)))?;
        // Only now: a pattern can take long, and who asks may not use this one.
        workflow.manifest.check_input(input)?;
        let limits = [&limits(unrecorded.stack()), &workflow.limits];
        let run = Run {
            id: id.into(),
            workflow: workflow.clone(),
            input: input.clone(),
            limits: tightest(limits),
            who: who(unrecorded.stack()),
            until: action.until,
        };
        Ok(Some(Request { run, unrecorded }))
    }

    /// Reads `workflows/<name>.json`. The caller then runs `check_version`,
    /// and checks the YAML's own steps against `manifest.steps`.
    pub fn workflow(
        &self,
        name: &str,
        bytes: &[u8],
        now: u64,
        revoked: &Revoked,
    ) -> Result<Standing<Workflow>> {
        let allowed = self.standing(Kind::Workflow, bytes, now, revoked)?;
        let workflow = Workflow::from_body(&allowed.action().body)?;
        if workflow.name != name {
            return refuse(Code::WrongName, "the workflow is stored under another name");
        }
        Ok(Standing {
            what: workflow,
            kind: Kind::Workflow,
            limits: limits(allowed.stack()),
            bytes: bytes.into(),
        })
    }

    /// Reads `secrets/<name>.json`. The caller then runs `check_version`.
    pub fn secret(
        &self,
        name: &str,
        bytes: &[u8],
        now: u64,
        revoked: &Revoked,
    ) -> Result<Standing<SealedSecret>> {
        let allowed = self.standing(Kind::Secret, bytes, now, revoked)?;
        let Ask::Secret(secret) = allowed.ask() else {
            return other_kind();
        };
        if secret.name != name {
            return refuse(Code::WrongName, "the secret is stored under another name");
        }
        Ok(Standing {
            what: secret.clone(),
            kind: Kind::Secret,
            limits: limits(allowed.stack()),
            bytes: bytes.into(),
        })
    }

    /// Reads `macs.json`. The caller then runs `check_version`.
    pub fn macs(&self, bytes: &[u8], now: u64, revoked: &Revoked) -> Result<Standing<Macs>> {
        let allowed = self.standing(Kind::Macs, bytes, now, revoked)?;
        let Ask::Macs(macs) = allowed.ask() else {
            return other_kind();
        };
        Ok(Standing {
            what: macs.clone(),
            kind: Kind::Macs,
            limits: limits(allowed.stack()),
            bytes: bytes.into(),
        })
    }

    /// The id of the organization's record: whose word this is, in 64 hex.
    pub fn trust_id(&self) -> String {
        self.trust.id().to_string()
    }

    /// Whether it is still good, by every check it passed when it was read.
    pub fn check_again<T>(&self, it: &Standing<T>, now: u64, revoked: &Revoked) -> Result<()> {
        self.standing(it.kind, &it.bytes, now, revoked).map(|_| ())
    }

    fn standing(
        &self,
        kind: Kind,
        bytes: &[u8],
        now: u64,
        revoked: &Revoked,
    ) -> Result<Allowed<StrutRun>> {
        let verifier = self.verifier(kind, Workflows::new())?;
        match verifier.action(bytes, now, revoked)? {
            Checked::Standing(allowed) => Ok(allowed),
            Checked::Once(_) => other_kind(),
        }
    }

    /// Reads `revoked.json`, the organization's own list, and adds it to
    /// `revoked`.
    pub fn revoked_list(&self, bytes: &[u8], now: u64, revoked: &mut Revoked) -> Result<()> {
        let verifier = self.verifier(Kind::Request, Workflows::new())?;
        Ok(verifier.revoked_list(bytes, now, revoked)?)
    }

    /// Reads `revokes/<layer id>.json`: a layer taken back by someone who may.
    /// The caller is [`Heard`](crate::Heard).
    pub(crate) fn revoke(&self, name: &str, bytes: &[u8]) -> Result<TakenBack> {
        let verifier = self.verifier(Kind::Request, Workflows::new())?;
        let mut one = Revoked::new(self.org());
        verifier.revoke(bytes, &mut one)?;
        let Some((id, until)) = one.ids.pop_first().filter(|(id, _)| id.to_string() == name) else {
            let detail = "it takes back another layer than its name says";
            return refuse(Code::WrongName, detail);
        };
        let grant = Grant::read(&baklava::parse(bytes)?["grant"], Alg::ALL)?;
        let layers = grant.layers().map(|(id, _)| id);
        let under = layers.take_while(|l| *l != id).collect();
        Ok(TakenBack { id, until, under })
    }
}

/// Whether enough of those who hold its grant have signed a request. Only for
/// a page that says how far an approval got: a runner checks far more.
pub fn enough_signed(bytes: &[u8]) -> Result<bool> {
    let message = baklava::parse(bytes)?;
    let grant = Grant::read(&message["grant"], Alg::ALL)?;
    let action = Signed::<Action>::read(&message["action"], Alg::ALL)?;
    match grant.last().holder.check(action.message(), action.sigs()) {
        Ok(_) => Ok(true),
        Err(e) if e.code == baklava::Code::NotEnough => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// The rules of a verifier name one kind, so this is never reached.
fn other_kind<T>() -> Result<T> {
    refuse(Code::WrongKind, "it is of another kind")
}

/// Whether an action lacks only the signatures of more of the group that
/// holds its grant. What nobody of them signed isn't begun: anyone can send
/// that. Baklava looks at every signature before it counts them.
fn begun(verifier: &Verifier<StrutRun>, bytes: &[u8], now: u64, revoked: &Revoked) -> bool {
    let Ok(message) = baklava::parse(bytes) else {
        return false;
    };
    let signed = message["action"]["sigs"].as_array();
    // The grant itself may be the one that lacks some, and then this fails.
    baklava::write(&message["grant"]).is_ok_and(|g| verifier.grant(&g, now, revoked).is_ok())
        && signed.is_some_and(|sigs| !sigs.is_empty())
}

fn limits(stack: &Stack<Allows>) -> Limits {
    tightest(stack.layers().iter().map(|l| &l.terms.limits))
}

fn who(stack: &Stack<Allows>) -> String {
    let names: Vec<_> = stack
        .layers()
        .iter()
        .map(|l| l.terms.who.as_str())
        .collect();
    names.join(" > ")
}

/// Signs one action, and gives it with its grant: what the store holds.
pub fn sign(action: Action, grant: &Grant, keys: &[&SecretKey]) -> Result<Vec<u8>> {
    let mut signed = Signed::new(action)?;
    for key in keys {
        let sig = key.sign(signed.message());
        signed.add(sig);
    }
    Ok(grant.with_action(&signed)?)
}

/// Compares a workflow or secret with the highest version seen of that name.
/// `Ok(true)`: it is new, so save its version and hash before using it.
/// `Ok(false)`: it is the one already known, signed again perhaps.
pub fn check_version(seen: Option<(u64, &str)>, version: u64, hash: &str) -> Result<bool> {
    match seen {
        Some((v, _)) if version < v => refuse(Code::OldVersion, "a newer version has been seen"),
        Some((v, h)) if version == v && hash != h => {
            refuse(Code::OldVersion, "this version was seen with other content")
        }
        Some((v, _)) if version == v => Ok(false),
        _ => Ok(true),
    }
}
