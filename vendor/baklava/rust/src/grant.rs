//! Section 6: a grant, and the layers it is made of.

use serde_json::{Map, Value, json};

use crate::action::Action;
use crate::error::{Code, Result, printable, refuse};
use crate::json::{self, Fields, Id, Nonce};
use crate::keys::{Alg, PublicKey};
use crate::org::Revoke;
use crate::signed::{Kind, Message, Signed};
use crate::signer::{Sig, Signer, Sigs};

pub const MAX_LAYERS: usize = 16;
const MAX_PASS: u64 = 15;
/// Every verifier a token meets sees its key.
pub(crate) const MADE_FOR_ONE: &str = "a carried key is made for its one layer";
const FIELDS: &[&str] = &[
    "nonce", "from", "until", "holder", "proof", "pass", "terms", "sigs",
];

/// How a layer's holder shows it is them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    /// By signing each action (section 7).
    Sign,
    /// By showing the key itself, in a token (section 8).
    Carry,
}

impl Proof {
    pub fn as_str(self) -> &'static str {
        match self {
            Proof::Sign => "sign",
            Proof::Carry => "carry",
        }
    }
}

/// What one layer says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layer {
    /// Random, so that two layers that say the same have different ids.
    pub nonce: Nonce,
    pub from: u64,
    pub until: u64,
    pub holder: Signer,
    pub proof: Proof,
    /// How many more layers may follow.
    pub pass: u8,
    /// The app's own.
    pub terms: Map<String, Value>,
}

impl Layer {
    fn read(f: &Fields, algs: &[Alg]) -> Result<Self> {
        let (from, until) = f.times()?;
        let holder = Signer::read(f.get("holder")?, algs)?;
        let proof = match f.text("proof")? {
            "sign" => Proof::Sign,
            "carry" if holder.single().is_some() => Proof::Carry,
            "carry" => return refuse(Code::WrongProof, "a group cannot carry a key"),
            other => {
                let detail = format!("no such proof: {}", printable(other));
                return refuse(Code::WrongProof, detail);
            }
        };
        let pass = match f.whole("pass")? {
            pass if pass <= MAX_PASS => pass as u8,
            _ => return f.bad("pass", "0 to 15"),
        };
        Ok(Self {
            nonce: f.hex("nonce")?,
            from,
            until,
            holder,
            proof,
            pass,
            terms: f.object("terms")?.clone(),
        })
    }

    fn to_map(&self) -> Map<String, Value> {
        let fields = [
            ("nonce", self.nonce.to_string().into()),
            ("from", self.from.into()),
            ("until", self.until.into()),
            ("holder", self.holder.to_value()),
            ("proof", self.proof.as_str().into()),
            ("pass", self.pass.into()),
            ("terms", Value::Object(self.terms.clone())),
        ];
        fields
            .map(|(k, v)| (k.to_string(), v))
            .into_iter()
            .collect()
    }

    /// Its holder's key, if that is carried.
    pub(crate) fn carried(&self) -> Option<&PublicKey> {
        match self.proof {
            Proof::Carry => self.holder.single(),
            Proof::Sign => None,
        }
    }

    /// `pass` falls with each layer, and `carry` is not turned into `sign`.
    fn check_follows(&self, before: &Layer) -> Result<()> {
        if self.pass >= before.pass {
            let detail = "a layer passes on less than the one it stands on";
            return refuse(Code::NotAllowedToPass, detail);
        }
        if before.proof == Proof::Carry && self.proof != Proof::Carry {
            let detail = "after a carried layer, only carried ones";
            return refuse(Code::WrongProof, detail);
        }
        Ok(())
    }
}

/// A stack of layers, for one organization and app.
///
/// Its shape is right and each layer may follow the one before. Whether its
/// signatures are good is for a [`Verifier`](crate::Verifier) to say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    org: String,
    app: String,
    /// Never empty.
    steps: Vec<Step>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Step {
    layer: Layer,
    message: Message,
    sigs: Sigs,
}

impl Grant {
    /// The organization's own layer, not signed yet: its `grants` signer signs
    /// [`message`](Self::message), then [`add`](Self::add).
    pub fn first(org: &str, app: &str, layer: Layer) -> Result<Self> {
        let mut grant = Self {
            org: org.into(),
            app: app.into(),
            steps: Vec::new(),
        };
        grant.push(layer, Sigs::default())?;
        grant.reread()
    }

    /// This grant with a smaller one on top, not signed yet. The holder of the
    /// layer that is last now signs it.
    pub fn pass_on(&self, layer: Layer) -> Result<Self> {
        if let Some(key) = layer.carried() {
            self.check_signs_nothing(key)?;
        }
        let mut grant = self.clone();
        grant.push(layer, Sigs::default())?;
        grant.reread()
    }

    /// So that nothing is made that a verifier would refuse to read, by itself
    /// or in a message, which nests it one deeper.
    fn reread(self) -> Result<Self> {
        let value = self.to_value();
        json::write_message(&json!({ "grant": value }))?;
        Self::read(&value, Alg::ALL)
    }

    /// A key that has signed a layer here is not one to carry, even if no
    /// holder has it: it is the organization's.
    pub(crate) fn check_signs_nothing(&self, key: &PublicKey) -> Result<()> {
        let mut by = self.steps.iter().flat_map(|s| s.sigs.iter());
        match by.any(|sig| sig.by() == key.hex()) {
            true => refuse(Code::WrongProof, MADE_FOR_ONE),
            false => Ok(()),
        }
    }

    pub fn read(value: &Value, algs: &[Alg]) -> Result<Self> {
        let f = Fields::versioned(value, "grant", &["v", "org", "app", "layers"])?;
        let mut grant = Self {
            org: f.name("org")?,
            app: f.name("app")?,
            steps: Vec::new(),
        };
        let layers = f.list("layers")?;
        if !(1..=MAX_LAYERS).contains(&layers.len()) {
            return refuse(Code::Malformed, "a grant has 1 to 16 layers");
        }
        for value in layers {
            let f = Fields::new(value, "layer", FIELDS)?;
            grant.push(Layer::read(&f, algs)?, Sigs::read(f.get("sigs")?)?)?;
        }
        Ok(grant)
    }

    pub fn parse(bytes: &[u8], algs: &[Alg]) -> Result<Self> {
        Self::read(&json::parse(bytes)?, algs)
    }

    fn push(&mut self, layer: Layer, sigs: Sigs) -> Result<()> {
        let mut prev = String::new();
        if let Some(before) = self.steps.last() {
            layer.check_follows(&before.layer)?;
            prev = before.message.id().to_string();
        }
        // Else whoever sees the token could act from the layer below, and the
        // one on top could be taken off after all.
        if let Some(key) = layer.carried()
            && self.steps.iter().any(|s| s.layer.holder.names(key))
        {
            return refuse(Code::WrongProof, MADE_FOR_ONE);
        }
        let content = json!({
            "v": 1, "org": self.org, "app": self.app, "prev": prev, "layer": layer.to_map(),
        });
        self.steps.push(Step {
            message: Message::new(Kind::Layer, &content)?,
            layer,
            sigs,
        });
        Ok(())
    }

    pub fn to_value(&self) -> Value {
        let one = |s: &Step| {
            let mut map = s.layer.to_map();
            map.insert("sigs".into(), s.sigs.to_value());
            Value::Object(map)
        };
        let layers: Vec<_> = self.steps.iter().map(one).collect();
        json!({ "v": 1, "org": self.org, "app": self.app, "layers": layers })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        json::write_message(&self.to_value())
    }

    /// `{ "action", "grant" }`: what goes to a verifier.
    pub fn with_action(&self, action: &Signed<Action>) -> Result<Vec<u8>> {
        json::write_message(&json!({ "action": action.to_value(), "grant": self.to_value() }))
    }

    /// `{ "grant", "revoke" }`. The grant may be cut off above the layer that
    /// is revoked: see [`up_to`](Self::up_to).
    pub fn with_revoke(&self, revoke: &Signed<Revoke>) -> Result<Vec<u8>> {
        json::write_message(&json!({ "grant": self.to_value(), "revoke": revoke.to_value() }))
    }

    /// The grant that ends with this layer, if it is in here.
    pub fn up_to(&self, layer: Id) -> Option<Self> {
        let at = self.position(layer)?;
        let mut grant = self.clone();
        grant.steps.truncate(at + 1);
        Some(grant)
    }

    pub(crate) fn position(&self, layer: Id) -> Option<usize> {
        self.steps.iter().position(|s| s.message.id() == layer)
    }

    pub fn org(&self) -> &str {
        &self.org
    }

    pub fn app(&self) -> &str {
        &self.app
    }

    /// Every layer with its id, the organization's first.
    pub fn layers(&self) -> impl Iterator<Item = (Id, &Layer)> {
        self.steps.iter().map(|s| (s.message.id(), &s.layer))
    }

    fn top(&self) -> &Step {
        self.steps.last().expect("a grant has a layer")
    }

    /// The last layer: whoever holds it holds the grant.
    pub fn last(&self) -> &Layer {
        &self.top().layer
    }

    /// The last layer's id. It covers every layer under it.
    pub fn id(&self) -> Id {
        self.top().message.id()
    }

    /// What signs the last layer.
    pub fn message(&self) -> &Message {
        &self.top().message
    }

    /// The last layer's signatures.
    pub fn sigs(&self) -> &Sigs {
        &self.top().sigs
    }

    /// Puts one more signature on the last layer.
    pub fn add(&mut self, sig: Sig) {
        if let Some(top) = self.steps.last_mut() {
            top.sigs.add(sig);
        }
    }

    /// Whether each layer is signed by the holder of the one before, and the
    /// first by `grants`.
    pub fn check_signatures(&self, grants: &Signer) -> Result<()> {
        let mut signer = grants;
        for step in &self.steps {
            signer.check(&step.message, &step.sigs)?;
            signer = &step.layer.holder;
        }
        Ok(())
    }
}
