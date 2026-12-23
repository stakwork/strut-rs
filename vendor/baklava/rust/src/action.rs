//! Section 7: one exact thing to do.

use serde_json::{Map, Value};

use crate::error::Result;
use crate::json::{Fields, Id, Nonce};
use crate::keys::Alg;
use crate::signed::{Content, Kind, sealed};

/// Sign it as a [`Signed<Action>`](crate::Signed), and send it with its grant:
/// [`Grant::with_action`](crate::Grant::with_action).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    /// The last layer's id.
    pub grant: Id,
    /// Who it is for: a verifier's name, or a group's.
    pub at: String,
    /// `type`: a name the app chose, which says how to read `body`.
    pub type_name: String,
    /// Random. An action used once is recorded under it.
    pub id: Nonce,
    pub from: u64,
    pub until: u64,
    /// The app's own.
    pub body: Map<String, Value>,
}

impl Content for Action {}

impl sealed::Content for Action {
    const KIND: Kind = Kind::Action;
    const AT: &'static str = "action";
    const FIELDS: &'static [&'static str] = &["grant", "at", "type", "id", "from", "until", "body"];

    fn read(f: &Fields, _: &[Alg]) -> Result<Self> {
        let (from, until) = f.times()?;
        Ok(Self {
            grant: f.hex("grant")?,
            at: f.name("at")?,
            type_name: f.name("type")?,
            id: f.hex("id")?,
            from,
            until,
            body: f.object("body")?.clone(),
        })
    }

    fn fields(&self) -> Map<String, Value> {
        let fields = [
            ("grant", self.grant.to_string().into()),
            ("at", self.at.as_str().into()),
            ("type", self.type_name.as_str().into()),
            ("id", self.id.to_string().into()),
            ("from", self.from.into()),
            ("until", self.until.into()),
            ("body", Value::Object(self.body.clone())),
        ];
        fields
            .map(|(k, v)| (k.to_string(), v))
            .into_iter()
            .collect()
    }
}
