//! What a package adds to the runner. It is compiled in: a runner is built for
//! what its server does, and holds no code for anything else.

use std::sync::Arc;

use serde_json::Value;

use crate::step::Step;

/// Steps for one kind of thing, such as a Lightning node.
#[derive(Clone, Copy)]
pub struct Package {
    /// Its step types all start with `<name>/`.
    pub name: &'static str,
    /// Makes the steps, from a key that is this package's alone on this
    /// server and the same at every start. `None`: it can't use that key.
    pub open: fn(key: &[u8; 32]) -> Option<Opened>,
    /// The credentials its setup asks for on the server.
    pub passes: &'static [Pass],
}

/// A credential the runner takes from the server's own setup, and offers to a
/// person to approve. It takes one that can do exactly this, and no other.
#[derive(Clone, Copy, Debug)]
pub struct Pass {
    /// The secret it becomes.
    pub name: &'static str,
    /// The only step types that may use it.
    pub steps: &'static [&'static str],
    /// All that it may do, as JSON in the package's own words.
    pub limits: &'static str,
    /// The same, read off a credential. `None`: it can't be read, or is not
    /// locked to `id`, who this runner is.
    pub read: fn(credential: &str, id: &str) -> Option<Value>,
}

pub struct Opened {
    /// Who the runner is to what it manages, if that is something to be told:
    /// a public key a node's credentials are locked to. Published in `info`.
    pub id: Option<String>,
    pub steps: Vec<Arc<dyn Step>>,
}
