//! What a package adds to the runner. It is compiled in: a runner is built for
//! what its server does, and holds no code for anything else.

use std::sync::Arc;

use crate::step::Step;

/// Steps for one kind of thing, such as a Lightning node.
#[derive(Clone, Copy)]
pub struct Package {
    /// Its step types all start with `<name>/`.
    pub name: &'static str,
    /// Makes the steps, from a key that is this package's alone on this
    /// server and the same at every start. `None`: it can't use that key.
    pub open: fn(key: &[u8; 32]) -> Option<Opened>,
}

pub struct Opened {
    /// Who the runner is to what it manages, if that is something to be told:
    /// a public key a node's credentials are locked to. Published in `info`.
    pub id: Option<String>,
    pub steps: Vec<Arc<dyn Step>>,
}
