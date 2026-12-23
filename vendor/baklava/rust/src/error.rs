//! Why something was refused: one of the codes of section 10, and a sentence
//! in our own words.

use std::fmt;

macro_rules! codes {
    ($($(#[$doc:meta])* $name:ident = $text:literal,)*) => {
        /// Every code of section 10, and no other.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum Code { $($(#[$doc])* $name,)* }

        impl Code {
            pub const ALL: &'static [Code] = &[$(Code::$name,)*];

            pub fn as_str(self) -> &'static str {
                match self { $(Code::$name => $text,)* }
            }
        }
    };
}

codes! {
    /// Not written the one way there is, or not of the shape the spec gives.
    Malformed = "malformed",
    WrongVersion = "wrong_version",
    WrongOrg = "wrong_org",
    WrongApp = "wrong_app",
    /// The action's `at` is not a name this verifier answers to.
    WrongPlace = "wrong_place",
    /// A key of a kind this crate lacks, or this app does not take.
    UnknownAlg = "unknown_alg",
    /// A signature that is not good, not by a key of the signer, or for
    /// something else than what it came with.
    BadSignature = "bad_signature",
    /// Every signature is good, and more are needed.
    NotEnough = "not_enough",
    NotYet = "not_yet",
    Expired = "expired",
    LastsTooLong = "lasts_too_long",
    NotAllowedToPass = "not_allowed_to_pass",
    WrongProof = "wrong_proof",
    Revoked = "revoked",
    ListTooOld = "list_too_old",
    UnknownTerm = "unknown_term",
    UnknownType = "unknown_type",
    AlreadyUsed = "already_used",
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A refusal. `detail` is for a log: it names fields, never a secret, and at
/// most a short, escaped piece of an unknown name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub code: Code,
    pub detail: String,
}

pub type Result<T, E = Refusal> = std::result::Result<T, E>;

impl Refusal {
    pub fn new(code: Code, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

pub(crate) fn refuse<T>(code: Code, detail: impl Into<String>) -> Result<T> {
    Err(Refusal::new(code, detail))
}

/// A name from outside, made short and safe to print.
pub(crate) fn printable(name: &str) -> String {
    name.chars()
        .take(40)
        .flat_map(char::escape_default)
        .collect()
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for Refusal {}
