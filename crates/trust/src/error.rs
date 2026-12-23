//! Why something was refused: a fixed code, and a sentence in our own words.

use std::fmt;

macro_rules! codes {
    ($($(#[$doc:meta])* $name:ident = $text:literal,)*) => {
        /// Every reason to refuse. `as_str` is what a report or result shows.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Code {
            /// One of Baklava's own (section 10 of its spec).
            Baklava(baklava::Code),
            $($(#[$doc])* $name,)*
        }

        impl Code {
            /// strut-run's own.
            pub const OURS: &'static [Code] = &[$(Code::$name,)*];

            pub fn as_str(self) -> &'static str {
                match self {
                    Code::Baklava(code) => code.as_str(),
                    $(Code::$name => $text,)*
                }
            }
        }
    };
}

codes! {
    /// Not JSON, or a field that is missing, of the wrong type or misshapen.
    Malformed = "malformed",
    DuplicateKey = "duplicate_key",
    UnknownField = "unknown_field",
    NullValue = "null_value",
    /// Not a whole number below 2^53, or written as `1.0` or `1e3`.
    BadNumber = "bad_number",
    TooLarge = "too_large",
    /// More permissions taken back one by one than are remembered.
    TooMany = "too_many",
    /// Signed by a runner, as another kind of object than was looked for.
    WrongKind = "wrong_kind",
    /// It is signed by a runner for another server, or a layer doesn't cover
    /// this one.
    WrongServer = "wrong_server",
    /// What the object calls itself isn't the name it was stored under.
    WrongName = "wrong_name",
    /// Not signed by the runner.
    BadSignature = "bad_signature",
    LevelNotAllowed = "level_not_allowed",
    WorkflowNotAllowed = "workflow_not_allowed",
    UnknownWorkflow = "unknown_workflow",
    /// The request was signed for another version of the workflow.
    WorkflowChanged = "workflow_changed",
    /// Below the highest version seen, or the same version with other content.
    OldVersion = "old_version",
    BadManifest = "bad_manifest",
    BadInput = "bad_input",
    /// The secret isn't sealed for this step type.
    SecretNotForStep = "secret_not_for_step",
    CannotUnseal = "cannot_unseal",
    BadKey = "bad_key",
    StoreUnreachable = "store_unreachable",
    StoreBadAnswer = "store_bad_answer",
}

/// A refusal. `detail` never quotes a secret or a value from the input; it
/// names fields, and at most a short, escaped piece of an unknown name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub code: Code,
    pub detail: String,
}

pub type Result<T> = std::result::Result<T, Refusal>;

impl Refusal {
    pub fn new(code: Code, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl From<baklava::Refusal> for Refusal {
    fn from(r: baklava::Refusal) -> Self {
        Self::new(Code::Baklava(r.code), r.detail)
    }
}

impl From<baklava::Denied<Refusal>> for Refusal {
    fn from(denied: baklava::Denied<Refusal>) -> Self {
        match denied {
            baklava::Denied::Refused(r) => r.into(),
            baklava::Denied::App(r) => r,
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
        .flat_map(|c| c.escape_default())
        .collect()
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.detail)
    }
}

impl std::error::Error for Refusal {}
