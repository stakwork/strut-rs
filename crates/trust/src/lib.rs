//! Who may do what: strut-run as an app of Baklava, sealed secrets, what the
//! runner signs itself, and the store client (docs/FORMATS.md).
//!
//! The runner holds one [`Reader`] and asks it to read each object it finds in
//! the store. What comes back has been checked in full: its signatures, every
//! layer of its grant, its times, its name and its shape. What it can't know
//! is what happened before, so the caller keeps the request ids that ran, the
//! highest version of each name ([`check_version`]) and what is revoked
//! ([`Heard`]).

pub mod app;
pub mod draft;
pub mod error;
pub mod heard;
pub mod json;
pub mod macs;
pub mod reader;
pub mod runner;
pub mod seal;
pub mod store;
pub mod time;
pub mod workflow;

pub use app::{APP, Allows, Level, Limits, Workflows, tightest};
pub use draft::Draft;
pub use error::{Code, Refusal, Result};
pub use heard::Heard;
pub use macs::Macs;
pub use reader::{Kind, Reader, Request, Run, Standing, check_version, enough_signed, sign};
pub use runner::{RunnerKeys, RunnerKind};
pub use seal::SealedSecret;
pub use store::Store;
pub use time::Time;
pub use workflow::{Manifest, Workflow};
pub use zeroize::Zeroizing;
