//! Baklava, version 1: who signed this, and what were they allowed?
//!
//! `SPEC.md` is the definition; section numbers here are its own. This crate is
//! pure: no network, no clock, no files, no randomness. The caller gives the
//! time, the organization's [`Trust`] record, what is [`Revoked`], the names it
//! answers to, and its [`App`].
//!
//! **To check**, make a [`Verifier`]. [`Verifier::action`] gives a [`Checked`]:
//! an action that stands may be done, and one used once only after
//! [`Unrecorded::record`]. Functions that act should take an [`Allowed`], which
//! nothing else can make.
//!
//! **To sign**, make a [`Grant`], or a [`Signed`] of anything else, sign its
//! [`Message`] with a [`SecretKey`] or anywhere outside
//! ([`Sig::from_outside`]), and `add` the signatures.
//!
//! What a person is asked to sign must be shown to them whole (section 7).
//! That is for the software that asks, not for this crate.

#![forbid(unsafe_code)]

mod action;
mod error;
mod grant;
mod json;
mod keys;
mod org;
mod signed;
mod signer;
mod token;
mod verify;

pub use action::Action;
pub use error::{Code, Refusal, Result};
pub use grant::{Grant, Layer, MAX_LAYERS, Proof};
pub use json::{Hex, Id, MAX_BYTES, MAX_DEPTH, MAX_INT, Nonce, is_name, parse, write};
pub use keys::{Alg, PublicKey, SecretKey};
pub use org::{Revoke, Revoked, RevokedList, Trust};
pub use signed::{Content, Kind, Message, Signed};
pub use signer::{MAX_KEYS, MAX_MEMBERS, Sig, Signer, Sigs};
pub use token::{PREFIX, Token};
pub use verify::{
    AHEAD, Allowed, App, Carried, Checked, Denied, Lasts, NotRecorded, OneLayer, Recorded, Rules,
    Stack, Terms, Unrecorded, Use, Used, Verifier,
};
