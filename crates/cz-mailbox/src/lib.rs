//! The mailbox (m2-mailbox design D1–D11, "Rust shape"):
//!
//! - [`model`]: `apply`, refining the Lean model `Credenza.Mailbox` definition by definition, with
//!   the same names. Pure: no I/O, no clock. The differential oracle's `mailbox-trace` kind checks
//!   it against the Lean model.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod model;

pub use cz_model::mailbox::{
    AckTarget, Arrival, Entry, Kind, Lease, MailBox, Op, PullFilter, Refusal, Reply, Retention,
};
pub use model::{apply, run, subscription_deliveries};
