//! The mailbox (m2-mailbox design D1–D11, "Rust shape"):
//!
//! - [`model`]: `apply`, refining the Lean model `Credenza.Mailbox` definition by definition, with
//!   the same names. Pure: no I/O, no clock. The differential oracle's `mailbox-trace` kind checks
//!   it against the Lean model.
//! - `store` (feature `store`, default): `Mailbox` over an owner file: reads the model's box back from the receipts,
//!   decides each operation with `model::apply` and makes the writes it implies.
//! - `wire` (feature `store`): operations and replies as TSP payloads (`credenza/mailbox/v1`,
//!   `credenza/mailbox-reply/v1`), strict and canonical, and [`Mailbox::handle_payload`].
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod model;
#[cfg(feature = "store")]
pub mod store;
#[cfg(feature = "store")]
pub mod wire;

pub use cz_model::mailbox::{
    AckTarget, Arrival, Entry, Kind, Lease, MailBox, Op, PullFilter, Refusal, Reply, Retention,
};
pub use model::{apply, run, subscription_deliveries};
#[cfg(feature = "store")]
pub use store::{Delivery, Mailbox, MailboxError, Protocols, Settings};
