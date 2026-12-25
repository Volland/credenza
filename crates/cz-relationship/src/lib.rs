//! Relationships (m2-relay-relationships design D10–D14, "Rust shape"):
//!
//! - [`machine`]: `step`, refining the Lean model `Credenza.Relationship` with the same names; its
//!   accepted peers are `cz_authz`'s `State::relationships` ([`machine::with_relationships`]);
//! - [`tsp`]: TSP relationship control messages as events, and outbound effects from `applied`
//!   receipts only;
//! - [`store`]: the book and its receipts in the owner file under `credenza:relationships`.
//!
//! The differential oracle's `relationship-*` kinds check [`machine`] against the Lean model.
#![forbid(unsafe_code)]

extern crate alloc;

pub mod machine;
pub mod store;
pub mod tsp;

pub use machine::{accepted, run, step, with_relationships};
