//! did:webvh verification (m1-storage-ingest design D17): pure, no I/O, the same verifier for
//! owner-seeded imports in M1 and HTTPS resolution in M2.
//!
//! - [`WebvhLog::verify`] checks a `did.jsonl` log from its first entry: parameters, the SCID, the
//!   entry-hash chain, each entry's proof by an authorized update key, strictly increasing
//!   `versionTime` (and none in the future), pre-rotation, portability, deactivation, and witness
//!   proofs when the log requires them. Any failure refuses the whole log.
//! - Standard did:webvh 1.0 logs (`eddsa-jcs-2022`, Ed25519 update keys) and the Credenza extension
//!   (adr:0023: method `did:webvh:1.0+credenza-composite-v1`, composite Ed25519 + ML-DSA-65 update
//!   keys, `credenza-composite-jcs-v1` proofs with both halves required) go through one verifier.
//! - [`OwnerLog::create`] writes an owner DID in the extension and always commits to next keys.
//! - [`key_at`] and [`VerifiedLog::versions`] give each version's valid time
//!   `[versionTime, next versionTime)`; [`check_extends`] refuses a re-resolved log that shrank or
//!   rewrote stored entries.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod did;
mod error;
mod idna;
mod keys;
mod log;
mod multi;
mod owner;
mod params;
mod proof;
mod time;
mod writer;

pub use did::WebvhDid;
pub use error::IdentityError;
pub use keys::{PublicKey, VerificationMethod, key_at, method_at, version_at};
pub use log::{
    DocumentMetadata, LogMethod, VerifiedLog, VerifyOptions, Version, WebvhLog, check_extends,
};
pub use multi::{composite_multikey, ed25519_multikey, key_hash};
pub use owner::{NextKeys, OwnerLog, OwnerLogInput};
pub use params::{METHOD_COMPOSITE, METHOD_STANDARD, Parameters, WitnessConfig};
pub use proof::{COMPOSITE_JCS_V1, EDDSA_JCS_2022, Signer};
pub use time::Timestamp;
pub use writer::LogWriter;

/// Bounds on what the verifier reads (identity-resolution: `DocumentTooLarge`).
pub struct Limits;

impl Limits {
    /// The largest `did.jsonl` accepted, in bytes.
    pub const MAX_LOG_BYTES: usize = 1 << 20;
    /// The most entries a log may have.
    pub const MAX_ENTRIES: usize = 10_000;
    /// The largest `did-witness.json` accepted, in bytes.
    pub const MAX_WITNESS_BYTES: usize = 1 << 20;
    /// How far in the future of the verifier's clock a `versionTime` may be, in seconds.
    pub const FUTURE_TOLERANCE_SECS: i64 = 300;
}

/// The `reason` strings of [`IdentityError::LogInvalid`].
pub mod reason {
    /// A line is not a JSON object of the log-entry shape, or has no canonical form.
    pub const JSON: &str = "json";
    /// The log has no entries.
    pub const EMPTY: &str = "empty-log";
    /// `parameters` holds an unknown, mistyped or out-of-range value.
    pub const PARAMETERS: &str = "parameters";
    /// `method` is missing from the first entry, unknown, or changed.
    pub const METHOD: &str = "method";
    /// The SCID does not verify, or a `state.id` carries another SCID.
    pub const SCID: &str = "scid";
    /// `versionId` is malformed or its number is not the entry's position.
    pub const VERSION_ID: &str = "version-id";
    /// The entry hash in `versionId` does not match the entry chained to its predecessor.
    pub const HASH_CHAIN: &str = "hash-chain";
    /// A proof is malformed or its signature does not verify.
    pub const PROOF: &str = "proof";
    /// A proof names a cryptosuite the method does not admit.
    pub const CRYPTOSUITE: &str = "cryptosuite";
    /// A composite proof is malformed or one of its halves does not verify (adr:0023).
    pub const COMPOSITE_PROOF: &str = "composite-proof";
    /// The proof verifies, but its key is not an active update key.
    pub const UNAUTHORIZED_KEY: &str = "unauthorized-key";
    /// `updateKeys` is missing or not committed in the previous `nextKeyHashes`.
    pub const PRE_ROTATION: &str = "pre-rotation";
    /// `versionTime` is malformed or not after the previous entry's.
    pub const VERSION_TIME: &str = "version-time";
    /// `versionTime` is ahead of the verifier's clock by more than the tolerance.
    pub const VERSION_TIME_FUTURE: &str = "version-time-future";
    /// `state.id` is not a bare, conforming did:webvh DID.
    pub const DID: &str = "did";
    /// No entry's `state.id` is the DID being resolved.
    pub const DID_MISMATCH: &str = "did-mismatch";
    /// The DID moved without portability, or without the prior DID in `alsoKnownAs`.
    pub const PORTABILITY: &str = "portability";
    /// An entry follows a deactivating entry.
    pub const DEACTIVATED: &str = "deactivated";
    /// An entry that needs witnesses lacks a threshold of distinct, valid witness proofs.
    pub const WITNESS: &str = "witness";
}
