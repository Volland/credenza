//! The errors of DID resolution and log verification (design "Rust shape": the M1 subset of
//! `IdentityError`, completed in m2-tsp-identity with the role, resolution, clock and hybrid-key
//! failures).

use alloc::string::String;

/// Why a DID log, a DID or a key lookup was refused. Variants carry no key material.
///
/// `entry` numbers count log lines from 1, so `LogInvalid { entry: 3, .. }` names the third line of
/// `did.jsonl`, whose `versionId` should start with `3-`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentityError {
    /// The log failed verification at `entry`; the whole log is refused. Reasons are stable,
    /// lowercase strings, such as `"hash-chain"`, `"pre-rotation"` or `"composite-proof"`
    /// (see [`crate::reason`]).
    #[error("did:webvh log invalid at entry {entry}: {reason}")]
    LogInvalid { entry: usize, reason: &'static str },
    /// A re-resolved log is shorter than, or differs from, the stored log at `entry`.
    #[error("did:webvh log forked at entry {entry}")]
    LogForked { entry: usize },
    /// The log, an entry or the witness file exceeds the bounds of [`crate::Limits`].
    #[error("document too large")]
    DocumentTooLarge,
    /// No version of the DID document names the key at the requested time.
    #[error("no verification method valid at the requested time")]
    KeyNotValidAtTime,
    /// The string is not a conforming `did:webvh` DID (spec "Method-Specific Identifier"; the
    /// resolution error `invalidDid`). Added beside the M1 subset for DID-string parsing.
    #[error("invalid did:webvh DID: {reason}")]
    DidInvalid { reason: &'static str },
    /// Creating or extending a log failed: the signer refused, or the produced log did not verify.
    /// Added beside the M1 subset for [`crate::OwnerLog`].
    #[error("log creation failed: {reason}")]
    CreateFailed { reason: &'static str },
    /// The DID's method is not allowed for the role it is used in (design D1): owners use
    /// `did:webvh`, nodes `did:web` or `did:webvh`, agents and pairwise VIDs `did:peer:2`.
    /// `method` is the DID method name (`"key"`, `"peer:0"`), `role` the [`crate::Role`] name.
    #[error("unsupported DID method {method} for role {role}")]
    UnsupportedDidMethod { method: String, role: &'static str },
    /// A node VID whose domain is not the relay's configured domain.
    #[error("node VID is on another domain: {domain}")]
    NodeVidOffDomain { domain: String },
    /// The DID host answered that the document or log does not exist (HTTP 404 or 410).
    #[error("DID document not found")]
    NotFound,
    /// Resolution failed for a reason other than size, time or absence; `reason` is one of the
    /// stable strings of [`crate::resolution`], such as `"insecure-transport"`.
    #[error("DID resolution failed: {reason}")]
    ResolutionFailed { reason: &'static str },
    /// One fetch did not finish within its time bound (10 s by default).
    #[error("DID resolution timed out")]
    Timeout,
    /// A credential or grant proof's `created` is later than the node time of receipt.
    #[error("proof created after the node time of receipt")]
    ProofCreatedInFuture,
    /// The document lacks a composite Ed25519+ML-DSA-65 authentication key or an X-Wing
    /// `keyAgreement` key, so no TSP relationship can be formed with it.
    #[error("DID document has no hybrid keys")]
    NoHybridKeys,
    /// The document lacks an ML-DSA-65 envelope key under `authentication`, an X-Wing
    /// `keyAgreement` key or a `TSPTransport` service, so no TSP envelope can reach it
    /// (m2-tsp-identity notes N8).
    #[error("DID document has no TSP envelope keys or endpoint")]
    NoTspMethods,
}
