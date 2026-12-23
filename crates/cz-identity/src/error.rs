//! The errors of DID log verification (design "Rust shape", M1 subset of `IdentityError`).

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
}
