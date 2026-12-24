//! The two verification clocks (design D3).
//!
//! - **Receipt:** author signatures on TSP messages and signed bundles verify against the method
//!   valid at the node time of receipt. The message's own claimed time (`dateCreated`) is not an
//!   input, so a message cannot backdate itself to before its key was removed, and the result is
//!   stored with the node time it used, which later rotations never change.
//! - **Creation:** grant and credential proofs verify against the issuer's method valid at the
//!   proof's `created`, which must be no later than receipt (`ProofCreatedInFuture`); the result
//!   records `issuerKeyValidAt` and whether that key was rotated out by receipt
//!   (`issuer-key-rotated`, for policy).

use crate::{IdentityError, Timestamp, VerificationMethod, VerifiedLog, method_at};

/// The layer that records the node time a message's author signature was verified at.
pub const SIGNATURE_VERIFIED_AT: &str = "signatureVerifiedAt";
/// The layer that records the time an issuer proof's key was resolved at (its `created`).
pub const ISSUER_KEY_VALID_AT: &str = "issuerKeyValidAt";
/// The predicate that holds when an issuer proof's key is no longer current at receipt.
pub const ISSUER_KEY_ROTATED: &str = "issuer-key-rotated";

/// The result of a receipt-clock check: the method that verified and the node time used.
#[derive(Debug, Clone, PartialEq)]
pub struct ReceiptVerification {
    pub method: VerificationMethod,
    /// The node time of receipt, stored as `signatureVerifiedAt`.
    pub verified_at: Timestamp,
}

/// Verify an author signature by method `vm` at the node time of receipt: the method must be
/// listed by the version in force at `received_at` (else `KeyNotValidAtTime`), and `check` must
/// accept its key. `Ok(None)` when the method is valid but the signature does not verify.
// @tg: implements:: [[openspec:identity-resolution#Messages verify against the key valid at receipt]]
pub fn verify_at_receipt(
    log: &VerifiedLog,
    vm: &str,
    received_at: Timestamp,
    check: impl FnOnce(&VerificationMethod) -> bool,
) -> Result<Option<ReceiptVerification>, IdentityError> {
    let method = method_at(log, received_at, vm)?;
    Ok(check(&method).then_some(ReceiptVerification {
        method,
        verified_at: received_at,
    }))
}

/// The instant a credential or grant proof is checked at: its `created`, which may not be later
/// than the node time of receipt (`ProofCreatedInFuture`).
// @tg: implements:: [[openspec:identity-resolution#Credential proofs verify against the key valid at creation]] {note: "the created clock"}
pub fn proof_time(created: Timestamp, received_at: Timestamp) -> Result<Timestamp, IdentityError> {
    if created > received_at {
        Err(IdentityError::ProofCreatedInFuture)
    } else {
        Ok(created)
    }
}

/// The issuer key of a credential or grant proof, resolved on the creation clock.
#[derive(Debug, Clone, PartialEq)]
pub struct CreationKey {
    pub method: VerificationMethod,
    /// The proof's `created`, stored as `issuerKeyValidAt`.
    pub issuer_key_valid_at: Timestamp,
    /// Whether the method is no longer listed, or lists another key, at receipt
    /// (`issuer-key-rotated`).
    pub issuer_key_rotated: bool,
}

/// The issuer method `vm` valid at the proof's `created` in the issuer's verified history.
/// `ProofCreatedInFuture` when `created` is later than `received_at`; `KeyNotValidAtTime` when no
/// version in force at `created` lists the method.
// @tg: implements:: [[openspec:identity-resolution#Credential proofs verify against the key valid at creation]]
pub fn key_at_creation(
    log: &VerifiedLog,
    vm: &str,
    created: Timestamp,
    received_at: Timestamp,
) -> Result<CreationKey, IdentityError> {
    let at = proof_time(created, received_at)?;
    let method = method_at(log, at, vm)?;
    let issuer_key_rotated = method_at(log, received_at, vm).map_or(true, |m| m.key != method.key);
    Ok(CreationKey {
        method,
        issuer_key_valid_at: at,
        issuer_key_rotated,
    })
}
