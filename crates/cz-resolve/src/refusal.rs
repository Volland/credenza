//! The refusals resolution leads to (stage and rule, as receipts record them), for the TSP layer.

use crate::resolver::{Resolution, timestamp};
use cz_identity::{IdentityError, ROUTE_NOT_CURRENT, ReceiptVerification, VerificationMethod};
use cz_model::Stage;

/// `sender-unresolvable` (stage `envelope`): the sender's DID did not resolve.
pub const SENDER_UNRESOLVABLE: &str = "sender-unresolvable";
/// `author-unresolvable` (stage `admission`): the key a message needed did not resolve.
pub const AUTHOR_UNRESOLVABLE: &str = "author-unresolvable";
/// `author-signature` (stage `admission`), the M0 rule.
pub const AUTHOR_SIGNATURE: &str = "author-signature";

/// A refusal at `stage` with `rule`, and the resolution error behind it, if any.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("refused at {stage:?}: {rule}")]
pub struct Refusal {
    pub stage: Stage,
    pub rule: &'static str,
    pub cause: Option<IdentityError>,
}

impl Refusal {
    /// `(envelope, sender-unresolvable)`.
    pub fn sender_unresolvable(cause: IdentityError) -> Self {
        Self {
            stage: Stage::Envelope,
            rule: SENDER_UNRESOLVABLE,
            cause: Some(cause),
        }
    }

    /// `(admission, author-unresolvable)`.
    pub fn author_unresolvable(cause: IdentityError) -> Self {
        Self {
            stage: Stage::Admission,
            rule: AUTHOR_UNRESOLVABLE,
            cause: Some(cause),
        }
    }

    /// `(admission, author-signature)`: no valid key at receipt, or the signature failed.
    pub fn author_signature(cause: Option<IdentityError>) -> Self {
        Self {
            stage: Stage::Admission,
            rule: AUTHOR_SIGNATURE,
            cause,
        }
    }

    /// `(envelope, route-not-current)`.
    pub fn route_not_current() -> Self {
        Self {
            stage: Stage::Envelope,
            rule: ROUTE_NOT_CURRENT,
            cause: None,
        }
    }
}

/// The relay's check of routed traffic for an owner: the owner's current document (as last
/// resolved) must name `node_vid` in its `CredenzaTSPRoute`, else `(envelope, route-not-current)`.
///
/// # Errors
///
/// `route-not-current`.
// @tg: implements:: [[openspec:identity-resolution#Routes are published in the owner document]] {note: "relay refuses a dropped route"}
pub fn check_route(owner: &Resolution, node_vid: &str) -> Result<(), Refusal> {
    match owner.resolved.document() {
        Some(doc) if cz_identity::route_names(doc, node_vid) => Ok(()),
        _ => Err(Refusal::route_not_current()),
    }
}

/// Verify a message's author signature by method `vm` on the receipt clock (design D3): against
/// the method valid at node time `received_at` (epoch ms) in the author's resolved versions. The
/// message's own `dateCreated` is not an input. A method not valid then, or a signature `check`
/// rejects, refuses the message at `(admission, author-signature)`.
///
/// # Errors
///
/// `author-signature`, with `KeyNotValidAtTime` as the cause when the method was not valid.
// @tg: implements:: [[openspec:identity-resolution#Messages verify against the key valid at receipt]]
pub fn verify_author_at_receipt(
    author: &Resolution,
    vm: &str,
    received_at: i64,
    check: impl FnOnce(&VerificationMethod) -> bool,
) -> Result<ReceiptVerification, Refusal> {
    let at = timestamp(received_at);
    let method = author
        .resolved
        .method_at(vm, at)
        .map_err(|e| Refusal::author_signature(Some(e)))?;
    if check(&method) {
        Ok(ReceiptVerification {
            method,
            verified_at: at,
        })
    } else {
        Err(Refusal::author_signature(None))
    }
}
