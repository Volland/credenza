//! The refusal rules of the grant lifecycle (design "Rust shape": `GrantRefusal`), and the error
//! type that adds store failures to them.

use cz_ingest::{HookHalt, IngestError, Refusal};
use cz_model::Stage;

/// `grant-malformed`.
pub const GRANT_MALFORMED: &str = "grant-malformed";
/// `grant-issuer-mismatch`.
pub const GRANT_ISSUER_MISMATCH: &str = "grant-issuer-mismatch";
/// `grant-not-attenuated`.
pub const GRANT_NOT_ATTENUATED: &str = "grant-not-attenuated";
/// `grant-depth-exceeded`.
pub const GRANT_DEPTH_EXCEEDED: &str = "grant-depth-exceeded";
/// `grant-presentation-invalid`.
pub const GRANT_PRESENTATION_INVALID: &str = "grant-presentation-invalid";
/// `issuer-unresolvable`.
pub const ISSUER_UNRESOLVABLE: &str = "issuer-unresolvable";
/// `relay-holder-mismatch`.
pub const RELAY_HOLDER_MISMATCH: &str = "relay-holder-mismatch";

/// Why a grant, a presentation or a `credenza:grants` write is refused. Every refusal is at stage
/// `admission`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrantRefusal {
    /// Not a well-formed `CredenzaGrant` (unknown or missing field, wrong context or type, not
    /// exactly one composite proof, a relay grant of the wrong shape). `reason` names the field
    /// or the error (`ProofTooWeak` for a proof that is not composite).
    #[error("grant-malformed: {reason}")]
    Malformed { reason: String },
    /// The issuer is not the parent's grantee, or a root grant is not issued by the owner.
    #[error("grant-issuer-mismatch")]
    IssuerMismatch,
    /// The scope is not within the parent's; `field` names the first field that widens.
    #[error("grant-not-attenuated: {field}")]
    NotAttenuated { field: &'static str },
    /// The chain is longer than the policy's `maxDepth` allows.
    #[error("grant-depth-exceeded: {depth} > {max}")]
    DepthExceeded { depth: u64, max: u64 },
    /// The presentation is malformed, its holder is not the message author, or its proof fails.
    #[error("grant-presentation-invalid: {reason}")]
    PresentationInvalid { reason: String },
    /// The issuer has no verification method in the owner store at the proof's time.
    #[error("issuer-unresolvable: {issuer}")]
    IssuerUnresolvable { issuer: String },
    /// A relay grant's presentation is not held by the sender, or its subject is not the holder.
    #[error("relay-holder-mismatch")]
    RelayHolderMismatch,
    /// The author may not write this to `credenza:grants` (M0 rule `no-authority`).
    #[error("no-authority")]
    NoAuthority,
    /// The record an approval, decline or revocation names is not there (`unknown-target`).
    #[error("unknown-target")]
    UnknownTarget,
    /// An approval of a request whose TTL has run out in node time (`request-timed-out`).
    #[error("request-timed-out")]
    RequestTimedOut,
}

impl GrantRefusal {
    /// The rule id written to the receipt.
    pub fn rule(&self) -> &'static str {
        match self {
            GrantRefusal::Malformed { .. } => GRANT_MALFORMED,
            GrantRefusal::IssuerMismatch => GRANT_ISSUER_MISMATCH,
            GrantRefusal::NotAttenuated { .. } => GRANT_NOT_ATTENUATED,
            GrantRefusal::DepthExceeded { .. } => GRANT_DEPTH_EXCEEDED,
            GrantRefusal::PresentationInvalid { .. } => GRANT_PRESENTATION_INVALID,
            GrantRefusal::IssuerUnresolvable { .. } => ISSUER_UNRESOLVABLE,
            GrantRefusal::RelayHolderMismatch => RELAY_HOLDER_MISMATCH,
            GrantRefusal::NoAuthority => cz_authz::decide::NO_AUTHORITY,
            GrantRefusal::UnknownTarget => "unknown-target",
            GrantRefusal::RequestTimedOut => "request-timed-out",
        }
    }

    /// What the refusal reports beside its rule: the field, error or issuer it names.
    pub fn detail(&self) -> Option<String> {
        match self {
            GrantRefusal::Malformed { reason } | GrantRefusal::PresentationInvalid { reason } => {
                Some(reason.clone())
            }
            GrantRefusal::NotAttenuated { field } => Some((*field).to_string()),
            GrantRefusal::DepthExceeded { depth, max } => Some(format!("depth {depth} > {max}")),
            GrantRefusal::IssuerUnresolvable { issuer } => Some(issuer.clone()),
            GrantRefusal::IssuerMismatch
            | GrantRefusal::RelayHolderMismatch
            | GrantRefusal::NoAuthority
            | GrantRefusal::UnknownTarget
            | GrantRefusal::RequestTimedOut => None,
        }
    }

    /// The ingest refusal: stage `admission`, the rule, the detail as its error.
    pub fn to_refusal(&self) -> Refusal {
        Refusal {
            stage: Stage::Admission,
            rule: self.rule().to_string(),
            error: self.detail(),
        }
    }

    pub(crate) fn malformed(reason: impl Into<String>) -> Self {
        GrantRefusal::Malformed {
            reason: reason.into(),
        }
    }

    pub(crate) fn presentation(reason: impl Into<String>) -> Self {
        GrantRefusal::PresentationInvalid {
            reason: reason.into(),
        }
    }
}

/// A refusal, or a store failure while deciding one.
#[derive(Debug, thiserror::Error)]
pub enum GrantError {
    #[error(transparent)]
    Refused(#[from] GrantRefusal),
    #[error(transparent)]
    Store(#[from] IngestError),
}

impl From<GrantError> for HookHalt {
    fn from(e: GrantError) -> Self {
        match e {
            GrantError::Refused(r) => HookHalt::Refuse(r.to_refusal()),
            GrantError::Store(e) => HookHalt::Error(e),
        }
    }
}

impl From<GrantRefusal> for HookHalt {
    fn from(r: GrantRefusal) -> Self {
        HookHalt::Refuse(r.to_refusal())
    }
}
