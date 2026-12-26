//! Refusal stages and the built-in rule ids of ingest (record-ingest "Every refusal writes a
//! receipt"). Policy rules add their own ids, which are carried as strings.

use cz_model::Stage;

/// Every built-in rule id ingest can refuse with, beside the ids of the owner's policy rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RefusalRule {
    /// Undecodable payload, unknown field, duplicate key, null field, over 16 KiB, bad path.
    MalformedMessage,
    /// The data does not hash to the message's `dataCid`, or is missing.
    DataCidMismatch,
    /// The data exceeds its type's `maxSize` or the 64 MiB ceiling.
    DataTooLarge,
    /// The author has no stored DID document.
    AuthorUnresolvable,
    /// `decide`: the sender has no relationship with the owner.
    RelationshipRequired,
    /// `decide`: `authorSigOk` is false.
    AuthorSignature,
    /// `decide`: the sender may not forward for the author.
    AuthorBinding,
    /// `decide`: the protocol hash is not installed.
    UnknownProtocol,
    /// `decide`: the path is not a type of the protocol.
    UnknownPath,
    /// `decide`: no witness authorizes the message.
    NoAuthority,
    /// An `update` or `delete` names no current record of the same protocol and path.
    UnknownTarget,
    /// `dataFormat` is not one of the type's `dataFormats`.
    DataFormatMismatch,
    /// JSON-LD expansion failed (the error variant is reported beside the rule).
    ProjectionFailed,
    /// A credential proof failed (`acceptInbound` = `signatureInvalid`).
    CredentialProofFailed,
    /// A credential has no verified proof and its type does not allow unverified credentials.
    CredentialUnverified,
    /// The verified proofs do not reach the type's required strength.
    ProofTooWeak,
    /// `validUntil` is not after `validFrom`, or either is not an RFC 3339 instant.
    InvalidValidity,
    /// A DID import signed by a VID other than the owner.
    ImportNotOwner,
    /// A re-imported did:webvh log is shorter than, or rewrites, the stored log.
    DidLogForked,
    /// On a relay, a record of a system protocol authored by a VID other than the owner.
    SystemProtocol,
}

impl RefusalRule {
    /// Every built-in rule, in declaration order.
    pub const ALL: [RefusalRule; 20] = [
        RefusalRule::MalformedMessage,
        RefusalRule::DataCidMismatch,
        RefusalRule::DataTooLarge,
        RefusalRule::AuthorUnresolvable,
        RefusalRule::RelationshipRequired,
        RefusalRule::AuthorSignature,
        RefusalRule::AuthorBinding,
        RefusalRule::UnknownProtocol,
        RefusalRule::UnknownPath,
        RefusalRule::NoAuthority,
        RefusalRule::UnknownTarget,
        RefusalRule::DataFormatMismatch,
        RefusalRule::ProjectionFailed,
        RefusalRule::CredentialProofFailed,
        RefusalRule::CredentialUnverified,
        RefusalRule::ProofTooWeak,
        RefusalRule::InvalidValidity,
        RefusalRule::ImportNotOwner,
        RefusalRule::DidLogForked,
        RefusalRule::SystemProtocol,
    ];

    /// The rule id written to receipts.
    pub const fn as_str(self) -> &'static str {
        match self {
            RefusalRule::MalformedMessage => "malformed-message",
            RefusalRule::DataCidMismatch => "data-cid-mismatch",
            RefusalRule::DataTooLarge => "data-too-large",
            RefusalRule::AuthorUnresolvable => "author-unresolvable",
            RefusalRule::RelationshipRequired => cz_authz::decide::RELATIONSHIP_REQUIRED,
            RefusalRule::AuthorSignature => cz_authz::decide::AUTHOR_SIGNATURE,
            RefusalRule::AuthorBinding => cz_authz::decide::AUTHOR_BINDING,
            RefusalRule::UnknownProtocol => cz_authz::decide::UNKNOWN_PROTOCOL,
            RefusalRule::UnknownPath => cz_authz::decide::UNKNOWN_PATH,
            RefusalRule::NoAuthority => cz_authz::decide::NO_AUTHORITY,
            RefusalRule::UnknownTarget => "unknown-target",
            RefusalRule::DataFormatMismatch => "data-format-mismatch",
            RefusalRule::ProjectionFailed => "projection-failed",
            RefusalRule::CredentialProofFailed => "credential-proof-failed",
            RefusalRule::CredentialUnverified => "credential-unverified",
            RefusalRule::ProofTooWeak => "proof-too-weak",
            RefusalRule::InvalidValidity => "invalid-validity",
            RefusalRule::ImportNotOwner => "import-not-owner",
            RefusalRule::DidLogForked => "did-log-forked",
            RefusalRule::SystemProtocol => "system-protocol",
        }
    }

    /// The stage that refuses with this rule.
    pub const fn stage(self) -> Stage {
        match self {
            RefusalRule::RelationshipRequired => Stage::Envelope,
            _ => Stage::Admission,
        }
    }

    /// The built-in rule with this id, if any.
    pub fn from_id(id: &str) -> Option<RefusalRule> {
        RefusalRule::ALL.into_iter().find(|r| r.as_str() == id)
    }
}

/// The lowercase name of a stage, as receipts record it.
pub const fn stage_name(s: Stage) -> &'static str {
    match s {
        Stage::Envelope => "envelope",
        Stage::Admission => "admission",
        Stage::Post => "post",
    }
}

/// Why one pipeline step refused a message: the stage, the rule id and, for `projection-failed`,
/// the error variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub stage: Stage,
    pub rule: String,
    pub error: Option<String>,
}

impl Refusal {
    /// A refusal by a built-in rule at its own stage.
    pub fn by(rule: RefusalRule) -> Refusal {
        Refusal {
            stage: rule.stage(),
            rule: rule.as_str().to_string(),
            error: None,
        }
    }

    /// A refusal by a built-in rule, with the error variant that caused it.
    pub fn with_error(rule: RefusalRule, error: impl Into<String>) -> Refusal {
        Refusal {
            error: Some(error.into()),
            ..Refusal::by(rule)
        }
    }
}

impl From<RefusalRule> for Refusal {
    fn from(r: RefusalRule) -> Self {
        Refusal::by(r)
    }
}
