//! The closed, versioned predicate catalogue (design D18): which named predicates a rule may use,
//! the stage the core evaluates each from, and the subject its facts are about. The file
//! `catalogue.toml` is its documented form; a test keeps the two equal.

use cz_model::{Stage, Subject};

/// `blocked`: the sender is on the policy's block list (envelope).
pub const BLOCKED: &str = "blocked";
/// `rate-exceeded`: the sender sent `count` messages within the sliding window (envelope).
pub const RATE_EXCEEDED: &str = "rate-exceeded";
/// `size-exceeded`: the envelope is larger than the policy's limit (envelope).
pub const SIZE_EXCEEDED: &str = "size-exceeded";
/// `quota-exceeded`: the sender's stored data would exceed the policy's quota (envelope).
pub const QUOTA_EXCEEDED: &str = "quota-exceeded";
/// `issuer-untrusted`: a presented credential's issuer is not a trusted issuer (admission).
pub const ISSUER_UNTRUSTED: &str = "issuer-untrusted";
/// `no-presented-vc`: the message names no grant and carries no verified credential (admission).
pub const NO_PRESENTED_VC: &str = "no-presented-vc";
/// `proof-below-postQuantum`: a carried credential's proofs are weaker than post-quantum.
pub const PROOF_BELOW_POST_QUANTUM: &str = "proof-below-postQuantum";
/// `proof-below-hybrid`: a carried credential's proofs are weaker than hybrid (admission).
pub const PROOF_BELOW_HYBRID: &str = "proof-below-hybrid";

/// One catalogue entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PredicateSpec {
    pub name: &'static str,
    /// `Envelope` or `Admission`: what the core evaluates the predicate from.
    pub stage: Stage,
    /// The VID its facts are normally about.
    pub subject: Subject,
    pub version: u32,
}

/// The predicate catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalogue {
    pub version: u32,
    pub predicates: Vec<PredicateSpec>,
}

const fn spec(name: &'static str, stage: Stage, subject: Subject) -> PredicateSpec {
    PredicateSpec {
        name,
        stage,
        subject,
        version: 1,
    }
}

/// The built-in catalogue, version 1 (`catalogue.toml`).
pub const BUILTIN: [PredicateSpec; 8] = [
    spec(BLOCKED, Stage::Envelope, Subject::Sender),
    spec(RATE_EXCEEDED, Stage::Envelope, Subject::Sender),
    spec(SIZE_EXCEEDED, Stage::Envelope, Subject::Sender),
    spec(QUOTA_EXCEEDED, Stage::Envelope, Subject::Sender),
    spec(ISSUER_UNTRUSTED, Stage::Admission, Subject::Author),
    spec(NO_PRESENTED_VC, Stage::Admission, Subject::Author),
    spec(PROOF_BELOW_POST_QUANTUM, Stage::Admission, Subject::Author),
    spec(PROOF_BELOW_HYBRID, Stage::Admission, Subject::Author),
];

impl Catalogue {
    /// The built-in catalogue.
    // @tg: implements:: [[openspec:policy-records#Named predicates are computed by the core]] {note: "the closed catalogue"}
    pub fn builtin() -> Catalogue {
        Catalogue {
            version: 1,
            predicates: BUILTIN.to_vec(),
        }
    }

    /// The entry named `name`.
    pub fn get(&self, name: &str) -> Option<&PredicateSpec> {
        self.predicates.iter().find(|p| p.name == name)
    }

    /// Whether `name` is an envelope predicate.
    pub fn is_envelope(&self, name: &str) -> bool {
        self.get(name).is_some_and(|p| p.stage == Stage::Envelope)
    }

    /// Whether `name` is an admission predicate (evaluated from the verified payload).
    pub fn is_admission(&self, name: &str) -> bool {
        self.get(name).is_some_and(|p| p.stage == Stage::Admission)
    }
}

impl Default for Catalogue {
    fn default() -> Self {
        Catalogue::builtin()
    }
}
