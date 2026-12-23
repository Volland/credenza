//! Policy records (m1-protocols-grants-policy, `policy-records`): the owner's policy as a JSON-LD
//! document under `urn:credenza:context:policy:v1`, compiled to the M0 `Policy` that `decide`
//! takes, with the relationship and delegation settings and the post-admission effects beside it.
//!
//! Pure: no I/O, no clock. Reading the policy in force from an owner store, computing facts and
//! running post effects live in `cz-core`.
#![forbid(unsafe_code)]

pub mod catalogue;
pub mod compile;
pub mod document;

pub use catalogue::{Catalogue, PredicateSpec};
pub use compile::{
    CompiledPolicy, DEFAULT_COOLDOWN_MS, DEFAULT_MAX_DEPTH, Effect, Keep, Limits, Mode,
    NoProtocols, PolicyCompileError, PostRule, Rate, Reason, RetentionLookup, RetentionOverride,
    Settings, TypeRetention, collect_facts, compile, compile_with, lower, parse_duration, wf,
    wf_in,
};
pub use document::{DelegationDoc, LimitsDoc, PolicyDocument, RateDoc, RelationshipsDoc, RuleDoc};

/// The pinned context of policy documents (design D23, D27).
pub const POLICY_CONTEXT: &str = "urn:credenza:context:policy:v1";
/// The `type` of a policy document.
pub const POLICY_TYPE: &str = "PolicyDocument";
/// The URI of the built-in protocol policy records are written under (design D5).
pub const POLICY_PROTOCOL: &str = "credenza:policy";
/// The path of policy records in `credenza:policy`.
pub const POLICY_PATH: &str = "policy";
/// The media type of policy records.
pub const POLICY_MEDIA_TYPE: &str = "application/ld+json";
/// Refusal rule: a policy record not authored by the owner.
pub const POLICY_OWNER_ONLY: &str = "policy-owner-only";
/// Refusal rule: a policy record that does not compile.
pub const POLICY_INVALID: &str = "policy-invalid";
/// Refusal reason: a predicate a rule uses could not be evaluated (fail closed).
pub const PREDICATE_ERROR: &str = "predicate-error";
/// Receipt rule of a post effect that failed; the admission stands.
pub const POST_EFFECT_FAILED: &str = "post-effect-failed";
