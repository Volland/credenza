//! Authorization: the proven `decide`, `route`, `visible` and `Policy.wf` of `cz-authz`, and the
//! composite acceptance rule of `cz-crypto`.

use crate::{Decision, Grant, Host, Message, Outcome, Policy, Record, State};

/// Admission decision for `message` (cz-authz `decide`).
// @tg: implements:: [[openspec:language-bindings#Bindings return what the core returns]]
pub fn decide(state: &State, policy: &Policy, message: &Message) -> Decision {
    Decision(cz_authz::decide(&state.0, &policy.0, &message.0))
}

/// Outcome of `message` on `host` (cz-authz `route`).
pub fn route(host: Host, state: &State, policy: &Policy, message: &Message) -> Outcome {
    Outcome(cz_authz::route(host, &state.0, &policy.0, &message.0))
}

/// Whether `grant` lets its grantee see `record` at time `at` (cz-authz `visible`).
pub fn visible(state: &State, grant: &Grant, record: &Record, at: u64) -> bool {
    cz_authz::visible(&state.0, &grant.0, &record.0, at)
}

/// `Policy.wf`: the policy is well formed (cz-authz `policy_wf`).
pub fn policy_wf(policy: &Policy) -> bool {
    cz_authz::cond::policy_wf(&policy.0)
}

/// `acceptComposite`: a composite signature is accepted exactly when both halves verify.
pub fn accept_composite(ed25519: bool, ml_dsa_65: bool) -> bool {
    cz_crypto::accept::accept_composite(cz_model::CompositeCheck { ed25519, ml_dsa_65 })
}
