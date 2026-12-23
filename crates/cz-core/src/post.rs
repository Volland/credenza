//! Post-admission effects (design D21): after an admission commits, each `post` rule whose
//! condition holds applies its effect, a retention override or a content-free notification. An
//! effect never changes the decision: a failure is recorded as a receipt with rule
//! `post-effect-failed` and the record stays admitted. v1 has no forwarding.

use std::time::Duration;

use cz_ingest::AdmittedRecord;
use cz_model::{Ctx, State, Vid};
use cz_policy::{CompiledPolicy, Effect, Keep, POST_EFFECT_FAILED, RetentionOverride};
use cz_store::{NodeTime, OwnerStore, Refusal, Retention};

/// A content-free wake token for the owner (adr:0020 push exemption): which owner, which rule and
/// when. It names no record, author or content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeToken {
    pub owner: Vid,
    pub rule: String,
    pub at: NodeTime,
}

/// Why a notification was not delivered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("notification failed: {0}")]
pub struct NotifyError(pub String);

/// The push service that delivers wake tokens.
pub trait Notifier {
    /// Delivers one wake token.
    ///
    /// # Errors
    ///
    /// The service is unreachable or refused the token.
    fn notify(&self, token: &WakeToken) -> Result<(), NotifyError>;
}

/// What the post rules of one admission did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostReport {
    /// Rules whose effect applied.
    pub applied: Vec<String>,
    /// Rules whose effect failed (each recorded by a `post-effect-failed` receipt).
    pub failed: Vec<String>,
    /// The `post-effect-failed` receipt, when one was written.
    pub receipt: Option<String>,
}

/// A retention override as the store keeps it.
pub fn retention_of(k: Keep) -> Retention {
    match k {
        Keep::Ttl { ms } => Retention::Ttl(Duration::from_millis(ms)),
        Keep::UntilAck => Retention::UntilAck,
    }
}

fn matches(o: &RetentionOverride, protocol: &str, path: &[String]) -> bool {
    o.protocol == protocol && o.path.as_deref().is_none_or(|p| p == path)
}

/// Runs the post rules of `policy` for an admitted record. Never fails and never refuses: a
/// failing effect writes one `post-effect-failed` receipt (named by the message's sender, payload
/// CID and size, and node time) and the rest still run. Without a notifier, a notification fails
/// as if the push service were unreachable.
// @tg: implements:: [[openspec:policy-records#Post-admission effects never refuse]]
// @tg: implements:: [[openspec:policy-records#Retention overrides only shorten]] {note: "applied only where it shortens"}
pub fn run(
    store: &OwnerStore,
    policy: &CompiledPolicy,
    admitted: &AdmittedRecord<'_>,
    notifier: Option<&dyn Notifier>,
) -> PostReport {
    let m = admitted.message;
    let state = State {
        owner: store.vid().to_string(),
        protocols: Vec::new(),
        grants: Vec::new(),
        revoked: Vec::new(),
        records: Vec::new(),
        relationships: Vec::new(),
        facts: admitted.facts.to_vec(),
        max_depth: policy.settings.max_depth,
    };
    let ctx = Ctx {
        sender: m.sender.clone(),
        author: m.author.clone(),
        protocol: m.protocol.clone(),
        action: m.action,
    };
    let record = cz_store::vocab::record_iri(&admitted.record);
    let mut report = PostReport::default();
    for rule in &policy.post {
        if !cz_authz::cond::eval_cond(&state, &ctx, &rule.when) {
            continue;
        }
        let ok = match &rule.effect {
            Effect::Retention(o) if matches(o, &m.protocol, &m.path) => store
                .shorten_retention(&record, retention_of(o.keep))
                .is_ok(),
            Effect::Retention(_) => continue,
            Effect::Notify => notifier.is_some_and(|n| {
                n.notify(&WakeToken {
                    owner: store.vid().to_string(),
                    rule: rule.id.clone(),
                    at: admitted.now,
                })
                .is_ok()
            }),
        };
        if ok {
            report.applied.push(rule.id.clone());
        } else {
            report.failed.push(rule.id.clone());
        }
    }
    if !report.failed.is_empty() {
        report.receipt = store
            .write_refusal(&Refusal {
                sender: &m.sender,
                payload: admitted.payload,
                received_at: admitted.now,
                stage: "post",
                rule: POST_EFFECT_FAILED,
            })
            .ok();
    }
    report
}
