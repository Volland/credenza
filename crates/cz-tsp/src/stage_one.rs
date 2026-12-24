//! Stage-one (envelope) policy (tsp-messaging "Stage-one policy sees only envelope fields"): the
//! owner's envelope rules, evaluated from an [`EnvelopeView`] and nothing else. The type is the
//! guarantee: [`StageOne::check`] receives the view, which has no payload field, so the relay
//! evaluates a rule identically for owner-custody and node-custody messages. Rules that would need
//! the payload never get here: the policy compiler refuses them (`Policy.wf`).

use cz_model::{Cond, Rule, Stage, Subject};
use cz_policy::CompiledPolicy;
use cz_policy::catalogue::{BLOCKED, QUOTA_EXCEEDED, RATE_EXCEEDED, SIZE_EXCEEDED};

use crate::envelope::EnvelopeView;

/// An envelope-stage check: `Err((stage, rule))` refuses.
pub trait StageOne {
    /// # Errors
    ///
    /// The refusing rule.
    fn check(&self, view: &EnvelopeView) -> Result<(), (Stage, String)>;
}

/// No envelope rule.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoPolicy;

impl StageOne for NoPolicy {
    fn check(&self, _view: &EnvelopeView) -> Result<(), (Stage, String)> {
        Ok(())
    }
}

/// The envelope part of a compiled policy: its envelope rules, block list and limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopePolicy {
    rules: Vec<Rule>,
    blocked: Vec<String>,
    max_envelope_bytes: Option<u64>,
    rate_count: Option<u64>,
    quota_bytes: Option<u64>,
}

impl EnvelopePolicy {
    /// The envelope rules of `p`, in document order.
    pub fn of(p: &CompiledPolicy) -> EnvelopePolicy {
        EnvelopePolicy {
            rules: p
                .policy
                .iter()
                .filter(|r| r.stage == Stage::Envelope)
                .cloned()
                .collect(),
            blocked: p.blocked.clone(),
            max_envelope_bytes: p.limits.max_envelope_bytes,
            rate_count: p.limits.rate.map(|r| r.count),
            quota_bytes: p.limits.quota_bytes,
        }
    }

    /// Exactly these envelope rules, with no block list or limits.
    pub fn with_rules(rules: Vec<Rule>) -> EnvelopePolicy {
        EnvelopePolicy {
            rules: rules
                .into_iter()
                .filter(|r| r.stage == Stage::Envelope)
                .collect(),
            blocked: Vec::new(),
            max_envelope_bytes: None,
            rate_count: None,
            quota_bytes: None,
        }
    }

    /// The window of the rate rule, if any (the host counts the sender's items within it).
    pub fn rate_window_ms(p: &CompiledPolicy) -> Option<u64> {
        p.limits.rate.map(|r| r.window_ms)
    }

    fn fact(&self, pred: &str, view: &EnvelopeView) -> Option<bool> {
        Some(match pred {
            BLOCKED => self.blocked.contains(&view.sender),
            SIZE_EXCEEDED => self.max_envelope_bytes.is_some_and(|m| view.size > m),
            RATE_EXCEEDED => self.rate_count.is_some_and(|c| view.counters.recent >= c),
            QUOTA_EXCEEDED => self
                .quota_bytes
                .is_some_and(|q| view.counters.stored_bytes.saturating_add(view.size) > q),
            _ => return None,
        })
    }

    /// `evalCond` over the view; `None` when the condition names something the envelope does not
    /// show (the protocol, the action, the author, an admission predicate).
    fn holds(&self, c: &Cond, view: &EnvelopeView) -> Option<bool> {
        Some(match c {
            Cond::Always => true,
            Cond::SenderIn { vs } => vs.contains(&view.sender),
            Cond::Fact {
                pred,
                who: Subject::Sender,
            } => self.fact(pred, view)?,
            Cond::Not { c } => !self.holds(c, view)?,
            Cond::And { a, b } => self.holds(a, view)? && self.holds(b, view)?,
            Cond::Or { a, b } => self.holds(a, view)? || self.holds(b, view)?,
            Cond::ProtocolIs { .. } | Cond::ActionIs { .. } | Cond::Fact { .. } => return None,
        })
    }
}

impl StageOne for EnvelopePolicy {
    // @tg: implements:: [[openspec:tsp-messaging#Stage-one policy sees only envelope fields]]
    fn check(&self, view: &EnvelopeView) -> Result<(), (Stage, String)> {
        for r in &self.rules {
            match self.holds(&r.deny, view) {
                Some(false) => {}
                Some(true) | None => return Err((Stage::Envelope, r.id.clone())),
            }
        }
        Ok(())
    }
}
