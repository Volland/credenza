//! Custody routing on the relay and on the owner core (Lean `Credenza.Authz.Route`).

use crate::decide::{decide, envelope_outcome, type_rule_of};
use cz_model::{Custody, Decision, Host, Message, Outcome, Policy, State};

pub fn custody_of(s: &State, m: &Message) -> Option<Custody> {
    type_rule_of(s, m).map(|t| t.custody)
}

pub fn lift_decision(d: Decision) -> Outcome {
    match d {
        Decision::Admit { w } => Outcome::Projected { w },
        Decision::Refuse { stage, rule } => Outcome::Refused { stage, rule },
    }
}

/// On the relay, a message sealed to the owner, or naming an owner-custody path, is decided from
/// the envelope alone and kept only as a receipt; everything else is `decide`.
// @tg: implements:: [[openspec:authorization-model#Relay never projects owner-custody messages]]
pub fn route(h: Host, s: &State, p: &Policy, m: &Message) -> Outcome {
    match h {
        Host::Relay
            if m.sealed_to == Custody::Owner || custody_of(s, m) == Some(Custody::Owner) =>
        {
            match envelope_outcome(s, p, m) {
                Some((stage, rule)) => Outcome::Refused { stage, rule },
                None => Outcome::ReceiptOnly,
            }
        }
        Host::Relay | Host::Core => lift_decision(decide(s, p, m)),
    }
}
