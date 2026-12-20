//! Conditions, filters, their syntactic containment and `Policy.wf` (Lean `Credenza.Authz.Cond`).

use alloc::vec::Vec;
use cz_model::{Cond, Ctx, Filter, Rule, Stage, State, Subject, Vid, View};

/// `evalCond`.
// @tg: implements:: [[openspec:authorization-model#Envelope rules see only the envelope]]
pub fn eval_cond(s: &State, x: &Ctx, c: &Cond) -> bool {
    eval_cond_f(&s.facts, x, c)
}

fn eval_cond_f(facts: &[(alloc::string::String, Vid)], x: &Ctx, c: &Cond) -> bool {
    match c {
        Cond::Always => true,
        Cond::SenderIn { vs } => vs.contains(&x.sender),
        Cond::ProtocolIs { h } => x.protocol == *h,
        Cond::ActionIs { a } => x.action == *a,
        Cond::Fact {
            pred,
            who: Subject::Sender,
        } => facts.iter().any(|(p, v)| p == pred && *v == x.sender),
        Cond::Fact {
            pred,
            who: Subject::Author,
        } => facts.iter().any(|(p, v)| p == pred && *v == x.author),
        Cond::Not { c } => !eval_cond_f(facts, x, c),
        Cond::And { a, b } => eval_cond_f(facts, x, a) && eval_cond_f(facts, x, b),
        Cond::Or { a, b } => eval_cond_f(facts, x, a) || eval_cond_f(facts, x, b),
    }
}

/// `List.isPrefixOf`: `p` is a prefix of `l`.
pub fn is_prefix(p: &[alloc::string::String], l: &[alloc::string::String]) -> bool {
    l.starts_with(p)
}

/// `Filter.matches`.
pub fn filter_matches(v: &View, f: &Filter) -> bool {
    match f {
        Filter::Any => true,
        Filter::AuthorIn { vs } => vs.contains(&v.author),
        Filter::RecipientIn { vs } => match &v.recipient {
            Some(r) => vs.contains(r),
            None => false,
        },
        Filter::PathUnder { p } => is_prefix(p, &v.path),
        Filter::Not { f } => !filter_matches(v, f),
        Filter::And { a, b } => filter_matches(v, a) && filter_matches(v, b),
        Filter::Or { a, b } => filter_matches(v, a) || filter_matches(v, b),
    }
}

/// `Cond.conjuncts`: top-level conjuncts; `always` contributes none.
pub fn cond_conjuncts(c: &Cond) -> Vec<&Cond> {
    match c {
        Cond::Always => Vec::new(),
        Cond::And { a, b } => {
            let mut v = cond_conjuncts(a);
            v.extend(cond_conjuncts(b));
            v
        }
        other => alloc::vec![other],
    }
}

/// `Filter.conjuncts`: top-level conjuncts; `any` contributes none.
pub fn filter_conjuncts(f: &Filter) -> Vec<&Filter> {
    match f {
        Filter::Any => Vec::new(),
        Filter::And { a, b } => {
            let mut v = filter_conjuncts(a);
            v.extend(filter_conjuncts(b));
            v
        }
        other => alloc::vec![other],
    }
}

/// `condWithin child parent`: every parent conjunct is a child conjunct.
pub fn cond_within(child: &Cond, parent: &Cond) -> bool {
    let cs = cond_conjuncts(child);
    cond_conjuncts(parent).iter().all(|p| cs.contains(p))
}

/// `filterWithin child parent`.
pub fn filter_within(child: &Filter, parent: &Filter) -> bool {
    let cs = filter_conjuncts(child);
    filter_conjuncts(parent).iter().all(|p| cs.contains(p))
}

/// `Cond.envelopeObservable`.
pub fn envelope_observable(c: &Cond) -> bool {
    match c {
        Cond::Always | Cond::SenderIn { .. } => true,
        Cond::ProtocolIs { .. } | Cond::ActionIs { .. } => false,
        Cond::Fact { who, .. } => *who == Subject::Sender,
        Cond::Not { c } => envelope_observable(c),
        Cond::And { a, b } | Cond::Or { a, b } => envelope_observable(a) && envelope_observable(b),
    }
}

/// `Policy.wf`: every envelope rule is envelope-observable.
// @tg: implements:: [[openspec:authorization-model#Envelope rules see only the envelope]]
pub fn policy_wf(p: &[Rule]) -> bool {
    p.iter()
        .all(|r| r.stage != Stage::Envelope || envelope_observable(&r.deny))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cz_model::{Action, Cond, Rule, Stage, Subject};

    #[test]
    fn wf_rejects_plaintext_envelope_condition() {
        let p = [Rule {
            id: "r".into(),
            stage: Stage::Envelope,
            deny: Cond::ProtocolIs { h: "h".into() },
        }];
        assert!(!policy_wf(&p));
    }

    #[test]
    fn within_by_conjuncts() {
        let kyc = Cond::Fact {
            pred: "kyc".into(),
            who: Subject::Author,
        };
        let child = Cond::And {
            a: Box::new(kyc.clone()),
            b: Box::new(Cond::Always),
        };
        assert!(cond_within(&child, &kyc));
        assert!(!cond_within(&Cond::Always, &kyc));
        assert!(cond_within(
            &Cond::ActionIs { a: Action::Read },
            &Cond::Always
        ));
    }
}
