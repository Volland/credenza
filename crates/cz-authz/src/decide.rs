//! `decide`: the admission decision in the fixed order of design D1 (Lean `Credenza.Authz.Decide`).

use crate::actions::first_action_match;
use crate::chain::{chain_valid, ctx_of, resolve};
use crate::cond::eval_cond;
use crate::relay::relay_ok;
use alloc::string::{String, ToString};
use cz_model::{Decision, Message, Policy, Protocol, Rule, Stage, State, TypeRule, Witness};

pub const RELATIONSHIP_REQUIRED: &str = "relationship-required";
pub const AUTHOR_SIGNATURE: &str = "author-signature";
pub const AUTHOR_BINDING: &str = "author-binding";
pub const UNKNOWN_PROTOCOL: &str = "unknown-protocol";
pub const UNKNOWN_PATH: &str = "unknown-path";
pub const NO_AUTHORITY: &str = "no-authority";

/// `builtinReasons`.
pub const BUILTIN_REASONS: [(Stage, &str); 6] = [
    (Stage::Envelope, RELATIONSHIP_REQUIRED),
    (Stage::Admission, AUTHOR_SIGNATURE),
    (Stage::Admission, AUTHOR_BINDING),
    (Stage::Admission, UNKNOWN_PROTOCOL),
    (Stage::Admission, UNKNOWN_PATH),
    (Stage::Admission, NO_AUTHORITY),
];

pub fn lookup_protocol<'a>(s: &'a State, m: &Message) -> Option<&'a Protocol> {
    s.protocols.iter().find(|p| p.hash == m.protocol)
}

pub fn lookup_type<'a>(pr: &'a Protocol, m: &Message) -> Option<&'a TypeRule> {
    pr.rules.iter().find(|t| t.path == m.path)
}

pub fn type_rule_of<'a>(s: &'a State, m: &Message) -> Option<&'a TypeRule> {
    lookup_protocol(s, m).and_then(|pr| lookup_type(pr, m))
}

/// `firstDeny`: the first rule of stage `st`, in list order, whose condition holds.
pub fn first_deny<'a>(st: Stage, s: &State, p: &'a [Rule], m: &Message) -> Option<&'a Rule> {
    let x = ctx_of(m);
    p.iter()
        .find(|r| r.stage == st && eval_cond(s, &x, &r.deny))
}

pub fn passes_relationship(s: &State, m: &Message) -> bool {
    m.sender == s.owner || s.relationships.contains(&m.sender)
}

/// `envelopeOutcome`: steps 1–2, the relationship check and the envelope rules.
// @tg: implements:: [[openspec:authorization-model#Relationship required before admission]]
// @tg: implements:: [[openspec:authorization-model#Envelope policy is evaluated first]]
pub fn envelope_outcome(s: &State, p: &[Rule], m: &Message) -> Option<(Stage, String)> {
    if passes_relationship(s, m) {
        first_deny(Stage::Envelope, s, p, m).map(|r| (Stage::Envelope, r.id.clone()))
    } else {
        Some((Stage::Envelope, RELATIONSHIP_REQUIRED.to_string()))
    }
}

/// `chooseWitness`: `owner`, then the least matching `protocolAction`, then the `grantChain`
/// resolved from the message's grant reference.
// @tg: implements:: [[openspec:authorization-model#Admission carries a sound witness]]
pub fn choose_witness(s: &State, m: &Message, t: &TypeRule) -> Option<Witness> {
    if m.author == s.owner {
        return Some(Witness::Owner);
    }
    let by_rule = || {
        first_action_match(s, t, m).map(|ix| Witness::ProtocolAction {
            path: t.path.clone(),
            ix,
        })
    };
    let by_grant = || {
        let gid = m.grant.as_deref()?;
        let c = resolve(s, gid)?;
        if chain_valid(s, m, &c) {
            Some(Witness::GrantChain {
                ids: c.iter().map(|g| g.id.clone()).collect(),
            })
        } else {
            None
        }
    };
    if cfg!(feature = "seed-bug") {
        by_grant().or_else(by_rule)
    } else {
        by_rule().or_else(by_grant)
    }
}

fn refuse(stage: Stage, rule: &str) -> Decision {
    Decision::Refuse {
        stage,
        rule: rule.to_string(),
    }
}

/// The admission decision. The first refusal wins; `post` rules never refuse.
// @tg: implements:: [[openspec:authorization-model#Author signature verified]]
// @tg: implements:: [[openspec:authorization-model#Unknown protocol or path is refused]]
// @tg: implements:: [[openspec:authorization-model#Policy only restricts]]
// @tg: implements:: [[openspec:authorization-model#Refusals name stage and rule]]
pub fn decide(s: &State, p: &Policy, m: &Message) -> Decision {
    if let Some((stage, rule)) = envelope_outcome(s, p, m) {
        return Decision::Refuse { stage, rule };
    }
    if !m.author_sig_ok {
        return refuse(Stage::Admission, AUTHOR_SIGNATURE);
    }
    if !relay_ok(s, m) {
        return refuse(Stage::Admission, AUTHOR_BINDING);
    }
    let Some(pr) = lookup_protocol(s, m) else {
        return refuse(Stage::Admission, UNKNOWN_PROTOCOL);
    };
    let Some(t) = lookup_type(pr, m) else {
        return refuse(Stage::Admission, UNKNOWN_PATH);
    };
    let Some(w) = choose_witness(s, m, t) else {
        return refuse(Stage::Admission, NO_AUTHORITY);
    };
    match first_deny(Stage::Admission, s, p, m) {
        Some(r) => Decision::Refuse {
            stage: Stage::Admission,
            rule: r.id.clone(),
        },
        None => Decision::Admit { w },
    }
}
