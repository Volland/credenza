//! Differential scenarios of authorization-model: generated cases, each shaped by the scenario,
//! run through `cz-authz` and the Lean model; every result must agree (JCS).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code (clippy.toml covers #[test] fns only)

mod common;

use common::{decide_like, focused, message_grant, run};
use cz_authz::decide::BUILTIN_REASONS;
use cz_model::{Action, ActionRule, CaseBody, Cond, Filter, GrantKind, Rule, Stage, Subject, Who};
use cz_oracle::buckets::{empty_buckets, load_kinds};
use cz_oracle::mutators::{
    break_issuer, drop_conjuncts, message_mut, message_of, revoke, state_mut, state_of, widen,
};
use cz_oracle::{env_count, oracle_dir};
use std::collections::BTreeSet;

fn only_decide_like(b: CaseBody) -> Vec<CaseBody> {
    if decide_like(&b) { vec![b] } else { vec![] }
}

// @tg: verifies:: [[openspec:authorization-model#Relationship required before admission#Differential stranger refusal]]
#[test]
fn stranger_refusal() {
    run(focused(), &|mut b| {
        if !decide_like(&b) {
            return vec![];
        }
        let sender = message_of(&b).map(|m| m.sender.clone()).unwrap_or_default();
        let s = state_mut(&mut b);
        s.relationships.retain(|v| *v != sender);
        if sender == s.owner {
            if let Some(m) = message_mut(&mut b) {
                m.sender = "did:c".into();
            }
            state_mut(&mut b).relationships.retain(|v| v != "did:c");
        }
        vec![b]
    });
}

// @tg: verifies:: [[openspec:authorization-model#Envelope policy is evaluated first#Differential envelope precedence]]
#[test]
fn envelope_precedence() {
    run(focused(), &|mut b| {
        let Some(sender) = message_of(&b).map(|m| m.sender.clone()) else {
            return vec![];
        };
        if let CaseBody::Decide { policy, .. } | CaseBody::Route { policy, .. } = &mut b {
            policy.insert(
                0,
                Rule {
                    id: "e1".into(),
                    stage: Stage::Envelope,
                    deny: Cond::SenderIn { vs: vec![sender] },
                },
            );
            policy.insert(
                1,
                Rule {
                    id: "e2".into(),
                    stage: Stage::Envelope,
                    deny: Cond::Always,
                },
            );
        }
        vec![b]
    });
}

// @tg: verifies:: [[openspec:authorization-model#Author signature verified#Differential authenticated admission]]
#[test]
fn authenticated_admission() {
    run(focused(), &|b| {
        if !decide_like(&b) {
            return vec![];
        }
        let mut flipped = b.clone();
        if let Some(m) = message_mut(&mut flipped) {
            m.author_sig_ok = !m.author_sig_ok;
        }
        if let Some(g) = state_mut(&mut flipped).grants.first_mut() {
            g.proof_ok = !g.proof_ok;
        }
        vec![b, flipped]
    });
}

// @tg: verifies:: [[openspec:authorization-model#Author bound to sender#Differential author binding]]
#[test]
fn author_binding() {
    run(focused(), &|mut b| {
        let Some(m) = message_mut(&mut b) else {
            return vec![];
        };
        if m.author == m.sender {
            m.author = if m.sender == "did:a" {
                "did:b".into()
            } else {
                "did:a".into()
            };
        }
        vec![b]
    });
}

// @tg: verifies:: [[openspec:authorization-model#Relay grants are single-link#Differential relay grant validity]]
#[test]
fn relay_grant() {
    run(focused(), &|b| {
        let Some(relay) = state_of(&b)
            .grants
            .iter()
            .find(|g| g.kind == GrantKind::Relay)
            .cloned()
        else {
            return vec![];
        };
        if !decide_like(&b) {
            return vec![];
        }
        let mut base = b;
        if let Some(m) = message_mut(&mut base) {
            m.author = relay.issuer.clone();
            m.sender = relay.grantee.clone();
        }
        let with_relay = |f: &dyn Fn(&mut cz_model::Grant)| {
            let mut c = base.clone();
            if let Some(g) = state_mut(&mut c)
                .grants
                .iter_mut()
                .find(|g| g.id == relay.id)
            {
                f(g);
            }
            c
        };
        let at = message_of(&base).map_or(0, |m| m.at);
        vec![
            base.clone(),
            with_relay(&|g| g.parent = Some("g0".into())),
            with_relay(&|g| g.scope.depth = 1),
            with_relay(&|g| g.scope.actions.retain(|a| *a != Action::Process)),
            with_relay(&|g| g.proof_ok = !g.proof_ok),
            revoke(base.clone(), &relay.id, at),
            revoke(base.clone(), &relay.id, at + 1),
        ]
    });
}

// @tg: verifies:: [[openspec:authorization-model#Unknown protocol or path is refused#Differential unknown protocol and path]]
#[test]
fn unknown_protocol_path() {
    run(focused(), &|b| {
        if !decide_like(&b) {
            return vec![];
        }
        let mut p = b.clone();
        let mut q = b;
        if let Some(m) = message_mut(&mut p) {
            m.protocol = "P9".into();
        }
        if let Some(m) = message_mut(&mut q) {
            m.path = vec!["zz".into()];
        }
        vec![p, q]
    });
}

// @tg: verifies:: [[openspec:authorization-model#Protocol action rules match#Differential action rules]]
#[test]
fn action_rules() {
    run(focused(), &|b| {
        if !decide_like(&b) || state_of(&b).records.is_empty() {
            return vec![];
        }
        let mut missing = b.clone();
        if let Some(m) = message_mut(&mut missing) {
            m.parent = Some("r9".into());
        }
        let mut cyclic = b.clone();
        let last = state_of(&cyclic)
            .records
            .last()
            .map(|r| r.id.clone())
            .unwrap_or_default();
        if let Some(r) = state_mut(&mut cyclic).records.last_mut() {
            r.parent = Some(r.id.clone());
        }
        if let Some(m) = message_mut(&mut cyclic) {
            m.parent = Some(last);
        }
        vec![b, missing, cyclic]
    });
}

// @tg: verifies:: [[openspec:authorization-model#Admission carries a sound witness#Differential witness choice]]
#[test]
fn witness_choice() {
    run(focused(), &|b| {
        let Some(m) = message_of(&b).cloned() else {
            return vec![];
        };
        let mut both = b.clone();
        let s = state_mut(&mut both);
        for pr in s.protocols.iter_mut().filter(|p| p.hash == m.protocol) {
            for t in pr.rules.iter_mut().filter(|t| t.path == m.path) {
                t.actions.push(ActionRule {
                    who: Who::Anyone,
                    can: vec![m.action],
                });
            }
        }
        let mut owner = both.clone();
        if let Some(mm) = message_mut(&mut owner) {
            mm.author = "did:o".into();
            mm.sender = "did:o".into();
        }
        vec![both, owner]
    });
}

// @tg: verifies:: [[openspec:authorization-model#Grant chains attenuate#Differential chain validity]]
#[test]
fn chain_validity() {
    run(focused(), &|b| {
        let has_child = state_of(&b).grants.iter().any(|g| g.parent.is_some());
        if !has_child {
            return vec![];
        }
        let salt = message_of(&b).map_or(0, |m| m.at) as usize;
        vec![
            widen(b.clone(), salt, (salt % 6) as u8),
            widen(b.clone(), salt + 1, ((salt + 3) % 6) as u8),
            drop_conjuncts(b.clone(), salt),
            break_issuer(b, salt),
        ]
    });
}

// @tg: verifies:: [[openspec:authorization-model#Grant conditions and filters restrict#Differential grant restrictions]]
#[test]
fn grant_restrictions() {
    run(focused(), &|b| {
        let Some(m) = message_of(&b).cloned() else {
            return vec![];
        };
        let Some(gid) = message_grant(state_of(&b), &m).map(|g| g.id.clone()) else {
            return vec![];
        };
        let set = |f: &dyn Fn(&mut cz_model::Grant)| {
            let mut c = b.clone();
            if let Some(g) = state_mut(&mut c).grants.iter_mut().find(|g| g.id == gid) {
                f(g);
            }
            c
        };
        let mut kyc = set(&|g| {
            g.scope.condition = Cond::Fact {
                pred: "kyc".into(),
                who: Subject::Author,
            }
        });
        state_mut(&mut kyc)
            .facts
            .push(("kyc".into(), m.author.clone()));
        vec![
            kyc,
            set(&|g| {
                g.scope.condition = Cond::Fact {
                    pred: "kyc".into(),
                    who: Subject::Sender,
                }
            }),
            set(&|g| {
                g.scope.filter = Filter::AuthorIn {
                    vs: vec!["did:a".into()],
                }
            }),
            set(&|g| {
                g.scope.filter = Filter::RecipientIn {
                    vs: vec!["did:b".into()],
                }
            }),
            set(&|g| {
                g.scope.filter = Filter::PathUnder {
                    p: vec!["a".into(), "b".into()],
                }
            }),
        ]
    });
}

// @tg: verifies:: [[openspec:authorization-model#Delegation depth is bounded#Differential depth bound]]
#[test]
fn depth_bound() {
    run(focused(), &|b| {
        let Some(m) = message_of(&b).cloned() else {
            return vec![];
        };
        let Some(leaf) = message_grant(state_of(&b), &m).map(|g| g.id.clone()) else {
            return vec![];
        };
        let mut shallow = b.clone();
        state_mut(&mut shallow).max_depth = 0;
        let mut one = b.clone();
        state_mut(&mut one).max_depth = 1;
        let mut cyclic = b.clone();
        if let Some(root) = state_mut(&mut cyclic)
            .grants
            .iter_mut()
            .find(|g| g.parent.is_none())
        {
            root.parent = Some(leaf);
        }
        vec![shallow, one, cyclic]
    });
}

// @tg: verifies:: [[openspec:authorization-model#Grant validity is judged at node time#Differential window]]
#[test]
fn window() {
    run(focused(), &|b| {
        let Some(m) = message_of(&b).cloned() else {
            return vec![];
        };
        let Some(w) = message_grant(state_of(&b), &m).map(|g| g.scope.window) else {
            return vec![];
        };
        let mut times = vec![w.start.saturating_sub(1), w.start];
        if let Some(stop) = w.stop {
            times.extend([stop.saturating_sub(1), stop]);
        }
        times
            .into_iter()
            .map(|t| {
                let mut c = b.clone();
                if let Some(mm) = message_mut(&mut c) {
                    mm.at = t;
                }
                c
            })
            .collect()
    });
}

/// The main generated run: every case kind, `ORACLE_CASES` cases (100,000 by default), and every
/// registered coverage bucket non-empty.
// @tg: verifies:: [[openspec:authorization-model#Refusals name stage and rule#Differential refusal reasons]]
#[test]
fn refusal_reasons() {
    let n = env_count("ORACLE_CASES", 100_000);
    let r = run(n, &|b| vec![b]);
    for (kind, m) in &r.seen {
        eprintln!("{kind}: {m:?}");
    }
    let kinds = load_kinds(&oracle_dir().join("kinds.toml")).unwrap();
    let empty = empty_buckets(&kinds, &r.seen, &BTreeSet::new());
    assert!(empty.is_empty(), "empty coverage buckets: {empty:?}");
    for (stage, rule) in BUILTIN_REASONS {
        let b = format!(
            "refuse:{}:{rule}",
            if stage == Stage::Envelope {
                "envelope"
            } else {
                "admission"
            }
        );
        assert!(
            r.seen["decide"].contains_key(&b),
            "built-in refusal {b} never occurred"
        );
    }
}

// @tg: verifies:: [[openspec:authorization-model#Grantee view is clipped to grant start#Differential view]]
#[test]
fn view() {
    run(focused(), &|b| {
        let CaseBody::Visible { at, grant, .. } = &b else {
            return vec![];
        };
        let (at, gid) = (*at, grant.id.clone());
        let root = state_of(&b)
            .grants
            .iter()
            .find(|g| g.parent.is_none())
            .map(|g| g.id.clone());
        let mut out = vec![
            b.clone(),
            revoke(b.clone(), &gid, at),
            revoke(b.clone(), &gid, at + 1),
        ];
        if let Some(r) = root {
            out.push(revoke(b.clone(), &r, at.saturating_sub(1)));
        }
        let mut no_read = b.clone();
        if let CaseBody::Visible { grant, .. } = &mut no_read {
            grant.scope.actions.retain(|a| *a != Action::Read);
        }
        let mut history = b;
        if let CaseBody::Visible { grant, .. } = &mut history {
            grant.scope.history = !grant.scope.history;
        }
        out.extend([no_read, history]);
        out
    });
    let _ = only_decide_like;
}
