//! Metamorphic suites: each generated case run with a related one. The relation a theorem states
//! is asserted on the Rust side, and both cases are compared with the Lean model.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code (clippy.toml covers #[test] fns only)

mod common;

use common::{focused, run};
use cz_authz::decide::envelope_outcome;
use cz_authz::route::{custody_of, lift_decision};
use cz_model::{CaseBody, Cond, Custody, Decision, Host, Outcome, Rule, Stage, Subject, Witness};
use cz_oracle::mutators::{flip_sealed_to, policy_superset, revoke, same_sender};

fn extra_rules(salt: u64) -> Vec<Rule> {
    let all = [
        Rule {
            id: String::new(),
            stage: Stage::Admission,
            deny: Cond::Fact {
                pred: "kyc".into(),
                who: Subject::Author,
            },
        },
        Rule {
            id: String::new(),
            stage: Stage::Envelope,
            deny: Cond::SenderIn {
                vs: vec!["did:a".into()],
            },
        },
        Rule {
            id: String::new(),
            stage: Stage::Post,
            deny: Cond::Always,
        },
        Rule {
            id: String::new(),
            stage: Stage::Admission,
            deny: Cond::ActionIs {
                a: cz_model::Action::Read,
            },
        },
    ];
    all.into_iter()
        .cycle()
        .skip((salt % 4) as usize)
        .take(1 + (salt % 3) as usize)
        .collect()
}

/// `policy_restrict_only`: an admission under a superset policy is the same admission under the
/// policy.
// @tg: verifies:: [[openspec:authorization-model#Policy only restricts#Differential restrict-only]]
#[test]
fn restrict_only() {
    run(focused(), &|b| {
        let CaseBody::Decide {
            state,
            policy,
            message,
        } = &b
        else {
            return vec![];
        };
        let sup = policy_superset(b.clone(), &extra_rules(message.at));
        if let CaseBody::Decide { policy: q, .. } = &sup
            && let Decision::Admit { w } = cz_authz::decide(state, q, message)
        {
            assert_eq!(
                cz_authz::decide(state, policy, message),
                Decision::Admit { w }
            );
        }
        vec![b, sup]
    });
}

/// `revoke_cascade`, `revoke_later_stable`, `revoke_no_new_admit`: each admitted case again with
/// one chain link revoked before, at and after the message's node time.
// @tg: verifies:: [[openspec:authorization-model#Revocation cascades#Differential revocation]]
#[test]
fn revocation() {
    run(focused(), &|b| {
        let CaseBody::Decide {
            state,
            policy,
            message,
        } = &b
        else {
            return vec![];
        };
        let before = cz_authz::decide(state, policy, message);
        let Decision::Admit {
            w: Witness::GrantChain { ids },
        } = &before
        else {
            return vec![];
        };
        let Some(gid) = ids.get(message.at as usize % ids.len().max(1)).cloned() else {
            return vec![];
        };
        let at = message.at;
        let mut out = vec![b.clone()];
        for tr in [at.saturating_sub(1), at, at + 1] {
            let c = revoke(b.clone(), &gid, tr);
            if let CaseBody::Decide { state: s2, .. } = &c {
                let after = cz_authz::decide(s2, policy, message);
                if tr > at {
                    assert_eq!(
                        after, before,
                        "revocation after the message changes nothing"
                    );
                } else {
                    assert!(
                        !matches!(&after, Decision::Admit { w: Witness::GrantChain { ids: i2 } } if i2.contains(&gid)),
                        "a chain through a revoked link never authorizes"
                    );
                }
                if matches!(after, Decision::Admit { .. }) {
                    assert!(
                        matches!(before, Decision::Admit { .. }),
                        "revocation never admits"
                    );
                }
            }
            out.push(c);
        }
        out
    });
}

/// `relay_owner_custody`, `route_core_is_decide`: the same message on both hosts and both
/// `sealedTo` values.
// @tg: verifies:: [[openspec:authorization-model#Relay never projects owner-custody messages#Differential custody routing]]
#[test]
fn custody_routing() {
    run(focused(), &|b| {
        let (state, policy, message) = match &b {
            CaseBody::Decide {
                state,
                policy,
                message,
            }
            | CaseBody::Route {
                state,
                policy,
                message,
                ..
            } => (state.clone(), policy.clone(), message.clone()),
            CaseBody::Visible { .. }
            | CaseBody::Accept(_)
            | CaseBody::QueryView { .. }
            | CaseBody::QueryNoninterference { .. }
            | CaseBody::QueryNamed { .. }
            | CaseBody::QuerySubscribe { .. }
            | CaseBody::RelationshipStep { .. }
            | CaseBody::RelationshipTrace { .. }
            | CaseBody::RelationshipAdmission { .. }
            | CaseBody::MailboxTrace { .. }
            | CaseBody::SyncExport { .. }
            | CaseBody::SyncImport { .. }
            | CaseBody::SyncTrace { .. } => return vec![],
        };
        let base = CaseBody::Route {
            host: Host::Relay,
            state,
            policy,
            message,
        };
        let mut out = Vec::new();
        for flip in [false, true] {
            let c = if flip {
                flip_sealed_to(base.clone())
            } else {
                base.clone()
            };
            for host in [Host::Relay, Host::Core] {
                let mut d = c.clone();
                if let CaseBody::Route {
                    host: h,
                    state,
                    policy,
                    message,
                } = &mut d
                {
                    *h = host;
                    let o = cz_authz::route(host, state, policy, message);
                    let owner = message.sealed_to == Custody::Owner
                        || custody_of(state, message) == Some(Custody::Owner);
                    if host == Host::Relay && owner {
                        assert!(
                            matches!(
                                o,
                                Outcome::ReceiptOnly
                                    | Outcome::Refused {
                                        stage: Stage::Envelope,
                                        ..
                                    }
                            ),
                            "relay projected an owner-custody message: {o:?}"
                        );
                    }
                    if host == Host::Core {
                        assert_eq!(o, lift_decision(cz_authz::decide(state, policy, message)));
                    }
                }
                out.push(d);
            }
        }
        out
    });
}

/// `envelope_observable`: under a well-formed policy, messages with the same sender have the
/// same envelope outcome.
// @tg: verifies:: [[openspec:authorization-model#Envelope rules see only the envelope#Differential envelope observability]]
#[test]
fn envelope_observability() {
    run(focused(), &|mut b| {
        let CaseBody::Decide { policy, .. } = &mut b else {
            return vec![];
        };
        policy
            .retain(|r| r.stage != Stage::Envelope || cz_authz::cond::envelope_observable(&r.deny));
        let salt = match &b {
            CaseBody::Decide { message, .. } => (message.at % 7) as u8,
            _ => 0,
        };
        let pair = same_sender(b.clone(), salt);
        if let (
            CaseBody::Decide {
                state,
                policy,
                message: m1,
            },
            CaseBody::Decide { message: m2, .. },
        ) = (&b, &pair)
        {
            assert!(cz_authz::cond::policy_wf(policy));
            assert_eq!(
                envelope_outcome(state, policy, m1),
                envelope_outcome(state, policy, m2)
            );
        }
        vec![b, pair]
    });
}
