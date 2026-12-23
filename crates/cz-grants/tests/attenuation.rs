//! Task 4.4: `check_write` with the policy's `maxDepth` and the named refusal rules. Evidence: a
//! proptest (`check_write` accepts ⇒ `ChainValid`'s link checks accept at a node time inside every
//! window), the oracle corpus chains, and mutators refused with their rule.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_authz::chain::{links_ok, resolve};
use cz_authz::scope::in_window;
use cz_grants::{GrantRefusal, check_write};
use cz_model::{Action, Case, CaseBody, Cond, Filter, Grant, GrantKind, Scope, State, Window};
use proptest::prelude::*;

fn root_scope() -> Scope {
    Scope {
        protocol: "P1".into(),
        path: vec!["notes".into()],
        actions: vec![Action::Read, Action::Create],
        window: Window {
            start: 10,
            stop: Some(100),
        },
        depth: 3,
        history: true,
        condition: Cond::Always,
        filter: Filter::Any,
    }
}

fn g(id: &str, issuer: &str, grantee: &str, parent: Option<&str>, scope: Scope) -> Grant {
    Grant {
        id: id.into(),
        kind: GrantKind::Delegation,
        issuer: issuer.into(),
        grantee: grantee.into(),
        scope,
        parent: parent.map(str::to_string),
        proof_ok: true,
    }
}

fn state(grants: Vec<Grant>, max_depth: u64) -> State {
    State {
        owner: "alice".into(),
        protocols: Vec::new(),
        grants,
        revoked: Vec::new(),
        records: Vec::new(),
        relationships: Vec::new(),
        facts: Vec::new(),
        max_depth,
    }
}

fn child_scope() -> Scope {
    let mut s = root_scope();
    s.path = vec!["notes".into(), "comment".into()];
    s.actions = vec![Action::Read];
    s.window = Window {
        start: 20,
        stop: Some(90),
    };
    s.depth = 1;
    s.history = false;
    s
}

fn refusal_of(child: Grant) -> Result<(), GrantRefusal> {
    let root = g("g1", "alice", "bob", None, root_scope());
    check_write(&state(vec![root], 3), &child, 3)
}

// @tg: verifies:: [[openspec:grant-lifecycle#Attenuation is checked when a grant is written#Widened actions]]
#[test]
fn attenuation_widened_actions() {
    let env = Env::new();
    let o = owner();
    let a = agent_a();
    let b = agent_b();
    let g1 = grant(&o, &a.did, scope(&["notes"], &[Action::Read], 1), None);
    admitted(&env.send(grant_msg(&o, &g1, None), &base(), T0));
    let g2 = grant(
        &a,
        &b.did,
        scope(&["notes"], &[Action::Read, Action::Delete], 0),
        Some(&id_of(&g1)),
    );
    let out = env.send(grant_msg(&a, &g2, None), &base(), T0);
    match out {
        cz_ingest::IngestOutcome::Refused {
            stage, rule, error, ..
        } => {
            assert_eq!(stage, cz_model::Stage::Admission);
            assert_eq!(rule, "grant-not-attenuated");
            assert_eq!(error.as_deref(), Some("actions"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(cz_ingest::stored_grants(&env.store).unwrap().len(), 1);
}

// @tg: verifies:: [[openspec:grant-lifecycle#Attenuation is checked when a grant is written#Dropped condition]]
#[test]
fn attenuation_dropped_condition() {
    let env = Env::new();
    let o = owner();
    let a = agent_a();
    let b = agent_b();
    let mut s1 = scope(&["notes"], &[Action::Read], 1);
    s1.conditions = Some(sender_in_and_kyc(&a.did));
    let g1 = grant(&o, &a.did, s1, None);
    admitted(&env.send(grant_msg(&o, &g1, None), &base(), T0));
    let mut s2 = scope(&["notes"], &[Action::Read], 0);
    s2.conditions = Some(Cond::SenderIn {
        vs: vec![a.did.clone()],
    });
    let g2 = grant(&a, &b.did, s2, Some(&id_of(&g1)));
    let out = env.send(grant_msg(&a, &g2, None), &base(), T0);
    assert_eq!(
        refused(&out),
        ("grant-not-attenuated".into(), Some("conditions".into()))
    );
    // Keeping the whole condition is within.
    let mut s3 = scope(&["notes"], &[Action::Read], 0);
    s3.conditions = Some(sender_in_and_kyc(&a.did));
    let g3 = grant(&a, &b.did, s3, Some(&id_of(&g1)));
    admitted(&env.send(grant_msg(&a, &g3, None), &base(), T0));
}

// @tg: verifies:: [[openspec:grant-lifecycle#Attenuation is checked when a grant is written#Depth over the policy limit]]
#[test]
fn attenuation_depth_over_the_policy_limit() {
    let env = Env::new();
    let o = owner();
    let (a, b, c, d) = (agent_a(), agent_b(), agent_c(), stranger());
    let b0 = base();
    let send = |m| {
        let inputs = env.inputs(&b0).with_max_depth(2);
        env.ingest_at(m, &inputs, T0)
    };
    let g1 = grant(&o, &a.did, scope(&["notes"], &[Action::Read], 3), None);
    admitted(&send(grant_msg(&o, &g1, None)));
    let g2 = grant(
        &a,
        &b.did,
        scope(&["notes"], &[Action::Read], 2),
        Some(&id_of(&g1)),
    );
    admitted(&send(grant_msg(&a, &g2, None)));
    let g3 = grant(
        &b,
        &c.did,
        scope(&["notes"], &[Action::Read], 1),
        Some(&id_of(&g2)),
    );
    admitted(&send(grant_msg(&b, &g3, None)));
    // The third-level sub-grant: a chain of four grants, over maxDepth 2.
    let g4 = grant(
        &c,
        &d.did,
        scope(&["notes"], &[Action::Read], 0),
        Some(&id_of(&g3)),
    );
    let out = send(grant_msg(&c, &g4, None));
    assert_eq!(refused_rule(&out), "grant-depth-exceeded");
    // Under the default maxDepth 3 it is admitted.
    admitted(&env.send(grant_msg(&c, &g4, None), &b0, T0));
}

#[test]
fn attenuation_mutators_are_refused_with_their_rule() {
    let ok = g("g2", "bob", "carol", Some("g1"), child_scope());
    assert_eq!(refusal_of(ok.clone()), Ok(()));
    let field = |f: &dyn Fn(&mut Grant)| {
        let mut c = ok.clone();
        f(&mut c);
        match refusal_of(c) {
            Err(GrantRefusal::NotAttenuated { field }) => field,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(field(&|c| c.scope.protocol = "P2".into()), "protocol");
    assert_eq!(
        field(&|c| c.scope.path = vec!["other".into()]),
        "protocolPath"
    );
    assert_eq!(field(&|c| c.scope.actions.push(Action::Delete)), "actions");
    assert_eq!(field(&|c| c.scope.window.start = 5), "validFrom");
    assert_eq!(field(&|c| c.scope.window.stop = None), "validUntil");
    assert_eq!(field(&|c| c.scope.depth = 3), "mayDelegate");
    let mut root_nohist = root_scope();
    root_nohist.history = false;
    let mut c = ok.clone();
    c.scope.history = true;
    assert_eq!(
        check_write(
            &state(vec![g("g1", "alice", "bob", None, root_nohist)], 3),
            &c,
            3
        ),
        Err(GrantRefusal::NotAttenuated { field: "history" })
    );
    let mut root_cond = root_scope();
    root_cond.condition = sender_in_and_kyc("bob");
    root_cond.filter = Filter::AuthorIn {
        vs: vec!["alice".into()],
    };
    let mut c = ok.clone();
    c.scope.condition = sender_in_and_kyc("bob");
    let s = state(vec![g("g1", "alice", "bob", None, root_cond)], 3);
    assert_eq!(
        check_write(&s, &c, 3),
        Err(GrantRefusal::NotAttenuated { field: "filter" })
    );
    c.scope.condition = Cond::Always;
    assert_eq!(
        check_write(&s, &c, 3),
        Err(GrantRefusal::NotAttenuated {
            field: "conditions"
        })
    );
    // Issuer is not the parent's grantee; unknown parent; root not by the owner.
    let mut c = ok.clone();
    c.issuer = "mallory".into();
    assert_eq!(refusal_of(c), Err(GrantRefusal::IssuerMismatch));
    let mut c = ok.clone();
    c.parent = Some("nope".into());
    assert_eq!(
        refusal_of(c),
        Err(GrantRefusal::NotAttenuated { field: "parent" })
    );
    let root = g("r", "mallory", "bob", None, root_scope());
    assert_eq!(
        check_write(&state(Vec::new(), 3), &root, 3),
        Err(GrantRefusal::IssuerMismatch)
    );
}

/// A node time inside every window of the chain, if any.
fn inside_all(chain: &[&Grant]) -> Option<u64> {
    let t = chain.iter().map(|g| g.scope.window.start).max()?;
    chain
        .iter()
        .all(|g| in_window(&g.scope.window, t))
        .then_some(t)
}

// @tg: verifies:: [[openspec:grant-lifecycle#Attenuation is checked when a grant is written#Same checks as the model]]
#[test]
fn attenuation_same_checks_as_the_model_lean_oracle() {
    let dir = cz_oracle::oracle_dir();
    let files = cz_oracle::corpus::recorded_files(&dir.join("cases"));
    let lines = cz_oracle::corpus::load_lines(&files).unwrap();
    let mut accepted = 0usize;
    let mut refused_n = 0usize;
    let mut bodies = Vec::new();
    for line in &lines {
        let Ok(case) = serde_json::from_str::<Case>(line) else {
            continue;
        };
        let CaseBody::Decide { state: s, .. } = &case.body else {
            continue;
        };
        for leaf in &s.grants {
            if leaf.kind != GrantKind::Delegation {
                continue;
            }
            match check_write(s, leaf, s.max_depth) {
                Ok(()) => {
                    let chain = resolve(s, &leaf.id).expect("an accepted chain resolves");
                    // ChainValid also needs verified proofs and no revocation: decide's part.
                    if chain
                        .iter()
                        .any(|g| !g.proof_ok || s.revoked.iter().any(|(r, _)| *r == g.id))
                    {
                        continue;
                    }
                    let Some(t) = inside_all(&chain) else {
                        continue;
                    };
                    assert!(
                        links_ok(s, t, &chain),
                        "{}: check_write accepts {} but linksOk refuses at {t}",
                        case.id,
                        leaf.id
                    );
                    let mut m =
                        model_message(&leaf.grantee, leaf.scope.actions[0], &[], Some(&leaf.id), t);
                    m.protocol = leaf.scope.protocol.clone();
                    m.path = leaf.scope.path.clone();
                    bodies.push(CaseBody::Decide {
                        state: s.clone(),
                        policy: Vec::new(),
                        message: m,
                    });
                    accepted += 1;
                }
                Err(_) => refused_n += 1,
            }
        }
    }
    assert!(
        accepted > 20 && refused_n > 5,
        "{accepted} accepted, {refused_n} refused"
    );
    // And Rust agrees with Lean on a decide at that node time.
    oracle_agrees(&bodies);
}

fn arb_scope_under(parent: Scope) -> impl Strategy<Value = Scope> {
    (
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        0u64..120,
        proptest::option::of(0u64..130),
        0u64..5,
        any::<bool>(),
        0u8..4,
    )
        .prop_map(
            move |(longer, drop_create, add_delete, start, stop, depth, history, cond)| {
                let mut s = parent.clone();
                if longer {
                    s.path.push("comment".into());
                } else if s.path.len() > 1 {
                    s.path.pop();
                }
                if drop_create {
                    s.actions.retain(|a| *a != Action::Create);
                }
                if add_delete {
                    s.actions.push(Action::Delete);
                }
                s.window = Window { start, stop };
                s.depth = depth;
                s.history = history;
                s.condition = match cond {
                    0 => Cond::Always,
                    1 => parent.condition.clone(),
                    2 => Cond::SenderIn {
                        vs: vec!["carol".into()],
                    },
                    _ => Cond::And {
                        a: Box::new(parent.condition.clone()),
                        b: Box::new(Cond::SenderIn {
                            vs: vec!["carol".into()],
                        }),
                    },
                };
                s
            },
        )
}

fn arb_chain() -> impl Strategy<Value = (Vec<Grant>, u64, bool)> {
    (1usize..6, 0u64..4, any::<bool>(), any::<u64>()).prop_flat_map(
        |(len, max_depth, bad_issuer, _)| {
            let root = g("g0", "alice", "v0", None, root_scope());
            let mut strat: BoxedStrategy<Vec<Grant>> = Just(vec![root]).boxed();
            for i in 1..len {
                strat = strat
                    .prop_flat_map(move |chain: Vec<Grant>| {
                        let parent = chain.last().unwrap().clone();
                        arb_scope_under(parent.scope.clone()).prop_map(move |s| {
                            let mut c = chain.clone();
                            c.push(g(
                                &format!("g{i}"),
                                &format!("v{}", i - 1),
                                &format!("v{i}"),
                                Some(&format!("g{}", i - 1)),
                                s,
                            ));
                            c
                        })
                    })
                    .boxed();
            }
            strat.prop_map(move |c| (c, max_depth, bad_issuer))
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    /// `check_write` accepts ⇒ the chain resolves and `linksOk` accepts at a node time inside
    /// every window.
    #[test]
    fn attenuation_check_write_implies_chain_valid((mut chain, max_depth, bad_issuer) in arb_chain()) {
        if bad_issuer && chain.len() > 1 {
            let last = chain.len() - 1;
            chain[last].issuer = "mallory".into();
        }
        let leaf = chain.last().unwrap().clone();
        let s = state(chain, max_depth);
        if check_write(&s, &leaf, max_depth).is_ok() {
            let c = resolve(&s, &leaf.id).expect("resolves");
            if let Some(t) = inside_all(&c) {
                prop_assert!(links_ok(&s, t, &c));
            }
        }
    }
}
