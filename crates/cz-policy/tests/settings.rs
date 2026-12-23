//! Relationship and delegation settings (task 5.11, design D24): compiled `mode`, `nodeMayAccept`,
//! `cooldown` and `maxDepth`, the empty policy's defaults, and the depth bound a policy sets.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_model::{
    Action, Cond, Custody, Decision, Filter, Grant, GrantKind, Message, Protocol, Scope, State,
    TypeRule, Window,
};
use cz_policy::{Catalogue, CompiledPolicy, Mode, PolicyDocument, Settings, compile};
use serde_json::json;

// @tg: verifies:: [[openspec:policy-records#Policy sets relationship and delegation settings#Defaults of the empty policy]]
#[test]
fn settings_defaults_of_the_empty_policy() {
    let want = Settings {
        mode: Mode::OwnerApproved,
        node_may_accept: false,
        cooldown: 86_400_000,
        max_depth: 3,
    };
    assert_eq!(CompiledPolicy::empty().settings, want);
    assert_eq!(Settings::default(), want);
    let p = compile(&PolicyDocument::empty(), &Catalogue::builtin()).unwrap();
    assert_eq!(p.settings, want);
    assert!(p.policy.is_empty());
}

#[test]
fn settings_compiled_from_the_document() {
    let d = PolicyDocument::from_value(&json!({
        "@context": "urn:credenza:context:policy:v1",
        "type": "PolicyDocument",
        "relationships": {"mode": "auto", "nodeMayAccept": true, "cooldown": 60000},
        "delegation": {"maxDepth": 5},
    }))
    .unwrap();
    let p = compile(&d, &Catalogue::builtin()).unwrap();
    assert_eq!(
        p.settings,
        Settings {
            mode: Mode::Auto,
            node_may_accept: true,
            cooldown: 60_000,
            max_depth: 5
        }
    );
    let d = PolicyDocument::from_value(&json!({
        "@context": "urn:credenza:context:policy:v1",
        "type": "PolicyDocument",
        "relationships": {"mode": {"vpGated": "no-presented-vc"}},
    }))
    .unwrap();
    let p = compile(&d, &Catalogue::builtin()).unwrap();
    assert_eq!(
        p.settings.mode,
        Mode::VpGated {
            predicate: "no-presented-vc".into()
        }
    );
    assert_eq!(p.settings.max_depth, 3);
    let bad = PolicyDocument::from_value(&json!({
        "@context": "urn:credenza:context:policy:v1",
        "type": "PolicyDocument",
        "relationships": {"mode": "whenever"},
    }))
    .unwrap();
    assert!(compile(&bad, &Catalogue::builtin()).is_err());
}

fn grant(id: &str, issuer: &str, grantee: &str, parent: Option<&str>, depth: u64) -> Grant {
    Grant {
        id: id.into(),
        kind: GrantKind::Delegation,
        issuer: issuer.into(),
        grantee: grantee.into(),
        scope: Scope {
            protocol: "P".into(),
            path: vec!["post".into()],
            actions: vec![Action::Create],
            window: Window {
                start: 0,
                stop: None,
            },
            depth,
            history: false,
            condition: Cond::Always,
            filter: Filter::Any,
        },
        parent: parent.map(str::to_string),
        proof_ok: true,
    }
}

/// A chain of depth 3 (three parent links): owner → a → b → c → d, `d` writes.
fn deep_chain_case(max_depth: u64) -> (State, Message) {
    let state = State {
        owner: "owner".into(),
        protocols: vec![Protocol {
            hash: "P".into(),
            rules: vec![TypeRule {
                path: vec!["post".into()],
                custody: Custody::Node,
                actions: vec![],
            }],
        }],
        grants: vec![
            grant("g1", "owner", "a", None, 3),
            grant("g2", "a", "b", Some("g1"), 2),
            grant("g3", "b", "c", Some("g2"), 1),
            grant("g4", "c", "d", Some("g3"), 0),
        ],
        revoked: vec![],
        records: vec![],
        relationships: vec!["d".into()],
        facts: vec![],
        max_depth,
    };
    let m = Message {
        author: "d".into(),
        sender: "d".into(),
        sealed_to: Custody::Node,
        protocol: "P".into(),
        path: vec!["post".into()],
        action: Action::Create,
        recipient: None,
        parent: None,
        grant: Some("g4".into()),
        at: 10,
        author_sig_ok: true,
    };
    (state, m)
}

// @tg: verifies:: [[openspec:policy-records#Policy sets relationship and delegation settings#Chain deeper than the policy allows]]
#[test]
fn settings_chain_deeper_than_the_policy_allows() {
    let two = PolicyDocument::from_value(&json!({
        "@context": "urn:credenza:context:policy:v1",
        "type": "PolicyDocument",
        "delegation": {"maxDepth": 2},
    }))
    .unwrap();
    let p = compile(&two, &Catalogue::builtin()).unwrap();
    assert_eq!(p.settings.max_depth, 2);
    let (state, m) = deep_chain_case(p.settings.max_depth);
    assert_eq!(
        cz_authz::decide(&state, &p.policy, &m),
        Decision::Refuse {
            stage: cz_model::Stage::Admission,
            rule: "no-authority".into()
        }
    );
    // Under the default depth 3 the same chain is valid.
    let (state, m) = deep_chain_case(CompiledPolicy::empty().settings.max_depth);
    assert!(matches!(
        cz_authz::decide(&state, &vec![], &m),
        Decision::Admit { .. }
    ));
    let _ = doc(json!([]));
}
