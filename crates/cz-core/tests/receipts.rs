//! Receipts match the decision (task 5.8): every recorded M0 `decide` case is replayed as real
//! signed messages through `ingest` under its policy held by `PolicyInputs` (as a compiled policy,
//! with the case's `maxDepth` as the policy's delegation setting). The outcome must equal the Lean
//! oracle's, and every refusal must have written a receipt naming the same stage and rule.
//! The replay machinery is that of `cz-ingest/tests/replay.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../cz-ingest/tests/common/mod.rs"]
mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::*;
use cz_core::PolicyInputs;
use cz_ingest::{
    DidSource, ImportOutcome, IngestOutcome, InputsBuilder, OwnerSignature, SignedMessage,
    StaticInputs, TypeRules, import_did, import_request, ingest, inspect, signed_form,
};
use cz_model::{Action, CaseBody, CaseResult, Decision, decode_case};
use cz_policy::CompiledPolicy;
use cz_store::{NodeTime, OpenMode, OwnerStore, StoreHost};
use cz_store_native::NativeHost;
use serde_json::{Value, json};

/// Corpus VIDs as parties: one composite key per name, assigned in order of first sight.
#[derive(Default)]
struct Vids {
    parties: BTreeMap<String, Party>,
    next: u8,
}

impl Vids {
    fn get(&mut self, name: &str) -> &Party {
        if !self.parties.contains_key(name) {
            let seed = 110u8.wrapping_add(self.next);
            self.next += 1;
            self.parties.insert(name.to_string(), party(seed));
        }
        &self.parties[name]
    }

    fn did(&mut self, name: &str) -> String {
        self.get(name).did.clone()
    }
}

/// Renames every VID of a case (owner, issuers, grantees, authors, recipients, senders,
/// relationships, `senderIn`/`authorIn`/`recipientIn` lists and fact subjects) to its DID.
fn rename(v: &mut Value, vids: &mut Vids) {
    match v {
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                match (k.as_str(), &mut *x) {
                    (
                        "owner" | "issuer" | "grantee" | "author" | "recipient" | "sender",
                        Value::String(s),
                    ) => {
                        *s = vids.did(s);
                    }
                    ("relationships" | "vs", Value::Array(a)) => {
                        for e in a.iter_mut() {
                            if let Value::String(s) = e {
                                *s = vids.did(s);
                            }
                        }
                    }
                    ("facts", Value::Array(a)) => {
                        for f in a.iter_mut() {
                            if let Some(Value::String(s)) = f.get_mut(1) {
                                *s = vids.did(s);
                            }
                        }
                    }
                    _ => rename(x, vids),
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| rename(x, vids)),
        _ => {}
    }
}

fn action_name(a: Action) -> String {
    serde_json::to_value(a)
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
}

/// A wire message for the model message's fields.
fn wire(m: &cz_model::Message, parent: Option<String>) -> Value {
    let mut w = json!({
        "op": action_name(m.action),
        "author": m.author,
        "protocol": {"uri": format!("urn:example:protocol:{}", m.protocol), "hash": m.protocol},
        "path": m.path,
        "dateCreated": "2027-01-15T08:00:00Z",
    });
    if let Some(r) = &m.recipient {
        w["recipient"] = json!(r);
    }
    if let Some(p) = parent {
        w["parent"] = json!(p);
    }
    if let Some(g) = &m.grant {
        w["grant"] = json!(g);
    }
    w
}

/// A fresh store for `owner` with every party's DID imported.
struct Replay {
    _dir: tempfile::TempDir,
    store: OwnerStore,
}

fn store_for(vids: &mut Vids, owner: &str) -> Replay {
    let dir = tempfile::tempdir().unwrap();
    let host: Arc<dyn StoreHost> = Arc::new(NativeHost::new(dir.path().join("stores")));
    let owner_did = vids.did(owner);
    let store = OwnerStore::open(host, &owner_did, OpenMode::Create).unwrap();
    let names: Vec<String> = std::iter::once(owner.to_string())
        .chain(vids.parties.keys().filter(|k| k.as_str() != owner).cloned())
        .collect();
    for name in names {
        let did = vids.did(&name);
        let source = DidSource::Peer(&did);
        let sig = vids
            .get(owner)
            .key
            .sign(&import_request(&source), &mut rng(1))
            .unwrap();
        let out = import_did(
            &store,
            &OwnerSignature {
                signer: &owner_did,
                signature: &sig,
            },
            &source,
            NodeTime(0),
        )
        .unwrap();
        assert!(matches!(out, ImportOutcome::Imported { .. }), "{out:?}");
    }
    Replay { _dir: dir, store }
}

/// The stage and rule a stored receipt names.
type ReceiptNames = (Option<String>, Option<String>);

/// Replays one decide case under its policy, compiled and held by `PolicyInputs`, and returns the
/// outcome in the oracle's terms with the stage and rule of the receipt a refusal wrote.
fn replay_decide(
    vids: &mut Vids,
    state: &cz_model::State,
    policy: &cz_model::Policy,
    m: &cz_model::Message,
) -> (CaseResult, Option<ReceiptNames>) {
    let r = store_for(vids, &state.owner_name());
    // Seed the state's records through ingest, parents first as listed.
    let mut ids: BTreeMap<String, String> = BTreeMap::new();
    let mut seed = InputsBuilder::new();
    let mut seen = Vec::new();
    for rec in &state.records {
        if !seen.contains(&(rec.protocol.clone(), rec.path.clone())) {
            seen.push((rec.protocol.clone(), rec.path.clone()));
            let path: Vec<&str> = rec.path.iter().map(String::as_str).collect();
            seed = seed.type_(
                &rec.protocol,
                &path,
                anyone(&[Action::Create]),
                TypeRules::default(),
            );
        }
    }
    for p in vids.parties.values() {
        seed = seed.relationship(&p.did);
    }
    let seed = seed.build().unwrap();
    for rec in &state.records {
        let author = vids.parties.values().find(|p| p.did == rec.author).unwrap();
        let mm = cz_model::Message {
            author: rec.author.clone(),
            sender: rec.author.clone(),
            sealed_to: cz_model::Custody::Node,
            protocol: rec.protocol.clone(),
            path: rec.path.clone(),
            action: Action::Create,
            recipient: rec.recipient.clone(),
            parent: None,
            grant: None,
            at: rec.added_at,
            author_sig_ok: true,
        };
        let parent = rec
            .parent
            .as_ref()
            .map(|p| ids.get(p).cloned().unwrap_or_else(|| p.clone()));
        let w = wire(&mm, parent);
        let s = signed(author, &w, None);
        let out = ingest(
            &r.store,
            s,
            &seed,
            NodeTime(i64::try_from(rec.added_at).unwrap()),
        )
        .unwrap();
        ids.insert(rec.id.clone(), admitted(&out).to_string());
    }
    // The message itself, under the case's policy and depth as a compiled policy.
    let inner: StaticInputs = InputsBuilder::from_state(state, policy).build().unwrap();
    let mut compiled = CompiledPolicy::from_model(policy.clone());
    compiled.settings.max_depth = state.max_depth;
    let inputs = PolicyInputs::new(&inner, compiled);
    let author = vids.parties.values().find(|p| p.did == m.author).unwrap();
    let parent = m
        .parent
        .as_ref()
        .map(|p| ids.get(p).cloned().unwrap_or_else(|| p.clone()));
    let w = wire(m, parent);
    let sig = if m.author_sig_ok {
        sign_with(&author.key, &w, 7)
    } else {
        sign_with(&composite(250), &w, 7)
    };
    let s = SignedMessage::from_envelope(signed_form(&w, &sig, None), &m.sender, m.sealed_to);
    let out = ingest(&r.store, s, &inputs, NodeTime(i64::try_from(m.at).unwrap())).unwrap();
    let wf = cz_authz::cond::policy_wf(policy);
    match out {
        IngestOutcome::Admitted { witness, .. } => (
            CaseResult::Decision {
                decision: Decision::Admit { w: witness },
                wf,
            },
            None,
        ),
        IngestOutcome::Refused {
            stage,
            rule,
            receipt,
            ..
        } => {
            let stored = inspect::receipt(&r.store, &receipt).unwrap().unwrap();
            (
                CaseResult::Decision {
                    decision: Decision::Refuse { stage, rule },
                    wf,
                },
                Some((stored.stage, stored.rule)),
            )
        }
        other => panic!("unexpected {other:?}"),
    }
}

trait OwnerName {
    fn owner_name(&self) -> String;
}

impl OwnerName for cz_model::State {
    /// The corpus name of the owner, recovered from the renamed state by the replay's caller.
    fn owner_name(&self) -> String {
        OWNER_NAME.with(|n| n.borrow().clone())
    }
}

thread_local! {
    static OWNER_NAME: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

fn stage_name(s: cz_model::Stage) -> String {
    serde_json::to_value(s)
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
}

// @tg: verifies:: [[openspec:policy-records#Every refusal is recorded#Receipt matches the decision]]
#[test]
fn receipts_match_the_decision_lean_oracle() {
    let dir = cz_oracle::oracle_dir();
    let files = cz_oracle::corpus::recorded_files(&dir.join("cases"));
    let lines = cz_oracle::corpus::load_lines(&files).unwrap();
    let cases: Vec<(String, cz_model::Case)> = lines
        .iter()
        .map(|l| (l.clone(), decode_case(l.as_bytes()).unwrap()))
        .filter(|(_, c)| matches!(c.body, CaseBody::Decide { .. }))
        .collect();
    let runner =
        cz_oracle::lean::LeanRunner::locate().expect("set CZ_ORACLE_LEAN to the built Lean oracle");
    let raw: Vec<String> = cases.iter().map(|(l, _)| l.clone()).collect();
    let expected = runner.run(&raw).unwrap();
    assert_eq!(expected.len(), cases.len());
    let mut vids = Vids::default();
    let mut mismatches = Vec::new();
    let mut refusals = 0;
    for ((_, case), lean) in cases.iter().zip(&expected) {
        assert_eq!(lean["id"], json!(case.id));
        let want: CaseResult = serde_json::from_value(lean["result"].clone()).unwrap();
        let CaseBody::Decide {
            state,
            policy,
            message,
        } = &case.body
        else {
            unreachable!()
        };
        let owner = state.owner.clone();
        let mut v = json!({"state": state, "policy": policy, "message": message});
        rename(&mut v, &mut vids);
        let state: cz_model::State = serde_json::from_value(v["state"].clone()).unwrap();
        let policy: cz_model::Policy = serde_json::from_value(v["policy"].clone()).unwrap();
        let message: cz_model::Message = serde_json::from_value(v["message"].clone()).unwrap();
        OWNER_NAME.with(|n| *n.borrow_mut() = owner);
        let (got, receipt) = replay_decide(&mut vids, &state, &policy, &message);
        if got != want {
            mismatches.push(format!(
                "{}\n  oracle: {want:?}\n  ingest: {got:?}",
                case.id
            ));
        }
        if let CaseResult::Decision {
            decision: Decision::Refuse { stage, rule },
            ..
        } = &want
        {
            refusals += 1;
            let want_receipt = (Some(stage_name(*stage)), Some(rule.clone()));
            if receipt.as_ref() != Some(&want_receipt) {
                mismatches.push(format!(
                    "{}: receipt {receipt:?}, decision {want_receipt:?}",
                    case.id
                ));
            }
        }
    }
    assert!(cases.len() >= 60, "{} decide cases", cases.len());
    assert!(refusals >= 20, "{refusals} refusals");
    assert!(
        mismatches.is_empty(),
        "{} of {} cases differ:\n{}",
        mismatches.len(),
        cases.len(),
        mismatches.join("\n")
    );
}
