//! The M0 corpora through `ingest` (task 6.1): every recorded `decide`, `route` and `accept` case
//! of `lean/oracle/cases` is replayed as real signed messages into a real owner store, and each
//! outcome must equal the Lean oracle's result. Accepted differences live in
//! `lean/oracle/deviations.toml`; there are none.
//!
//! - `decide` / `route`: every corpus VID becomes a `did:peer:2` with its own composite key, all
//!   imported by the owner; the state's records are seeded through `ingest` (receivedAt = their
//!   `addedAt`, ids mapped to the CIDs ingest gives them); the message is signed by its author
//!   (by a foreign key when `authorSigOk` is false), delivered with the case's sender and custody
//!   at node time `at`. Admit ⇔ `Admitted` with the same witness, refusal ⇔ `Refused` with the
//!   same stage and rule, `receiptOnly` ⇔ `ReceiptOnly`.
//! - `accept` composite: the owner's message with the halves the case marks false corrupted;
//!   accepted ⇔ admitted, otherwise `author-signature`.
//! - `accept` inbound: a credential carrying one real proof per case proof (classical =
//!   `eddsa-rdfc-2022`, post-quantum = `mldsa65-rdfc-2024`, `failed` = a corrupted proof value,
//!   `unsupported` = a `bbs-2023` proof) under the case's required strength;
//!   `ok(s)` ⇔ admitted with `proofStrength s`, each failure ⇔ its refusal rule.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::*;
use cz_ingest::{
    DidSource, ImportOutcome, IngestOutcome, InputsBuilder, OwnerSignature, SignedMessage,
    StaticInputs, TypeRules, import_did, import_request, ingest, signed_form,
};
use cz_model::{
    AcceptCase, Action, Case, CaseBody, CaseResult, Check, Decision, Failure, Host, InboundResult,
    Outcome, PqClass, Stage, Strength, Witness, decode_case,
};
use cz_store::{Cid, NodeTime, OpenMode, OwnerStore, StoreHost};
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

/// Replays one decide or route case and returns the ingest outcome in the oracle's terms.
fn replay_decide(
    vids: &mut Vids,
    host: Host,
    state: &cz_model::State,
    policy: &cz_model::Policy,
    m: &cz_model::Message,
) -> CaseResult {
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
    // The message itself.
    let inputs: StaticInputs = InputsBuilder::from_state(state, policy)
        .host(host)
        .build()
        .unwrap();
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
    let witness_of = |w: &Witness| w.clone();
    match (host, out) {
        (Host::Core, IngestOutcome::Admitted { witness, .. }) => CaseResult::Decision {
            decision: Decision::Admit {
                w: witness_of(&witness),
            },
            wf: cz_authz::cond::policy_wf(policy),
        },
        (Host::Core, IngestOutcome::Refused { stage, rule, .. }) => CaseResult::Decision {
            decision: Decision::Refuse { stage, rule },
            wf: cz_authz::cond::policy_wf(policy),
        },
        (Host::Relay, IngestOutcome::Admitted { witness, .. }) => CaseResult::Outcome {
            outcome: Outcome::Projected { w: witness },
        },
        (Host::Relay, IngestOutcome::Refused { stage, rule, .. }) => CaseResult::Outcome {
            outcome: Outcome::Refused { stage, rule },
        },
        (Host::Relay, IngestOutcome::ReceiptOnly { .. }) => CaseResult::Outcome {
            outcome: Outcome::ReceiptOnly,
        },
        (h, other) => panic!("{h:?}: unexpected {other:?}"),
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

/// Replays a composite-acceptance case through the owner's own message.
fn replay_composite(c: cz_model::CompositeCheck) -> CaseResult {
    let env = Env::new();
    let o = &env.owner;
    let m = msg(&o.did, "create", &["thread"]);
    let mut sig = sign_with(&o.key, &m, 1);
    if !c.ed25519 {
        sig = corrupt_half(&sig, false);
    }
    if !c.ml_dsa_65 {
        sig = corrupt_half(&sig, true);
    }
    let out = env.ingest(
        SignedMessage::local(signed_form(&m, &sig, None)),
        &open_inputs(),
    );
    let accepted = match out {
        IngestOutcome::Admitted { .. } => true,
        IngestOutcome::Refused { ref rule, .. } if rule == "author-signature" => false,
        other => panic!("{other:?}"),
    };
    CaseResult::Accepted { accepted }
}

/// A real proof for one model proof.
fn real_proof(vc: &Value, p: &cz_model::Proof) -> Value {
    let mut proof = match (p.cls, p.check) {
        (_, Check::Unsupported) => return unsupported_proof(40),
        (PqClass::Classical, _) => eddsa_proof(vc, 40),
        (PqClass::PostQuantum, _) => mldsa_proof(vc, 40),
    };
    if p.check == Check::Failed {
        let v = proof["proofValue"].as_str().unwrap().to_string();
        let raw = bs58::decode(&v[1..]).into_vec().unwrap();
        let mut bad = raw.clone();
        bad[3] ^= 1;
        proof["proofValue"] = json!(format!("z{}", bs58::encode(bad).into_string()));
    }
    proof
}

/// Replays an inbound-acceptance case as a credential through ingest.
fn replay_inbound(required: Strength, proofs: &[cz_model::Proof]) -> CaseResult {
    let env = Env::new();
    let mk = cz_identity::composite_multikey(&composite(40).public_key());
    let vc = credential(&format!("did:key:{mk}"), None);
    let with = with_proofs(&vc, proofs.iter().map(|p| real_proof(&vc, p)).collect());
    let inputs = open_builder()
        .rules(P1, &["doc"], open_rules().required_strength(required))
        .build()
        .unwrap();
    let out = env.ingest(vc_msg(&env.owner, &["doc"], &with), &inputs);
    let inbound = match out {
        IngestOutcome::Admitted { record, .. } => {
            let r = cz_ingest::inspect::record(&env.store, &record)
                .unwrap()
                .unwrap();
            let s: Strength = serde_json::from_value(json!(r.proof_strength.unwrap())).unwrap();
            InboundResult::Ok(s)
        }
        IngestOutcome::Refused { rule, .. } => InboundResult::Error(match rule.as_str() {
            "credential-proof-failed" => Failure::SignatureInvalid,
            "credential-unverified" => Failure::NoVerifiedProof,
            "proof-too-weak" => Failure::ProofTooWeak,
            other => panic!("unexpected rule {other}"),
        }),
        other => panic!("{other:?}"),
    };
    CaseResult::Inbound { inbound }
}

#[test]
fn replay_m0_corpora_through_ingest() {
    let dir = cz_oracle::oracle_dir();
    let files = cz_oracle::corpus::recorded_files(&dir.join("cases"));
    let lines = cz_oracle::corpus::load_lines(&files).unwrap();
    let cases: Vec<(String, Case)> = lines
        .iter()
        .map(|l| (l.clone(), decode_case(l.as_bytes()).unwrap()))
        .filter(|(_, c)| {
            matches!(
                c.body,
                CaseBody::Decide { .. } | CaseBody::Route { .. } | CaseBody::Accept(_)
            )
        })
        .collect();
    let runner =
        cz_oracle::lean::LeanRunner::locate().expect("set CZ_ORACLE_LEAN to the built Lean oracle");
    let raw: Vec<String> = cases.iter().map(|(l, _)| l.clone()).collect();
    let expected = runner.run(&raw).unwrap();
    assert_eq!(expected.len(), cases.len());
    let deviations = cz_oracle::deviations::load(&dir.join("deviations.toml")).unwrap();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut mismatches = Vec::new();
    // One key per corpus name for the whole run.
    let mut vids = Vids::default();
    for ((_, case), lean) in cases.iter().zip(&expected) {
        assert_eq!(lean["id"], json!(case.id));
        let want: CaseResult = serde_json::from_value(lean["result"].clone())
            .unwrap_or_else(|e| panic!("{}: oracle result {lean}: {e}", case.id));
        let got = match &case.body {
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
            } => {
                let host = match &case.body {
                    CaseBody::Route { host, .. } => *host,
                    _ => Host::Core,
                };
                let owner = state.owner.clone();
                let mut v = json!({"state": state, "policy": policy, "message": message});
                rename(&mut v, &mut vids);
                let state: cz_model::State = serde_json::from_value(v["state"].clone()).unwrap();
                let policy: cz_model::Policy = serde_json::from_value(v["policy"].clone()).unwrap();
                let message: cz_model::Message =
                    serde_json::from_value(v["message"].clone()).unwrap();
                OWNER_NAME.with(|n| *n.borrow_mut() = owner);
                *counts
                    .entry(if host == Host::Core {
                        "decide"
                    } else {
                        "route"
                    })
                    .or_default() += 1;
                replay_decide(&mut vids, host, &state, &policy, &message)
            }
            CaseBody::Accept(AcceptCase::Composite { composite }) => {
                *counts.entry("accept-composite").or_default() += 1;
                replay_composite(*composite)
            }
            CaseBody::Accept(AcceptCase::Inbound { required, proofs }) => {
                *counts.entry("accept-inbound").or_default() += 1;
                replay_inbound(*required, proofs)
            }
            _ => unreachable!(),
        };
        if got != want && !deviations.iter().any(|d| d.case == case.id) {
            mismatches.push(format!(
                "{}\n  oracle: {want:?}\n  ingest: {got:?}",
                case.id
            ));
        }
    }
    eprintln!("replayed: {counts:?}");
    assert!(
        counts.get("decide").copied().unwrap_or(0) >= 60,
        "{counts:?}"
    );
    assert!(counts.get("route").copied().unwrap_or(0) >= 5, "{counts:?}");
    assert!(
        counts.get("accept-composite").copied().unwrap_or(0) >= 2,
        "{counts:?}"
    );
    assert!(
        counts.get("accept-inbound").copied().unwrap_or(0) >= 10,
        "{counts:?}"
    );
    assert!(deviations.is_empty(), "deviations recorded: {deviations:?}");
    assert!(
        mismatches.is_empty(),
        "{} of {} cases differ:\n{}",
        mismatches.len(),
        cases.len(),
        mismatches.join("\n")
    );
    let _ = (Stage::Admission, Cid::of(b""));
}
