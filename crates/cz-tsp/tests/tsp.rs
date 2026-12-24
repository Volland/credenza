//! The tsp-messaging suite (m2-tsp-identity group 3): payload, author signature, data, chunks,
//! sealing, `sealedTo`, nested and routed delivery, browser resume, bounds, replay and the
//! envelope view. Each module is named for its task's Verify filter.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod fixture;

use cz_ingest::IngestOutcome;
use cz_model::Custody;
use cz_store::NodeTime;
use cz_tsp::admit::Admitted;
use cz_tsp::receive::Received;
use cz_tsp::seal::{seal_for, seal_to_owner};
use fixture::common::{self, T0, bob, carol, msg, set};
use fixture::*;

fn later(ms: i64) -> NodeTime {
    NodeTime(T0.0 + ms)
}

/// Bob writes `m` to the owner (sealed by `custody`), the relay receives it, and the opened
/// message is admitted under `inputs`.
fn via_relay(w: &World, custody: Custody, payload: &[u8]) -> Received {
    let b = w.sender(&bob());
    let sealed = seal_to_owner(
        custody,
        &b,
        w.owner.vid(),
        &w.resolver,
        t0(),
        false,
        payload,
    )
    .unwrap();
    w.relay(&sealed.bytes).unwrap()
}

// --- 3.4 payload ----------------------------------------------------------------------------

mod payload {
    use super::*;

    /// A wrapper whose keys are not in JCS order (`type` first).
    fn reordered(p: &[u8]) -> Vec<u8> {
        let v: serde_json::Value = serde_json::from_slice(p).unwrap();
        let mut s = String::from("{\"type\":\"credenza/message/v1\",\"message\":");
        s.push_str(&serde_json::to_string(&v["message"]).unwrap());
        s.push_str(",\"authorSig\":");
        s.push_str(&serde_json::to_string(&v["authorSig"]).unwrap());
        s.push('}');
        s.into_bytes()
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Payload is a canonical Credenza message#Non-canonical payload is refused]]
    #[test]
    fn non_canonical_payload_is_refused_with_a_receipt() {
        let w = World::new();
        let b = bob();
        let bytes = reordered(&payload(&b, &msg(&b.did, "create", &["thread"]), None));
        let o = opened(via_relay(&w, Custody::Node, &bytes));
        let out = w.admit(&o, &core_inputs(), T0);
        assert_eq!(refused(&out), "payload-malformed");
        let Admitted::Refused { stage, receipt, .. } = out else {
            panic!("{out:?}")
        };
        assert_eq!(stage, cz_model::Stage::Admission);
        let r = cz_ingest::inspect::receipt(&w.env.store, &receipt)
            .unwrap()
            .unwrap();
        assert_eq!(r.sender.as_deref(), Some(b.did.as_str()));
        assert_eq!(r.payload_size, Some(i64::try_from(bytes.len()).unwrap()));
        assert_eq!(r.received_at, Some(T0.0));
        assert_eq!(r.rule.as_deref(), Some("payload-malformed"));
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Payload is a canonical Credenza message#Unknown field is refused]]
    #[test]
    fn unknown_wrapper_field_is_refused() {
        let w = World::new();
        let b = bob();
        let p = payload(&b, &msg(&b.did, "create", &["thread"]), None);
        let mut v: serde_json::Value = serde_json::from_slice(&p).unwrap();
        v["priority"] = 1.into();
        let bytes = serde_json_canonicalizer::to_vec(&v).unwrap();
        let o = opened(via_relay(&w, Custody::Node, &bytes));
        assert_eq!(
            refused(&w.admit(&o, &core_inputs(), T0)),
            "payload-malformed"
        );
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Payload is a canonical Credenza message#Unknown message field is refused]]
    #[test]
    fn unknown_message_field_is_refused_as_without_tsp() {
        let w = World::new();
        let b = bob();
        let m = set(msg(&b.did, "create", &["thread"]), "priority", 1);
        let bytes = payload(&b, &m, None);
        let o = opened(via_relay(&w, Custody::Node, &bytes));
        assert_eq!(
            refused(&w.admit(&o, &core_inputs(), T0)),
            "malformed-message"
        );
        // The same rule as a message submitted without TSP.
        let local = w.env.ingest(common::signed(&b, &m, None), &core_inputs());
        assert_eq!(common::refused_rule(&local), "malformed-message");
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Payload is a canonical Credenza message#Client date is informational]]
    #[test]
    fn client_date_is_informational() {
        let w = World::new();
        let b = bob();
        let m = set(
            msg(&b.did, "create", &["thread"]),
            "dateCreated",
            "2030-01-01T00:00:00Z",
        );
        let o = opened(via_relay(&w, Custody::Node, &payload(&b, &m, None)));
        let t = later(5);
        let IngestOutcome::Admitted { record, .. } = ingested(w.admit(&o, &core_inputs(), t))
        else {
            panic!()
        };
        let info = w
            .env
            .store
            .item(&cz_store::vocab::record_iri(&record))
            .unwrap()
            .unwrap();
        assert_eq!(info.received_at, Some(t));
    }
}

// --- 3.5 author signature -------------------------------------------------------------------

mod author_signature {
    use super::*;
    use cz_tsp::author;

    // @tg: verifies:: [[openspec:tsp-messaging#Messages carry a detached composite author signature#Valid composite signature]]
    #[test]
    fn valid_composite_signature_is_admitted() {
        let w = World::new();
        let b = bob();
        let m = msg(&b.did, "create", &["thread"]);
        let o = opened(via_relay(&w, Custody::Node, &payload(&b, &m, None)));
        assert!(matches!(
            ingested(w.admit(&o, &core_inputs(), T0)),
            IngestOutcome::Admitted { .. }
        ));
        // The crate's own signer and verifier agree with ingest's signing input.
        let body: cz_model::wire::MessageBody = serde_json::from_value(m).unwrap();
        let sig = author::sign(&b.key, &body, &mut common::rng(5)).unwrap();
        let p = cz_model::wire::decode_payload(
            &cz_model::wire::encode_payload(&body, &sig, None).unwrap(),
        )
        .unwrap();
        assert!(author::verify(&b.key.public_key(), &p).unwrap());
        assert!(!author::verify(&carol().key.public_key(), &p).unwrap());
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Messages carry a detached composite author signature#One half stripped]]
    #[test]
    fn one_half_stripped_is_refused() {
        let w = World::new();
        let b = bob();
        let m = msg(&b.did, "create", &["thread"]);
        let p = payload(&b, &m, None);
        let mut v: serde_json::Value = serde_json::from_slice(&p).unwrap();
        let sig =
            cz_crypto::composite::decode_composite_signature(v["authorSig"].as_str().unwrap())
                .unwrap();
        // Only the Ed25519 half, re-encoded.
        let stripped = format!(
            "u{}",
            <base64ct::Base64UrlUnpadded as base64ct::Encoding>::encode_string(&sig.ed25519)
        );
        assert!(matches!(
            cz_crypto::composite::decode_composite_signature(&stripped),
            Err(cz_crypto::composite::CryptoError::MalformedSignature(_))
        ));
        v["authorSig"] = stripped.into();
        let bytes = serde_json_canonicalizer::to_vec(&v).unwrap();
        let o = opened(via_relay(&w, Custody::Node, &bytes));
        assert_eq!(
            refused(&w.admit(&o, &core_inputs(), T0)),
            "author-signature"
        );
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Messages carry a detached composite author signature#Signature by a rotated-out key]]
    #[test]
    fn rotated_out_key_is_refused() {
        use common::{JAN, MAR, as_did, at, log_did, webvh_log};
        let w = World::new();
        let log = webvh_log(&[(JAN, 21), (MAR, 22)]);
        let did = log_did(&log);
        w.env.import(
            &cz_ingest::DidSource::Webvh {
                log: &log.to_jsonl(),
                witness: None,
            },
            at(MAR),
        );
        let sender = tsp(&did);
        w.resolver.publish(sender.public(), vec![]);
        let inputs = fixture_inputs_with(&did);
        let now = at("2027-04-01T00:00:00Z");
        for (seed, ok, date) in [
            (21u8, false, "2027-04-01T00:00:00Z"),
            (22, true, "2027-04-02T00:00:00Z"),
        ] {
            let a = as_did(&did, seed);
            let m = set(msg(&did, "create", &["thread"]), "dateCreated", date);
            let sealed = seal_to_owner(
                Custody::Node,
                &sender,
                w.owner.vid(),
                &w.resolver,
                time(now),
                false,
                &payload(&a, &m, None),
            )
            .unwrap();
            let o = opened(
                w.relay_with(&sealed.bytes, time(now), &cz_tsp::stage_one::NoPolicy)
                    .unwrap(),
            );
            let out = w.admit(&o, &inputs, now);
            if ok {
                assert!(matches!(ingested(out), IngestOutcome::Admitted { .. }));
            } else {
                assert_eq!(refused(&out), "author-signature");
            }
        }
    }

    fn fixture_inputs_with(did: &str) -> cz_ingest::StaticInputs {
        common::open_builder().relationship(did).build().unwrap()
    }
}

// --- 3.6 data CID ---------------------------------------------------------------------------

mod data_cid {
    use super::*;

    const ALICE: &[u8] = b"{\"name\":\"Alice\"}";

    // @tg: verifies:: [[openspec:tsp-messaging#Payload data is referenced by CID#Data matches its CID]]
    #[test]
    fn data_matching_its_cid_is_stored_once() {
        let w = World::new();
        let b = bob();
        let m = common::with_data(msg(&b.did, "create", &["doc"]), "application/json", ALICE);
        let o = opened(via_relay(&w, Custody::Node, &payload(&b, &m, Some(ALICE))));
        let blobs = common::blob_count(&w.env);
        let IngestOutcome::Admitted { record, .. } = ingested(w.admit(&o, &core_inputs(), T0))
        else {
            panic!()
        };
        let iri = cz_store::vocab::record_iri(&record);
        assert_eq!(w.env.store.read_data(&iri).unwrap().as_deref(), Some(ALICE));
        assert_eq!(
            w.env.store.item(&iri).unwrap().unwrap().data_cid,
            Some(cz_store::Cid::of(ALICE))
        );
        assert_eq!(common::blob_count(&w.env), blobs + 1);
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Payload data is referenced by CID#Tampered data]]
    #[test]
    fn tampered_data_is_refused_and_no_blob_is_written() {
        let w = World::new();
        let b = bob();
        let m = common::with_data(msg(&b.did, "create", &["doc"]), "application/json", ALICE);
        let tampered = b"{\"name\":\"Alicf\"}";
        let o = opened(via_relay(
            &w,
            Custody::Node,
            &payload(&b, &m, Some(tampered)),
        ));
        let blobs = common::blob_count(&w.env);
        assert_eq!(
            refused(&w.admit(&o, &core_inputs(), T0)),
            "data-cid-mismatch"
        );
        assert_eq!(common::blob_count(&w.env), blobs);
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Payload data is referenced by CID#Message without data]]
    #[test]
    fn data_without_data_cid_is_refused() {
        let w = World::new();
        let b = bob();
        // A message without `dataCid` decodes without data ...
        let plain = payload(&b, &msg(&b.did, "create", &["thread"]), None);
        assert!(
            cz_model::wire::decode_payload(&plain)
                .unwrap()
                .data
                .is_none()
        );
        // ... and refuses a `data` field.
        let mut v: serde_json::Value = serde_json::from_slice(&plain).unwrap();
        v["data"] = cz_ingest::encode_base64url(ALICE).into();
        let bytes = serde_json_canonicalizer::to_vec(&v).unwrap();
        let o = opened(via_relay(&w, Custody::Node, &bytes));
        assert_eq!(
            refused(&w.admit(&o, &core_inputs(), T0)),
            "payload-malformed"
        );
    }
}

// --- 3.7 chunks -----------------------------------------------------------------------------

mod chunks {
    use super::*;
    use cz_tsp::chunk::{Assembled, Assembler, AssemblyWindow, Chunker};

    fn document(len: usize) -> Vec<u8> {
        (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
    }

    fn data_message(a: &common::Party, data: &[u8]) -> Vec<u8> {
        let m = common::with_data(msg(&a.did, "create", &["big"]), "image/png", data);
        payload(a, &m, None)
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Large data travels in CID-addressed chunks#Chunked upload assembles]]
    #[test]
    fn five_mib_upload_assembles_and_is_admitted_once() {
        let w = World::new();
        let b = bob();
        let sender = w.sender(&b);
        let doc = document(5 << 20);
        let chunker = Chunker::default();
        assert!(chunker.needs_chunks(doc.len()));
        let chunks = chunker.split(&doc).unwrap();
        assert_eq!(chunks.len(), 5);
        let inputs = core_inputs();
        let blobs = common::blob_count(&w.env);
        for c in &chunks {
            let s = seal_for(
                Custody::Node,
                &sender,
                &w.owner.public(),
                &w.node.public(),
                c,
            )
            .unwrap();
            let o = opened(w.relay(&s.bytes).unwrap());
            assert_eq!(w.admit(&o, &inputs, T0), Admitted::Pending);
        }
        let s = seal_for(
            Custody::Node,
            &sender,
            &w.owner.public(),
            &w.node.public(),
            &data_message(&b, &doc),
        )
        .unwrap();
        let o = opened(w.relay(&s.bytes).unwrap());
        let IngestOutcome::Admitted { record, .. } = ingested(w.admit(&o, &inputs, later(1)))
        else {
            panic!()
        };
        let iri = cz_store::vocab::record_iri(&record);
        assert_eq!(w.env.store.read_data(&iri).unwrap().unwrap(), doc);
        assert_eq!(common::blob_count(&w.env), blobs + 1);
        assert!(w.assembler.borrow().is_empty());
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Large data travels in CID-addressed chunks#Incomplete upload expires]]
    #[test]
    fn incomplete_upload_expires_with_data_incomplete() {
        let w = World::new();
        let b = bob();
        let doc = document(5 << 10);
        let chunks = Chunker::new(1 << 10).split(&doc).unwrap();
        let mut asm = Assembler::new(1 << 10, AssemblyWindow::default());
        let blobs = common::blob_count(&w.env);
        for c in chunks.iter().take(3) {
            assert_eq!(asm.chunk(&b.did, c, t0()).unwrap(), Assembled::Waiting);
        }
        let admission = cz_tsp::admit::Admission {
            store: &w.env.store,
            inputs: cz_tsp::admit::Inputs::Fixed(&core_inputs()),
        };
        // Not yet: the window runs 10 minutes of node time from the first chunk.
        assert!(
            admission
                .expire(&mut asm, later(599_999))
                .unwrap()
                .is_empty()
        );
        let receipts = admission.expire(&mut asm, later(600_000)).unwrap();
        assert_eq!(receipts.len(), 1);
        assert!(asm.is_empty());
        let r = cz_ingest::inspect::receipt(&w.env.store, &receipts[0])
            .unwrap()
            .unwrap();
        assert_eq!(r.stage.as_deref(), Some("admission"));
        assert_eq!(r.rule.as_deref(), Some("data-incomplete"));
        assert_eq!(common::blob_count(&w.env), blobs);
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Large data travels in CID-addressed chunks#Chunks from another sender are not mixed]]
    #[test]
    fn chunks_from_another_sender_are_not_mixed() {
        let doc = document(4 << 10);
        let chunks = Chunker::new(1 << 10).split(&doc).unwrap();
        let mut asm = Assembler::new(1 << 10, AssemblyWindow::default());
        let (a, c) = (bob().did, carol().did);
        for ch in chunks.iter().take(3) {
            asm.chunk(&a, ch, t0()).unwrap();
        }
        // Carol's copy of the last chunk is her own assembly.
        assert_eq!(asm.chunk(&c, &chunks[3], t0()).unwrap(), Assembled::Waiting);
        assert_eq!(asm.len(), 2);
        assert_eq!(asm.chunk(&a, &chunks[3], t0()).unwrap(), Assembled::Waiting);
        // Bob's message completes Bob's upload only.
        let b = bob();
        let p = cz_model::wire::decode_payload(&data_message(&b, &doc)).unwrap();
        let Assembled::Ready(bytes) = asm.message(&a, p, t0()).unwrap() else {
            panic!()
        };
        let ready = cz_model::wire::decode_payload(&bytes).unwrap();
        assert_eq!(
            cz_ingest::decode_base64url(&ready.data.unwrap()).unwrap(),
            doc
        );
        assert_eq!(asm.len(), 1);
    }

    #[test]
    fn chunks_window_bounds_and_tampered_assembly() {
        assert!(AssemblyWindow::minutes(0).is_none());
        assert!(AssemblyWindow::minutes(61).is_none());
        assert_eq!(AssemblyWindow::minutes(1).unwrap().ms(), 60_000);
        assert_eq!(AssemblyWindow::minutes(60).unwrap().ms(), 3_600_000);
        assert_eq!(AssemblyWindow::default().ms(), 600_000);
        // Assembled bytes that do not hash to the CID are refused.
        let doc = document(2 << 10);
        let mut chunks = Chunker::new(1 << 10).split(&doc).unwrap();
        let last = chunks[1].len() - 1;
        chunks[1][last] ^= 1;
        let mut asm = Assembler::new(1 << 10, AssemblyWindow::default());
        asm.chunk("a", &chunks[0], 0).unwrap();
        assert_eq!(asm.chunk("a", &chunks[1], 0), Err("data-cid-mismatch"));
        assert!(asm.is_empty());
        // A chunk over the inline limit is refused.
        let big = Chunker::new(2 << 10).split(&doc).unwrap();
        assert_eq!(asm.chunk("a", &big[0], 0), Err("payload-malformed"));
    }
}

// --- 3.8 sealing ----------------------------------------------------------------------------

mod sealing {
    use super::*;
    use cz_tsp::keys::{SealSuite, SignatureSuite};

    // @tg: verifies:: [[openspec:tsp-messaging#Sealing follows custody#Node-custody message]]
    #[test]
    fn node_custody_is_sealed_to_the_node() {
        let w = World::new();
        let b = bob();
        let sender = w.sender(&b);
        let p = payload(&b, &msg(&b.did, "create", &["thread"]), None);
        let s = seal_to_owner(
            Custody::Node,
            &sender,
            w.owner.vid(),
            &w.resolver,
            t0(),
            false,
            &p,
        )
        .unwrap();
        assert_eq!(s.to, NODE);
        let probed = cz_tsp::envelope::probe(&s.bytes, &w.limits, t0()).unwrap();
        assert_eq!(probed.receiver.as_deref(), Some(NODE));
        assert_eq!(probed.signature, tsp_sdk::cesr::SignatureType::MlDsa65);
        let o = opened(w.relay(&s.bytes).unwrap());
        assert_eq!(o.payload, p);
        assert_eq!(o.sealed_to(), Custody::Node);
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Sealing follows custody#Owner-custody message]]
    #[test]
    fn owner_custody_inner_is_sealed_to_the_owner() {
        let w = World::new();
        let b = bob();
        let sender = w.sender(&b);
        let p = payload(&b, &msg(&b.did, "create", &["diary"]), None);
        let s = seal_to_owner(
            Custody::Owner,
            &sender,
            w.owner.vid(),
            &w.resolver,
            t0(),
            false,
            &p,
        )
        .unwrap();
        let Received::Held(h) = w.relay(&s.bytes).unwrap() else {
            panic!()
        };
        let inner = cz_tsp::envelope::probe(&h.inner, &w.limits, t0()).unwrap();
        assert_eq!(inner.receiver.as_deref(), Some(w.owner.vid()));
        // The relay cannot open it: it is not addressed to the node, and the node holds no
        // owner key.
        assert!(
            cz_tsp::receive::open_held(
                &w.node,
                &h.inner,
                &w.resolver,
                &cz_tsp::receive::NoContext,
                &w.limits,
                t0(),
            )
            .is_err()
        );
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Sealing follows custody#Classical-only seal refused]]
    #[test]
    fn classical_only_seal_is_refused() {
        let w = World::new();
        let b = bob();
        let sender = w.sender(&b);
        // A sender sealing with X25519 alone (to a classical view of the node's keys).
        let classical = w
            .node
            .rekeyed(SignatureSuite::MlDsa65, SealSuite::X25519)
            .public();
        // Short payload: refused from the ciphertext length, before any decryption.
        let short = cz_tsp::seal::seal_raw(&sender, &classical, b"{}").unwrap();
        let r = w.relay(&short).unwrap_err();
        assert_eq!(
            (r.stage, r.rule.as_str()),
            (cz_model::Stage::Envelope, "seal-suite")
        );
        // A full message: the X25519 seal does not open under the node's X-Wing key.
        let p = payload(&b, &msg(&b.did, "create", &["thread"]), None);
        let long = cz_tsp::seal::seal_raw(&sender, &classical, &p).unwrap();
        let r = w.relay(&long).unwrap_err();
        assert_eq!(r.rule, "seal-suite");
        assert_eq!(r.receipt.sender.as_deref(), Some(b.did.as_str()));
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Sealing follows custody#Classical envelope signature refused]]
    #[test]
    fn classical_envelope_signature_is_refused_with_a_receipt() {
        let w = World::new();
        let b = bob();
        let ed = tsp(&b.did).rekeyed(SignatureSuite::Ed25519, SealSuite::XWing);
        w.resolver.publish(ed.public(), vec![]);
        let p = payload(&b, &msg(&b.did, "create", &["thread"]), None);
        let bytes = cz_tsp::seal::seal_raw(&ed, &w.node.public(), &p).unwrap();
        let r = w.relay(&bytes).unwrap_err();
        assert_eq!(
            (r.stage, r.rule.as_str()),
            (cz_model::Stage::Envelope, "signature-suite")
        );
        let receipt = cz_tsp::admit::record(&w.env.store, &r, &bytes, T0).unwrap();
        let stored = cz_ingest::inspect::receipt(&w.env.store, &receipt)
            .unwrap()
            .unwrap();
        assert_eq!(stored.sender.as_deref(), Some(b.did.as_str()));
        assert_eq!(stored.rule.as_deref(), Some("signature-suite"));
        assert_eq!(stored.stage.as_deref(), Some("envelope"));
    }

    #[test]
    fn sealing_refuses_classical_recipients() {
        let w = World::new();
        let sender = w.sender(&bob());
        let classical = w
            .node
            .rekeyed(SignatureSuite::MlDsa65, SealSuite::X25519)
            .public();
        assert!(matches!(
            seal_for(Custody::Node, &sender, &w.owner.public(), &classical, b"{}"),
            Err(cz_tsp::seal::SealError::Classical(_))
        ));
    }
}

// --- 3.9 sealedTo ---------------------------------------------------------------------------

mod sealed_to {
    use super::*;

    // @tg: verifies:: [[openspec:tsp-messaging#sealedTo comes from the envelope#Envelope decides routing]]
    #[test]
    fn envelope_decides_routing() {
        let w = World::new();
        let b = bob();
        // A payload naming a node-custody type, sealed to the owner: the relay sees `owner`.
        let p = payload(&b, &msg(&b.did, "create", &["thread"]), None);
        let Received::Held(h) = via_relay(&w, Custody::Owner, &p) else {
            panic!()
        };
        assert_eq!(h.view.sealed_to, Custody::Owner);
        let receipt = cz_tsp::admit::hold(&w.env.store, &h, T0).unwrap();
        let r = cz_ingest::inspect::receipt(&w.env.store, &receipt)
            .unwrap()
            .unwrap();
        assert_eq!(r.sender.as_deref(), Some(b.did.as_str()));
        // As an opened message sealed to the owner, the relay's `route` keeps a receipt only.
        let o = cz_tsp::receive::Opened {
            sender: b.did.clone(),
            payload: p,
            view: h.view.clone(),
        };
        assert!(matches!(
            ingested(w.admit(&o, &relay_inputs(), T0)),
            IngestOutcome::ReceiptOnly { .. }
        ));
    }

    // @tg: verifies:: [[openspec:tsp-messaging#sealedTo comes from the envelope#Owner-custody type sealed to node]]
    #[test]
    fn owner_custody_type_sealed_to_node() {
        let w = World::new();
        let b = bob();
        let p = payload(&b, &msg(&b.did, "create", &["diary"]), None);
        let o = opened(via_relay(&w, Custody::Node, &p));
        assert_eq!(o.sealed_to(), Custody::Node);
        // The relay's `route`: receipt only.
        assert!(matches!(
            ingested(w.admit(&o, &relay_inputs(), T0)),
            IngestOutcome::ReceiptOnly { .. }
        ));
        // The owner's core: custody-mismatch.
        assert_eq!(
            refused(&w.admit(&o, &core_inputs(), later(1))),
            "custody-mismatch"
        );
    }
}

// --- 3.10 nested ----------------------------------------------------------------------------

mod nested {
    use super::*;

    // @tg: verifies:: [[openspec:tsp-messaging#Owner-custody messages travel nested through the relay#Relay sees only the outer layer]]
    #[test]
    fn relay_sees_only_the_outer_layer() {
        let w = World::new();
        let b = bob();
        let p = payload(&b, &msg(&b.did, "create", &["diary"]), None);
        let sender = w.sender(&b);
        let s = seal_to_owner(
            Custody::Owner,
            &sender,
            w.owner.vid(),
            &w.resolver,
            t0(),
            false,
            &p,
        )
        .unwrap();
        let items = w.env.store.items().unwrap().len();
        let Received::Held(h) = w.relay(&s.bytes).unwrap() else {
            panic!()
        };
        assert_eq!(h.receipt.sender, b.did);
        assert_eq!(h.receipt.inner_receiver, w.owner.vid());
        assert_eq!(h.receipt.size, u64::try_from(s.bytes.len()).unwrap());
        assert_eq!(h.receipt.inner_cid, cz_store::Cid::of(&h.inner));
        assert_eq!(h.receipt.at, t0());
        let receipt = cz_tsp::admit::hold(&w.env.store, &h, T0).unwrap();
        let r = cz_ingest::inspect::receipt(&w.env.store, &receipt)
            .unwrap()
            .unwrap();
        assert_eq!(r.payload_cid, Some(cz_store::Cid::of(&h.inner).to_string()));
        assert_eq!(r.received_at, Some(T0.0));
        // Nothing beyond the envelope-only fields and the store's own item bookkeeping.
        let allowed = [
            cz_store::vocab::KIND,
            cz_store::vocab::RECEIVED_AT,
            cz_store::vocab::RETENTION,
            cz_store::vocab::EXPIRES_AT,
            cz_store::vocab::DATA_CID,
            cz_store::vocab::CONTENT_KEY,
            cz_store::vocab::SENDER,
            cz_tsp::admit::INNER_RECEIVER,
            cz_store::vocab::PAYLOAD_CID,
            cz_store::vocab::PAYLOAD_SIZE,
            cz_ingest::vocab::OUTCOME,
        ];
        for p in &r.predicates {
            assert!(allowed.contains(&p.as_str()), "unexpected {p}");
        }
        for p in [
            cz_store::vocab::SENDER,
            cz_tsp::admit::INNER_RECEIVER,
            cz_store::vocab::PAYLOAD_CID,
            cz_store::vocab::PAYLOAD_SIZE,
        ] {
            assert!(r.predicates.contains(&p.to_string()), "missing {p}");
        }
        // The opaque inner message is held for the mailbox.
        assert_eq!(w.env.store.read_data(&receipt).unwrap().unwrap(), h.inner);
        // Only the receipt was written: no record.
        assert_eq!(w.env.store.items().unwrap().len(), items + 1);
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Owner-custody messages travel nested through the relay#Owner opens the inner message]]
    #[test]
    fn owner_opens_the_inner_message() {
        let w = World::new();
        let b = bob();
        let p = payload(&b, &msg(&b.did, "create", &["diary"]), None);
        let Received::Held(h) = via_relay(&w, Custody::Owner, &p) else {
            panic!()
        };
        let o = cz_tsp::receive::open_held(
            &w.owner,
            &h.inner,
            &w.resolver,
            &cz_tsp::receive::NoContext,
            &w.limits,
            t0(),
        )
        .unwrap();
        assert_eq!(o.sealed_to(), Custody::Owner);
        assert_eq!(o.payload, p);
        assert!(matches!(
            ingested(w.admit(&o, &core_inputs(), T0)),
            IngestOutcome::Admitted { .. }
        ));
    }
}

// --- 3.11 routed ----------------------------------------------------------------------------

mod routed {
    use super::*;
    use cz_tsp::seal::{Delivery, send_to_owner};

    const HOP: &str = "did:web:hop.example.net";

    // @tg: verifies:: [[openspec:tsp-messaging#Routes come from the owner's DID document#Route through the owner's relay]]
    #[test]
    fn route_through_the_owners_relay() {
        let w = World::new();
        let b = bob();
        let sender = w.sender(&b);
        // One-hop route: delivered to the relay's endpoint.
        let p = payload(&b, &msg(&b.did, "create", &["thread"]), None);
        let s = seal_to_owner(
            Custody::Node,
            &sender,
            w.owner.vid(),
            &w.resolver,
            t0(),
            false,
            &p,
        )
        .unwrap();
        assert_eq!((s.to.as_str(), &s.endpoint), (NODE, w.node.endpoint()));
        // Two hops: the intermediary forwards nested to the owner's relay, which holds or opens.
        let hop = tsp(HOP);
        w.resolver.publish(hop.public(), vec![]);
        w.resolver
            .publish_at(1, w.owner.public(), vec![HOP.to_string(), NODE.to_string()]);
        let diary = payload(&b, &msg(&b.did, "create", &["diary"]), None);
        let s = seal_to_owner(
            Custody::Owner,
            &sender,
            w.owner.vid(),
            &w.resolver,
            t0(),
            false,
            &diary,
        )
        .unwrap();
        assert_eq!(s.to, HOP);
        let forwards = vec![NODE.to_string()];
        let hop_node = cz_tsp::receive::Node {
            party: &hop,
            hosted: &[],
            forwards: &forwards,
            resolver: &w.resolver,
            context: &cz_tsp::receive::NoContext,
            limits: w.limits,
        };
        let Received::Forward(f) = hop_node
            .receive(&s.bytes, t0(), &cz_tsp::stage_one::NoPolicy)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(f.to, NODE);
        let Received::Held(h) = w.relay(&f.bytes).unwrap() else {
            panic!()
        };
        assert_eq!(h.receipt.inner_receiver, w.owner.vid());
        assert_eq!(h.receipt.sender, b.did);
    }

    #[test]
    fn routed_next_hop_not_forwarded_is_route_mismatch() {
        let w = World::new();
        let b = bob();
        let sender = w.sender(&b);
        let hop = tsp(HOP);
        w.resolver.publish(hop.public(), vec![]);
        w.resolver
            .publish_at(1, w.owner.public(), vec![HOP.to_string(), NODE.to_string()]);
        let p = payload(&b, &msg(&b.did, "create", &["thread"]), None);
        let s = seal_to_owner(
            Custody::Node,
            &sender,
            w.owner.vid(),
            &w.resolver,
            t0(),
            false,
            &p,
        )
        .unwrap();
        // The hop does not forward to the owner's relay.
        let hop_node = cz_tsp::receive::Node {
            party: &hop,
            hosted: &[],
            forwards: &[],
            resolver: &w.resolver,
            context: &cz_tsp::receive::NoContext,
            limits: w.limits,
        };
        let r = hop_node
            .receive(&s.bytes, t0(), &cz_tsp::stage_one::NoPolicy)
            .unwrap_err();
        assert_eq!(
            (r.stage, r.rule.as_str()),
            (cz_model::Stage::Envelope, "route-mismatch")
        );
        // An envelope addressed to another node is route-mismatch too.
        let r = w.relay(&s.bytes).unwrap_err();
        assert_eq!(r.rule, "route-mismatch");
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Routes come from the owner's DID document#Stale route]]
    #[test]
    fn stale_route_re_resolves() {
        let w = World::new();
        let b = bob();
        let sender = w.sender(&b);
        // The owner moved to a new relay; the old one no longer hosts the owner.
        let new_relay = tsp("did:web:new-relay.example.org");
        w.resolver.publish(new_relay.public(), vec![]);
        let stale = w.resolver.clone();
        let fresh = cz_tsp::StaticResolver::new();
        fresh.publish(new_relay.public(), vec![]);
        fresh.publish(w.owner.public(), vec![new_relay.vid().to_string()]);
        let resolver = Refreshing { stale, fresh };
        let old = cz_tsp::receive::Node {
            party: &w.node,
            hosted: &[],
            forwards: &[],
            resolver: &w.resolver,
            context: &cz_tsp::receive::NoContext,
            limits: w.limits,
        };
        let p = payload(&b, &msg(&b.did, "create", &["diary"]), None);
        let mut tried = Vec::new();
        let (sealed, d) = send_to_owner(
            Custody::Owner,
            &sender,
            w.owner.vid(),
            &resolver,
            t0(),
            &p,
            |s| {
                tried.push(s.to.clone());
                if s.to == NODE {
                    match old
                        .receive(&s.bytes, t0(), &cz_tsp::stage_one::NoPolicy)
                        .unwrap()
                    {
                        Received::UnknownOwner { .. } => Delivery::UnknownOwner,
                        other => panic!("{other:?}"),
                    }
                } else {
                    Delivery::Accepted
                }
            },
        )
        .unwrap();
        assert_eq!(d, Delivery::Accepted);
        assert_eq!(tried, vec![NODE.to_string(), new_relay.vid().to_string()]);
        assert_eq!(sealed.to, new_relay.vid());
    }

    /// Answers from a stale cache unless asked to refresh.
    struct Refreshing {
        stale: cz_tsp::StaticResolver,
        fresh: cz_tsp::StaticResolver,
    }

    impl cz_tsp::Resolver for Refreshing {
        fn resolve(
            &self,
            vid: &str,
            at: cz_model::Time,
            refresh: bool,
        ) -> Result<cz_tsp::ResolvedVid, cz_tsp::keys::ResolveFailure> {
            if refresh {
                self.fresh.resolve(vid, at, true)
            } else {
                self.stale.resolve(vid, at, false)
            }
        }
    }
}

// --- 3.12 browser resume --------------------------------------------------------------------

mod browser_resume {
    use cz_tsp::carrier::browser::{
        BrowserCarrier, CursorStore, EventParser, LAST_EVENT_ID, Mailbox, MemoryCursors,
    };

    use super::fixture::url;

    fn relay_with(n: usize) -> Mailbox {
        let mut m = Mailbox::new();
        for i in 0..n {
            m.push(format!("m{}", i + 1).into_bytes());
        }
        m
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Browser carriers resume from a stored cursor#Resume after reload]]
    #[test]
    fn resume_after_reload() {
        let endpoint = url("https://relay.example.org/tsp/inbox");
        let relay = relay_with(45);
        // The page acknowledged cursor 41 and persisted it, then reloaded.
        let mut cursors = MemoryCursors::default();
        cursors.save(&endpoint, 41);
        let mut carrier = BrowserCarrier::new(endpoint.clone(), cursors);
        let req = carrier.open();
        assert_eq!(req.method, "GET");
        assert!(
            req.headers
                .contains(&(LAST_EVENT_ID.to_string(), "41".to_string()))
        );
        assert_eq!(req.url.query(), None);
        let body = relay.stream(&req.headers, &req.url);
        // Fed in arbitrary pieces, as a streaming fetch delivers them.
        let mut got = Vec::new();
        for piece in body.as_bytes().chunks(7) {
            got.extend(carrier.on_chunk(piece));
        }
        assert_eq!(got.first().map(Vec::as_slice), Some(&b"m42"[..]));
        assert_eq!(got.len(), 4);
        assert_eq!(carrier.cursors().load(&endpoint), Some(45));
        // A reconnect carries the advanced cursor.
        assert!(
            carrier
                .open()
                .headers
                .contains(&(LAST_EVENT_ID.to_string(), "45".to_string()))
        );
        let ack = carrier.ack("did:peer:2.owner").unwrap();
        assert_eq!(ack.url.path(), "/ack/did:peer:2.owner");
        assert_eq!(ack.body.as_deref(), Some(&b"{\"up_to_sequence\":45}"[..]));
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Browser carriers resume from a stored cursor#Cursor in the URL is ignored]]
    #[test]
    fn cursor_in_the_url_is_ignored() {
        let relay = relay_with(3);
        let u = url("https://relay.example.org/tsp/inbox?cursor=41");
        assert_eq!(cz_tsp::carrier::browser::resume_after(&[], &u), None);
        let body = relay.stream(&[], &u);
        let mut p = EventParser::new();
        let ids: Vec<_> = p.feed(body.as_bytes()).into_iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![Some(1), Some(2), Some(3)]);
        // A browser never puts its cursor in the URL.
        let mut c = BrowserCarrier::new(u, MemoryCursors::default());
        assert_eq!(c.open().url.query(), None);
    }

    #[test]
    fn browser_resume_skips_replayed_events_and_bounds_lines() {
        let endpoint = url("https://relay.example.org/tsp/inbox");
        let mut cursors = MemoryCursors::default();
        cursors.save(&endpoint, 2);
        let mut c = BrowserCarrier::new(endpoint, cursors);
        let relay = relay_with(3);
        // A relay replaying from the start: events 1 and 2 are skipped.
        let got = c.on_chunk(
            relay
                .stream(
                    &[],
                    &cz_tsp::carrier::browser::FetchRequest {
                        method: "GET",
                        url: url("https://relay.example.org/"),
                        headers: vec![],
                        body: None,
                    }
                    .url,
                )
                .as_bytes(),
        );
        assert_eq!(got, vec![b"m3".to_vec()]);
        // An overlong line is dropped, not buffered without bound.
        let mut p = EventParser::new();
        let long = vec![b'a'; cz_tsp::carrier::browser::MAX_LINE + 10];
        assert!(p.feed(b"data: ").is_empty());
        assert!(p.feed(&long).is_empty());
        assert!(p.feed(b"\n\n").is_empty());
    }
}

// --- 3.13 bounds ----------------------------------------------------------------------------

mod bounds {
    use super::*;
    use cz_tsp::envelope::{Limits, probe};

    // @tg: verifies:: [[openspec:tsp-messaging#Envelopes are bounded#Oversized envelope]]
    #[test]
    fn oversized_envelope_is_refused_before_decryption() {
        let mut w = World::new();
        w.limits = Limits::with_inline(4 << 20);
        let b = bob();
        let sender = w.sender(&b);
        let s = seal_for(
            Custody::Node,
            &sender,
            &w.owner.public(),
            &w.node.public(),
            &vec![b'x'; 6 << 20],
        )
        .unwrap();
        assert!(s.bytes.len() > 6 << 20);
        let r = w.relay(&s.bytes).unwrap_err();
        assert_eq!(
            (r.stage, r.rule.as_str()),
            (cz_model::Stage::Envelope, "envelope-too-large")
        );
        // Only size and node time: the envelope was not even parsed for its sender.
        assert_eq!(r.receipt.size, u64::try_from(s.bytes.len()).unwrap());
        assert_eq!(r.receipt.at, t0());
        let receipt = cz_tsp::admit::record(&w.env.store, &r, &s.bytes, T0).unwrap();
        let stored = cz_ingest::inspect::receipt(&w.env.store, &receipt)
            .unwrap()
            .unwrap();
        assert_eq!(
            stored.payload_size,
            Some(i64::try_from(s.bytes.len()).unwrap())
        );
        assert_eq!(stored.rule.as_deref(), Some("envelope-too-large"));
        // The bound is the inline limit plus 64 KiB.
        assert_eq!(w.limits.max_envelope(), (4 << 20) + (64 << 10));
        assert_eq!(Limits::with_inline(8 << 20).inline, 4 << 20);
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Envelopes are bounded#Truncated envelope]]
    #[test]
    fn truncated_envelope_is_malformed() {
        let w = World::new();
        let b = bob();
        let sender = w.sender(&b);
        let p = payload(&b, &msg(&b.did, "create", &["thread"]), None);
        let s = seal_for(
            Custody::Node,
            &sender,
            &w.owner.public(),
            &w.node.public(),
            &p,
        )
        .unwrap();
        let before = w.env.store.last_t().unwrap();
        for cut in [1, s.bytes.len() / 4, s.bytes.len() / 2, s.bytes.len() - 1] {
            let r = w.relay(&s.bytes[..cut]).unwrap_err();
            assert_eq!(
                (r.stage, r.rule.as_str()),
                (cz_model::Stage::Envelope, "envelope-malformed"),
                "cut at {cut}"
            );
        }
        assert_eq!(w.env.store.last_t().unwrap(), before);
        assert!(w.assembler.borrow().is_empty());
        // Garbage is malformed too.
        assert_eq!(
            probe(&[0xff; 64], &w.limits, 0).unwrap_err().rule,
            "envelope-malformed"
        );
    }

    #[test]
    fn bounds_payload_too_large_after_decryption() {
        let w = World::new();
        let b = bob();
        let big = "x".repeat(70 << 10);
        let m = set(msg(&b.did, "create", &["thread"]), "padding", big.as_str());
        let o = opened(via_relay(&w, Custody::Node, &payload(&b, &m, None)));
        assert_eq!(
            refused(&w.admit(&o, &core_inputs(), T0)),
            "payload-too-large"
        );
    }

    #[test]
    fn bounds_corpus_does_not_panic() {
        let w = World::new();
        let b = bob();
        let sender = w.sender(&b);
        let p = payload(&b, &msg(&b.did, "create", &["thread"]), None);
        let s = seal_for(
            Custody::Node,
            &sender,
            &w.owner.public(),
            &w.node.public(),
            &p,
        )
        .unwrap();
        // Single-byte corruptions across the frame: refused, never a panic.
        for i in (0..s.bytes.len()).step_by(97) {
            let mut bytes = s.bytes.clone();
            bytes[i] ^= 0x5a;
            assert!(w.relay(&bytes).is_err(), "flip at {i}");
        }
    }
}

// --- 3.14 replay ----------------------------------------------------------------------------

mod replay {
    use super::*;

    fn deliver(w: &World, sealed: &[u8], now: NodeTime) -> IngestOutcome {
        let o = opened(
            w.relay_with(sealed, time(now), &cz_tsp::stage_one::NoPolicy)
                .unwrap(),
        );
        ingested(w.admit(&o, &core_inputs(), now))
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Replays are idempotent#Same message twice]]
    #[test]
    fn same_message_twice_writes_nothing() {
        let w = World::new();
        let b = bob();
        let sender = w.sender(&b);
        let p = payload(&b, &msg(&b.did, "create", &["thread"]), None);
        let s = seal_for(
            Custody::Node,
            &sender,
            &w.owner.public(),
            &w.node.public(),
            &p,
        )
        .unwrap();
        let IngestOutcome::Admitted { record, .. } = deliver(&w, &s.bytes, NodeTime(10)) else {
            panic!()
        };
        let t = w.env.store.last_t().unwrap();
        let items = w.env.store.items().unwrap().len();
        assert_eq!(
            deliver(&w, &s.bytes, NodeTime(20)),
            IngestOutcome::Existing { record }
        );
        assert_eq!(w.env.store.last_t().unwrap(), t);
        assert_eq!(w.env.store.items().unwrap().len(), items);
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Replays are idempotent#Replay after revocation]]
    #[test]
    fn replay_after_revocation_is_a_duplicate() {
        let w = World::new();
        let b = bob();
        let sender = w.sender(&b);
        let p = payload(&b, &msg(&b.did, "create", &["thread"]), None);
        let s = seal_for(
            Custody::Node,
            &sender,
            &w.owner.public(),
            &w.node.public(),
            &p,
        )
        .unwrap();
        let first = deliver(&w, &s.bytes, NodeTime(10));
        let IngestOutcome::Admitted { record, .. } = first else {
            panic!()
        };
        // Bob's authority is gone by time 30 (no relationship, nothing open to him) ...
        let t = w.env.store.last_t().unwrap();
        let o = opened(
            w.relay_with(&s.bytes, 30, &cz_tsp::stage_one::NoPolicy)
                .unwrap(),
        );
        let closed = common::open_builder().build().unwrap();
        let none = cz_ingest::StaticInputs::builder().build().unwrap();
        for inputs in [&closed, &none] {
            // ... yet the replay is recognized, not evaluated again.
            assert_eq!(
                ingested(w.admit(&o, inputs, NodeTime(30))),
                IngestOutcome::Existing { record }
            );
        }
        assert_eq!(w.env.store.last_t().unwrap(), t);
        // The original admission stands.
        assert!(
            cz_ingest::inspect::record(&w.env.store, &record)
                .unwrap()
                .unwrap()
                .admitted_under
                .is_some()
        );
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Replays are idempotent#Different signature, same message]]
    #[test]
    fn different_signature_same_message_is_a_duplicate() {
        let w = World::new();
        let b = bob();
        let sender = w.sender(&b);
        let m = msg(&b.did, "create", &["thread"]);
        let p1 = payload(&b, &m, None);
        // A fresh composite signature over the same M (another RNG stream).
        let sig2 = common::sign_with(&b.key, &m, 200);
        let p2 = cz_ingest::signed_form(&m, &sig2, None);
        assert_ne!(p1, p2);
        let d1 = cz_model::wire::decode_payload(&p1).unwrap();
        let d2 = cz_model::wire::decode_payload(&p2).unwrap();
        assert_eq!(d1.message_hash(), d2.message_hash());
        let s1 = seal_for(
            Custody::Node,
            &sender,
            &w.owner.public(),
            &w.node.public(),
            &p1,
        )
        .unwrap();
        let s2 = seal_for(
            Custody::Node,
            &sender,
            &w.owner.public(),
            &w.node.public(),
            &p2,
        )
        .unwrap();
        let IngestOutcome::Admitted { record, .. } = deliver(&w, &s1.bytes, NodeTime(10)) else {
            panic!()
        };
        let t = w.env.store.last_t().unwrap();
        assert_eq!(
            deliver(&w, &s2.bytes, NodeTime(20)),
            IngestOutcome::Existing { record }
        );
        assert_eq!(w.env.store.last_t().unwrap(), t);
    }
}

// --- 3.15 envelope view ---------------------------------------------------------------------

mod envelope_view {
    use super::*;
    use cz_model::{Cond, Rule, Stage, Subject};
    use cz_tsp::envelope::{EnvelopeView, RelationshipState, SenderCounters};
    use cz_tsp::stage_one::StageOne;

    /// Denies envelopes over 256 KiB from non-relationship senders, by the view alone.
    struct SizeRule;

    impl StageOne for SizeRule {
        fn check(&self, v: &EnvelopeView) -> Result<(), (Stage, String)> {
            if v.size > 256 << 10 && v.relationship != RelationshipState::Established {
                Err((Stage::Envelope, "size-from-strangers".into()))
            } else {
                Ok(())
            }
        }
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Stage-one policy sees only envelope fields#Size rule before decryption]]
    #[test]
    fn size_rule_applies_before_decryption() {
        let w = World::new();
        let b = bob();
        let sender = w.sender(&b);
        let big = vec![b'x'; 300 << 10];
        let s = seal_for(
            Custody::Owner,
            &sender,
            &w.owner.public(),
            &w.node.public(),
            &big,
        )
        .unwrap();
        let r = w.relay_with(&s.bytes, t0(), &SizeRule).unwrap_err();
        assert_eq!(
            (r.stage, r.rule.as_str()),
            (Stage::Envelope, "size-from-strangers")
        );
        // A small owner-custody message passes and stays sealed.
        let p = payload(&b, &msg(&b.did, "create", &["diary"]), None);
        let s = seal_for(
            Custody::Owner,
            &sender,
            &w.owner.public(),
            &w.node.public(),
            &p,
        )
        .unwrap();
        assert!(matches!(
            w.relay_with(&s.bytes, t0(), &SizeRule).unwrap(),
            Received::Held(_)
        ));
        // The compiled policy's limits apply the same way.
        let policy = cz_tsp::stage_one::EnvelopePolicy::of(&compiled(
            r#"{"rules":[{"id":"too-big","stage":"envelope","deny":{"fact":{"pred":"size-exceeded","who":"sender"}}}],"limits":{"maxEnvelopeBytes":262144}}"#,
        ));
        let r = w
            .relay_with(
                &{
                    seal_for(
                        Custody::Owner,
                        &sender,
                        &w.owner.public(),
                        &w.node.public(),
                        &big,
                    )
                    .unwrap()
                    .bytes
                },
                t0(),
                &policy,
            )
            .unwrap_err();
        assert_eq!((r.stage, r.rule.as_str()), (Stage::Envelope, "too-big"));
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Stage-one policy sees only envelope fields#Payload fields are not available]]
    #[test]
    fn payload_fields_are_not_available() {
        // The compiler refuses an envelope rule naming the protocol (Policy.wf).
        let doc = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../cz-policy/tests/corpus/err-envelope-protocol.json"
        ))
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&doc).unwrap();
        let r = cz_policy::compile(
            &serde_json::from_value(v["document"].clone()).unwrap(),
            &cz_policy::Catalogue::builtin(),
        );
        assert!(r.is_err(), "{r:?}");
        // And the evaluator, given such a rule anyway, fails closed without a payload to read.
        let p = cz_tsp::stage_one::EnvelopePolicy::with_rules(vec![Rule {
            id: "no-p1".into(),
            stage: Stage::Envelope,
            deny: Cond::ProtocolIs { h: "P1".into() },
        }]);
        let view = EnvelopeView {
            sender: "did:peer:2.bob".into(),
            receiver: NODE.into(),
            sealed_to: Custody::Node,
            size: 10,
            at: 0,
            relationship: RelationshipState::Established,
            counters: SenderCounters::default(),
        };
        assert_eq!(p.check(&view), Err((Stage::Envelope, "no-p1".into())));
        let ok = cz_tsp::stage_one::EnvelopePolicy::with_rules(vec![Rule {
            id: "block-mallory".into(),
            stage: Stage::Envelope,
            deny: Cond::Fact {
                pred: cz_policy::catalogue::BLOCKED.into(),
                who: Subject::Sender,
            },
        }]);
        assert_eq!(ok.check(&view), Ok(()));
    }

    #[test]
    fn envelope_view_is_identical_for_both_custodies() {
        let w = World::new();
        let b = bob();
        let sender = w.sender(&b);
        let p = payload(&b, &msg(&b.did, "create", &["thread"]), None);
        let views: Vec<EnvelopeView> = [Custody::Node, Custody::Owner]
            .into_iter()
            .map(|c| {
                let s = seal_for(c, &sender, &w.owner.public(), &w.node.public(), &p).unwrap();
                match w.relay(&s.bytes).unwrap() {
                    Received::Open(o) => o.view,
                    Received::Held(h) => h.view,
                    other => panic!("{other:?}"),
                }
            })
            .collect();
        assert_eq!(views[0].sender, views[1].sender);
        assert_eq!(views[0].sealed_to, Custody::Node);
        assert_eq!(views[1].sealed_to, Custody::Owner);
        assert_eq!(views[0].at, views[1].at);
    }

    fn compiled(doc: &str) -> cz_policy::CompiledPolicy {
        let mut v: serde_json::Value = serde_json::from_str(doc).unwrap();
        v["@context"] = cz_policy::POLICY_CONTEXT.into();
        v["type"] = cz_policy::POLICY_TYPE.into();
        cz_policy::compile(
            &serde_json::from_value(v).unwrap(),
            &cz_policy::Catalogue::builtin(),
        )
        .unwrap()
    }
}
