//! Node-custody processing is bounded by the delegation grant (m2-relay-relationships task 5.5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use credenza::{
    CompositeKey, DidSource, GrantSpec, OwnerDid, XWingKey, data_cid, peer_did, protocol_hash,
    signed_grant_write, signed_message,
};
use credenza_relay::Relay;
use credenza_relay::onboard::{OnboardOutcome, OnboardRequest};
use credenza_relay::serve::{NO_AUTHORITY, ReadOutcome};
use cz_ingest::{IngestOutcome, OwnerSignature, SignedMessage};
use cz_model::{Custody, Stage};
use cz_store::{Cid, NodeTime};

const NOW: i64 = 1_800_000_000_000;
const NODE: &str = "did:webvh:QmNode:relay.example";

fn protocol(uri: &str) -> String {
    format!(
        r#"{{"@context": "urn:credenza:context:protocol:v1", "type": "CredenzaProtocol",
  "uri": "{uri}", "structure": {{
    "thread": {{"$actions": [{{"who": "anyone", "can": ["create"]}}],
               "dataFormats": ["application/json"], "custody": "node"}}}}}}"#
    )
}

/// A signed write by `author` (key `key`) at path `path` of protocol `(uri, hash)`.
fn write(
    key: &CompositeKey,
    author: &str,
    proto: (&str, &str),
    path: &str,
    data: &[u8],
    format: &str,
) -> Vec<u8> {
    let m = serde_json::json!({
        "op": "create",
        "author": author,
        "protocol": {"uri": proto.0, "hash": proto.1},
        "path": [path],
        "dateCreated": "2027-01-15T08:00:00Z",
        "dataCid": data_cid(data),
        "dataFormat": format,
    })
    .to_string();
    signed_message(&m, &key.sign_message(&m).unwrap(), Some(data)).unwrap()
}

fn from(sender: &str, payload: Vec<u8>) -> SignedMessage {
    SignedMessage {
        payload,
        sender: Some(sender.to_string()),
        sealed_to: Custody::Node,
        presentation: None,
    }
}

fn record_of(out: &IngestOutcome) -> Cid {
    match out {
        IngestOutcome::Admitted { record, .. } => *record,
        o => panic!("not admitted: {o:?}"),
    }
}

fn grant(
    key: &CompositeKey,
    issuer: &str,
    grantee: &str,
    proto: &str,
    actions: &str,
    at: i64,
) -> (String, Vec<u8>) {
    let spec = GrantSpec {
        issuer: issuer.to_owned(),
        grantee: grantee.to_owned(),
        scope_json: format!(
            r#"{{"protocol":"{proto}","protocolPath":["thread"],"actions":{actions},
                 "validFrom":"2027-01-01T00:00:00Z"}}"#
        ),
        parent: None,
    };
    signed_grant_write(key, &spec, at).unwrap()
}

// @tg: verifies:: [[openspec:relay-host#Node-custody processing is bounded by the delegation grant#Protocol outside the delegation]]
// @tg: verifies:: [[openspec:relay-host#Node-custody processing is bounded by the delegation grant#Delegation revoked]]
#[test]
fn delegation_bound_protocol_scope_and_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::open(dir.path(), NODE, "https://relay.example/tsp").unwrap();
    // the owner, onboarded with a delegation over P only
    let key = CompositeKey::generate().unwrap();
    let did = OwnerDid::create(
        "alice.example.org",
        &key,
        &CompositeKey::generate().unwrap(),
        &XWingKey::generate().unwrap(),
        NOW,
    )
    .unwrap();
    let (alice, log) = (did.did(), did.log());
    let (p_doc, q_doc) = (
        protocol("https://example.org/p"),
        protocol("https://example.org/q"),
    );
    let (p, q) = (
        protocol_hash(&p_doc).unwrap(),
        protocol_hash(&q_doc).unwrap(),
    );
    let sig = key
        .sign(&DidSource::webvh(&log, None).import_request().unwrap())
        .unwrap();
    let (delegation_id, delegation) =
        grant(&key, &alice, NODE, &p, r#"["process","read"]"#, NOW + 10);
    let out = relay
        .onboard(
            &OnboardRequest {
                sender: &alice,
                related: true,
                did_log: &log,
                witness: None,
                import_signature: &sig,
                grant_write: delegation,
            },
            NodeTime(NOW + 100),
        )
        .unwrap();
    assert!(matches!(out, OnboardOutcome::Hosted { .. }), "{out:?}");

    // the owner installs P and Q, and imports a sender's DID and a reader's
    let installs = [(&p_doc, NOW + 110), (&q_doc, NOW + 111)];
    for (doc, t) in installs {
        let w = write(
            &key,
            &alice,
            (cz_protocol::PROTOCOLS_URI, cz_protocol::PROTOCOLS_HASH),
            cz_protocol::system::PROTOCOL_PATH,
            doc.as_bytes(),
            cz_protocol::system::PROTOCOL_MEDIA_TYPE,
        );
        let out = relay.receive(&alice, from(&alice, w), NodeTime(t)).unwrap();
        record_of(&out);
    }
    let sender_key = CompositeKey::generate().unwrap();
    let sender = peer_did(&sender_key.public_multikey()).unwrap();
    let reader = "did:web:bob.example";
    let tenant = relay.tenant(&alice).unwrap();
    let request = DidSource::peer(&sender).import_request().unwrap();
    let import_sig = key.sign(&request).unwrap();
    tenant.write(
        &credenza_relay::tenants::FixedNow(NOW + 120),
        |store, at| {
            let out = cz_ingest::import_did(
                store,
                &OwnerSignature {
                    signer: &alice,
                    signature: &import_sig,
                },
                &cz_ingest::DidSource::Peer(&sender),
                at,
            )
            .unwrap();
            assert!(
                matches!(out, cz_ingest::ImportOutcome::Imported { .. }),
                "{out:?}"
            );
        },
    );
    // the sender is an accepted peer of the owner's book (auto mode, stepped by the owner's core)
    tenant.write(
        &credenza_relay::tenants::FixedNow(NOW + 125),
        |store, at| {
            use cz_model::relationship::{Actor, Event, Mode};
            let book = cz_relationship::machine::new_book(&alice, Mode::Auto, false, 1000);
            let e = Event::RecvRequest {
                peer: sender.clone(),
                auth_ok: true,
                vp_ok: None,
                outer: None,
            };
            let (after, r) =
                cz_relationship::step(&book, Actor::Owner, u64::try_from(at.0).unwrap(), &e);
            cz_relationship::store::record(store, Actor::Owner, &e, &book, &after, &r).unwrap();
        },
    );
    // the owner grants the reader `read` on P/thread
    let (reader_grant, w) = grant(&key, &alice, reader, &p, r#"["read"]"#, NOW + 130);
    record_of(
        &relay
            .receive(&alice, from(&alice, w), NodeTime(NOW + 130))
            .unwrap(),
    );

    let msg = |proto: (&str, &str), body: &str| {
        write(
            &sender_key,
            &sender,
            proto,
            "thread",
            body.as_bytes(),
            "application/json",
        )
    };
    // P is covered: projected and served
    let rec = record_of(
        &relay
            .receive(
                &alice,
                from(&sender, msg(("https://example.org/p", &p), r#"{"n":1}"#)),
                NodeTime(NOW + 200),
            )
            .unwrap(),
    );
    assert_eq!(
        relay
            .serve_read(&alice, reader, &reader_grant, &rec, NodeTime(NOW + 210))
            .unwrap(),
        ReadOutcome::Data(br#"{"n":1}"#.to_vec())
    );
    // Q is outside the delegation: a receipt, held for the owner, nothing projected
    let out = relay
        .receive(
            &alice,
            from(&sender, msg(("https://example.org/q", &q), r#"{"n":2}"#)),
            NodeTime(NOW + 220),
        )
        .unwrap();
    assert!(matches!(out, IngestOutcome::ReceiptOnly { .. }), "{out:?}");

    // the owner revokes the node delegation at node time 500
    let rev = cz_grants::RevocationDoc::of(&delegation_id).to_bytes();
    let w = write(
        &key,
        &alice,
        (cz_grants::GRANTS_PROTOCOL, cz_protocol::GRANTS_HASH),
        cz_grants::protocol::PATH_REVOCATION,
        &rev,
        cz_grants::GRANTS_MEDIA_TYPE,
    );
    record_of(
        &relay
            .receive(&alice, from(&alice, w), NodeTime(NOW + 500))
            .unwrap(),
    );
    // a node-custody message at 501 is held as receiptOnly
    let out = relay
        .receive(
            &alice,
            from(&sender, msg(("https://example.org/p", &p), r#"{"n":3}"#)),
            NodeTime(NOW + 501),
        )
        .unwrap();
    assert!(matches!(out, IngestOutcome::ReceiptOnly { .. }), "{out:?}");
    // a grantee read of a node-custody record at 502 is refused no-authority
    assert_eq!(
        relay
            .serve_read(&alice, reader, &reader_grant, &rec, NodeTime(NOW + 502))
            .unwrap(),
        ReadOutcome::Refused {
            stage: Stage::Admission,
            reason: NO_AUTHORITY.into()
        }
    );
}
