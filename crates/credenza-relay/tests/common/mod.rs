//! Shared relay fixtures: an owner onboarded with a node delegation over protocol P, P installed,
//! and a sender that is an accepted peer.
#![allow(dead_code)]

use credenza::{
    CompositeKey, DidSource, GrantSpec, OwnerDid, XWingKey, data_cid, peer_did, protocol_hash,
    signed_grant_write, signed_message,
};
use credenza_relay::Relay;
use credenza_relay::onboard::{OnboardOutcome, OnboardRequest};
use credenza_relay::tenants::FixedNow;
use cz_ingest::{IngestOutcome, OwnerSignature, SignedMessage};
use cz_model::Custody;
use cz_model::relationship::{Actor, Event, Mode};
use cz_store::NodeTime;

pub const NOW: i64 = 1_800_000_000_000;
pub const NODE: &str = "did:webvh:QmNode:relay.example";
pub const P_URI: &str = "https://example.org/p";

/// P: `thread` anyone may create; `closed` no one but the owner; both `custody: node`.
pub fn p_doc() -> String {
    format!(
        r#"{{"@context": "urn:credenza:context:protocol:v1", "type": "CredenzaProtocol",
  "uri": "{P_URI}", "structure": {{
    "thread": {{"$actions": [{{"who": "anyone", "can": ["create"]}}],
               "dataFormats": ["application/json"], "custody": "node"}},
    "closed": {{"$actions": [], "dataFormats": ["application/json"], "custody": "node"}}}}}}"#
    )
}

/// A signed `create` by `author` at `path` of protocol `(uri, hash)`.
pub fn write(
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

pub fn from(sender: &str, payload: Vec<u8>) -> SignedMessage {
    SignedMessage {
        payload,
        sender: Some(sender.to_string()),
        sealed_to: Custody::Node,
        presentation: None,
    }
}

pub struct Hosted {
    pub relay: Relay,
    pub owner: String,
    pub key: CompositeKey,
    pub p: String,
    pub sender: String,
    pub sender_key: CompositeKey,
}

/// An owner hosted on a relay, with P installed and a sender accepted.
pub struct Owner {
    pub owner: String,
    pub key: CompositeKey,
    pub p: String,
    pub sender: String,
    pub sender_key: CompositeKey,
}

impl Owner {
    /// A sender message at `path` of P.
    pub fn sender_message(&self, path: &str, body: &str) -> SignedMessage {
        from(
            &self.sender,
            write(
                &self.sender_key,
                &self.sender,
                (P_URI, &self.p),
                path,
                body.as_bytes(),
                "application/json",
            ),
        )
    }
}

impl Hosted {
    /// A sender message at `path` of P.
    pub fn sender_message(&self, path: &str, body: &str) -> SignedMessage {
        from(
            &self.sender,
            write(
                &self.sender_key,
                &self.sender,
                (P_URI, &self.p),
                path,
                body.as_bytes(),
                "application/json",
            ),
        )
    }
}

/// A relay under `dir` hosting one owner, onboarded with a delegation over P, P installed and
/// a sender accepted.
pub fn hosted(dir: &std::path::Path) -> Hosted {
    let relay = Relay::open(dir, NODE, "https://relay.example/tsp").unwrap();
    let o = onboard_owner(&relay, "alice.example.org");
    Hosted {
        relay,
        owner: o.owner,
        key: o.key,
        p: o.p,
        sender: o.sender,
        sender_key: o.sender_key,
    }
}

/// Onboards an owner at `host` on `relay` with a delegation over P, installs P and accepts a
/// fresh sender.
pub fn onboard_owner(relay: &Relay, host: &str) -> Owner {
    let key = CompositeKey::generate().unwrap();
    let did = OwnerDid::create(
        host,
        &key,
        &CompositeKey::generate().unwrap(),
        &XWingKey::generate().unwrap(),
        NOW,
    )
    .unwrap();
    let (owner, log) = (did.did(), did.log());
    let p = protocol_hash(&p_doc()).unwrap();
    let sig = key
        .sign(&DidSource::webvh(&log, None).import_request().unwrap())
        .unwrap();
    let spec = GrantSpec {
        issuer: owner.clone(),
        grantee: NODE.to_owned(),
        scope_json: format!(
            r#"{{"protocol":"{p}","protocolPath":[],"actions":["process","read"],
                 "validFrom":"2027-01-01T00:00:00Z"}}"#
        ),
        parent: None,
    };
    let (_, delegation) = signed_grant_write(&key, &spec, NOW + 10).unwrap();
    let out = relay
        .onboard(
            &OnboardRequest {
                sender: &owner,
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
    let install = write(
        &key,
        &owner,
        (cz_protocol::PROTOCOLS_URI, cz_protocol::PROTOCOLS_HASH),
        cz_protocol::system::PROTOCOL_PATH,
        p_doc().as_bytes(),
        cz_protocol::system::PROTOCOL_MEDIA_TYPE,
    );
    let out = relay
        .receive(&owner, from(&owner, install), NodeTime(NOW + 110))
        .unwrap();
    assert!(matches!(out, IngestOutcome::Admitted { .. }), "{out:?}");
    let sender_key = CompositeKey::generate().unwrap();
    let sender = peer_did(&sender_key.public_multikey()).unwrap();
    let import_sig = key
        .sign(&DidSource::peer(&sender).import_request().unwrap())
        .unwrap();
    let tenant = relay.tenant(&owner).unwrap();
    tenant.write(&FixedNow(NOW + 120), |store, at| {
        let out = cz_ingest::import_did(
            store,
            &OwnerSignature {
                signer: &owner,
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
        let book = cz_relationship::machine::new_book(&owner, Mode::Auto, false, 1000);
        let e = Event::RecvRequest {
            peer: sender.clone(),
            auth_ok: true,
            vp_ok: None,
            outer: None,
        };
        let (after, r) =
            cz_relationship::step(&book, Actor::Owner, u64::try_from(at.0).unwrap(), &e);
        cz_relationship::store::record(store, Actor::Owner, &e, &book, &after, &r).unwrap();
    });
    drop(tenant);
    Owner {
        owner,
        key,
        p,
        sender,
        sender_key,
    }
}
