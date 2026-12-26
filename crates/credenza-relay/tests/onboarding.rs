//! Owners onboard over TSP with a node delegation (m2-relay-relationships task 5.4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use credenza::{CompositeKey, DidSource, GrantSpec, OwnerDid, XWingKey, signed_grant_write};
use credenza_relay::Relay;
use credenza_relay::onboard::{ONBOARD_INVALID, OnboardOutcome, OnboardRequest};
use cz_model::Stage;
use cz_store::{NodeTime, StoreName};

const NOW: i64 = 1_800_000_000_000;
const NODE: &str = "did:webvh:QmNode:relay.example";
const ENDPOINT: &str = "https://relay.example/tsp";
/// A node-custody protocol hash `P` the owner delegates.
const P: &str = "zQmeNXgSfpqY2KKEhgGz8XuKkaCQz55dzbW4aoSoSRK1Shc";

struct Owner {
    key: CompositeKey,
    log: Vec<u8>,
    vid: String,
}

impl Owner {
    fn new(host: &str) -> Owner {
        let key = CompositeKey::generate().unwrap();
        let did = OwnerDid::create(
            host,
            &key,
            &CompositeKey::generate().unwrap(),
            &XWingKey::generate().unwrap(),
            NOW,
        )
        .unwrap();
        Owner {
            log: did.log(),
            vid: did.did(),
            key,
        }
    }

    fn import_signature(&self) -> String {
        let req = DidSource::webvh(&self.log, None).import_request().unwrap();
        self.key.sign(&req).unwrap()
    }

    /// A delegation from `issuer` (signed with `key`) to `grantee` with `actions`.
    fn grant(key: &CompositeKey, issuer: &str, grantee: &str, actions: &str, at: i64) -> Vec<u8> {
        let spec = GrantSpec {
            issuer: issuer.to_owned(),
            grantee: grantee.to_owned(),
            scope_json: format!(
                r#"{{"protocol":"{P}","protocolPath":["thread"],"actions":{actions},
                     "validFrom":"2027-01-01T00:00:00Z"}}"#
            ),
            parent: None,
        };
        signed_grant_write(key, &spec, at).unwrap().1
    }

    fn delegation(&self, at: i64) -> Vec<u8> {
        Owner::grant(&self.key, &self.vid, NODE, r#"["process","read"]"#, at)
    }

    fn request<'a>(&'a self, sig: &'a str, grant_write: Vec<u8>) -> OnboardRequest<'a> {
        OnboardRequest {
            sender: &self.vid,
            related: true,
            did_log: &self.log,
            witness: None,
            import_signature: sig,
            grant_write,
        }
    }
}

fn graph_exists(relay: &Relay, vid: &str) -> bool {
    relay
        .tenants()
        .host()
        .graph_path(&StoreName::for_vid(vid))
        .exists()
}

/// Owner graph files (SQLite's `-wal`/`-shm` sidecars not counted).
fn graph_files(relay: &Relay) -> usize {
    std::fs::read_dir(relay.root().join("owners").join("graphs"))
        .map(|d| {
            d.filter(|e| {
                let n = e
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .to_string();
                !n.ends_with("-wal") && !n.ends_with("-shm") && !n.ends_with("-journal")
            })
            .count()
        })
        .unwrap_or(0)
}

// @tg: verifies:: [[openspec:relay-host#Owners onboard over TSP with a node delegation#Successful onboarding]]
#[test]
fn onboarding_succeeds_with_a_delegation() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::open(dir.path(), NODE, ENDPOINT).unwrap();
    let alice = Owner::new("alice.example.org");
    let sig = alice.import_signature();
    let out = relay
        .onboard(
            &alice.request(&sig, alice.delegation(NOW + 10)),
            NodeTime(NOW + 100),
        )
        .unwrap();
    let OnboardOutcome::Hosted {
        endpoint,
        grant_id,
        created,
    } = out
    else {
        panic!("{out:?}");
    };
    assert!(created);
    assert_eq!(endpoint, relay.endpoint_of(&alice.vid));
    assert!(endpoint.starts_with(ENDPOINT));
    assert!(graph_exists(&relay, &alice.vid));
    let reg = relay.system().registration(&alice.vid).unwrap().unwrap();
    assert_eq!(reg.grant_id, grant_id);
    assert_eq!(reg.onboarded_at, NOW + 100);
    // the grant is stored under credenza:grants in the owner's file
    let t = relay.tenant(&alice.vid).unwrap();
    let grants = cz_ingest::stored_grants(t.store()).unwrap();
    assert!(grants.iter().any(|g| g.id == grant_id), "{grants:?}");
    assert_eq!(
        relay.system().route(&alice.vid).unwrap().as_deref(),
        Some(alice.vid.as_str())
    );
}

// @tg: verifies:: [[openspec:relay-host#Owners onboard over TSP with a node delegation#Grant not issued by the owner]]
#[test]
fn onboarding_refuses_a_grant_not_issued_by_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::open(dir.path(), NODE, ENDPOINT).unwrap();
    let alice = Owner::new("alice.example.org");
    let mallory = Owner::new("mallory.example.org");
    let sig = alice.import_signature();
    let refused = OnboardOutcome::Refused {
        stage: Stage::Admission,
        reason: ONBOARD_INVALID.into(),
    };
    for write in [
        // issued by someone else
        mallory.delegation(NOW + 10),
        // to someone other than the node VID
        Owner::grant(
            &alice.key,
            &alice.vid,
            "did:web:other.example",
            r#"["process","read"]"#,
            NOW + 10,
        ),
        // without read
        Owner::grant(&alice.key, &alice.vid, NODE, r#"["process"]"#, NOW + 10),
        // not a grant write at all
        b"{}".to_vec(),
    ] {
        let out = relay
            .onboard(&alice.request(&sig, write), NodeTime(NOW + 100))
            .unwrap();
        assert_eq!(out, refused);
        assert!(!graph_exists(&relay, &alice.vid), "no file is created");
    }
    // a bad import signature fails after the file was created: it is removed again
    let out = relay
        .onboard(
            &alice.request("uBAD", alice.delegation(NOW + 10)),
            NodeTime(NOW + 100),
        )
        .unwrap();
    assert_eq!(out, refused);
    assert!(!graph_exists(&relay, &alice.vid));
    assert_eq!(graph_files(&relay), 0);
    // no relationship: refused
    let mut req = alice.request(&sig, alice.delegation(NOW + 10));
    req.related = false;
    assert_eq!(relay.onboard(&req, NodeTime(NOW + 100)).unwrap(), refused);
    assert!(relay.system().registration(&alice.vid).unwrap().is_none());
}

// @tg: verifies:: [[openspec:relay-host#Owners onboard over TSP with a node delegation#Repeated onboarding]]
#[test]
fn onboarding_again_keeps_the_file_and_stores_the_new_grant() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::open(dir.path(), NODE, ENDPOINT).unwrap();
    let alice = Owner::new("alice.example.org");
    let sig = alice.import_signature();
    let first = relay
        .onboard(
            &alice.request(&sig, alice.delegation(NOW + 10)),
            NodeTime(NOW + 100),
        )
        .unwrap();
    let OnboardOutcome::Hosted { grant_id: g1, .. } = first else {
        panic!("{first:?}");
    };
    let before = relay.tenant(&alice.vid).unwrap().store().last_t().unwrap();
    let second = relay
        .onboard(
            &alice.request(&sig, alice.delegation(NOW + 20)),
            NodeTime(NOW + 200),
        )
        .unwrap();
    let OnboardOutcome::Hosted {
        grant_id: g2,
        created,
        ..
    } = second
    else {
        panic!("{second:?}");
    };
    assert!(!created, "no second file");
    assert_ne!(g1, g2);
    assert_eq!(graph_files(&relay), 1);
    let t = relay.tenant(&alice.vid).unwrap();
    assert!(
        t.store().last_t().unwrap() > before,
        "the existing file was kept and written"
    );
    let grants = cz_ingest::stored_grants(t.store()).unwrap();
    assert!(grants.iter().any(|g| g.id == g1) && grants.iter().any(|g| g.id == g2));
    let reg = relay.system().registration(&alice.vid).unwrap().unwrap();
    assert_eq!(reg.grant_id, g2);
    assert_eq!(
        reg.onboarded_at,
        NOW + 100,
        "onboarding time is the first one"
    );
}

// The facade builds the payloads the relay takes (task 7.1): `OwnerDid::onboard_payload` is the
// closed `onboard` wire form, and `OwnerDid::offboard_payload` the revocation that offboards.
#[test]
fn onboarding_from_the_facade_payloads() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::open(dir.path(), NODE, ENDPOINT).unwrap();
    let key = CompositeKey::generate().unwrap();
    let did = OwnerDid::create(
        "facade.example.org",
        &key,
        &CompositeKey::generate().unwrap(),
        &XWingKey::generate().unwrap(),
        NOW,
    )
    .unwrap();
    let delegation = GrantSpec {
        issuer: did.did(),
        grantee: NODE.to_owned(),
        scope_json: format!(
            r#"{{"protocol":"{P}","protocolPath":[],"actions":["process","read"],
                 "validFrom":"2027-01-01T00:00:00Z"}}"#
        ),
        parent: None,
    };
    // a delegation issued by someone else is not this owner's to send
    let stranger = GrantSpec {
        issuer: "did:webvh:QmOther:other.example.org".to_owned(),
        ..delegation.clone()
    };
    assert!(did.onboard_payload(&key, &stranger, NOW + 10).is_err());

    let payload = did.onboard_payload(&key, &delegation, NOW + 10).unwrap();
    let out = relay
        .onboard_payload(&did.did(), true, &payload, NodeTime(NOW + 100))
        .unwrap();
    let OnboardOutcome::Hosted { grant_id, .. } = out else {
        panic!("{out:?}")
    };
    let out = relay
        .offboard(
            &credenza_relay::offboard::OffboardRequest {
                sender: &did.did(),
                revocation_write: did.offboard_payload(&key, &grant_id, NOW + 200).unwrap(),
            },
            NodeTime(NOW + 200),
        )
        .unwrap();
    assert!(
        matches!(
            out,
            credenza_relay::offboard::OffboardOutcome::Offboarded { .. }
        ),
        "{out:?}"
    );
}
