//! The relay never holds owner keys (m2-relay-relationships task 5.10).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use credenza::{CompositeKey, DidSource, GrantSpec, OwnerDid, XWingKey, signed_grant_write};
use credenza_relay::Relay;
use credenza_relay::keystore::{KeyPurpose, NodeKeystore};
use credenza_relay::onboard::{OnboardOutcome, PAYLOAD_MALFORMED};
use cz_model::Stage;
use cz_store::{NodeTime, StoreName};

const NOW: i64 = 1_800_000_000_000;
const NODE: &str = "did:web:relay.example";
const ENDPOINT: &str = "https://relay.example/tsp";

struct Owner {
    key: CompositeKey,
    vid: String,
    log: Vec<u8>,
}

fn owner(i: usize) -> Owner {
    let key = CompositeKey::generate().unwrap();
    let did = OwnerDid::create(
        &format!("owner{i}.example.org"),
        &key,
        &CompositeKey::generate().unwrap(),
        &XWingKey::generate().unwrap(),
        NOW,
    )
    .unwrap();
    Owner {
        vid: did.did(),
        log: did.log(),
        key,
    }
}

/// The `onboard` wire payload of `o`, with `extra` fields added.
fn payload(o: &Owner, extra: &[(&str, &str)]) -> Vec<u8> {
    let spec = GrantSpec {
        issuer: o.vid.clone(),
        grantee: NODE.to_owned(),
        scope_json:
            r#"{"protocol":"zQmeNXgSfpqY2KKEhgGz8XuKkaCQz55dzbW4aoSoSRK1Shc","protocolPath":[],
                        "actions":["process","read"],"validFrom":"2027-01-01T00:00:00Z"}"#
                .to_owned(),
        parent: None,
    };
    let (_, write) = signed_grant_write(&o.key, &spec, NOW + 10).unwrap();
    let sig = o
        .key
        .sign(&DidSource::webvh(&o.log, None).import_request().unwrap())
        .unwrap();
    let mut v = serde_json::json!({
        "didLog": cz_ingest::encode_base64url(&o.log),
        "importSignature": sig,
        "grantWrite": cz_ingest::encode_base64url(&write),
    });
    for (k, x) in extra {
        v[*k] = (*x).into();
    }
    serde_json::to_vec(&v).unwrap()
}

// @tg: verifies:: [[openspec:relay-host#The relay never holds owner keys#Keystore audit]]
#[test]
fn no_owner_keys_in_the_keystore_after_onboarding_ten_owners() {
    let dir = tempfile::tempdir().unwrap();
    let keystore = NodeKeystore::generate(NODE, ENDPOINT).unwrap();
    let relay = Relay::open(dir.path(), keystore.node_vid(), ENDPOINT).unwrap();
    let mut owner_keys = Vec::new();
    for i in 0..10 {
        let o = owner(i);
        let out = relay
            .onboard_payload(&o.vid, true, &payload(&o, &[]), NodeTime(NOW + 100))
            .unwrap();
        assert!(matches!(out, OnboardOutcome::Hosted { .. }), "{out:?}");
        owner_keys.push(o.key.public_multikey());
    }
    let doc = serde_json::to_string(&keystore.document().unwrap()).unwrap();
    let listed = keystore.list();
    assert_eq!(
        listed.iter().map(|k| k.purpose).collect::<Vec<_>>(),
        [KeyPurpose::Author, KeyPurpose::Seal, KeyPurpose::Envelope]
    );
    for k in &listed {
        assert!(
            doc.contains(&k.public_multibase),
            "{:?} key is not in the node VID's DID document",
            k.purpose
        );
        assert!(
            !owner_keys.contains(&k.public_multibase),
            "an owner key in the keystore"
        );
    }
}

// @tg: verifies:: [[openspec:relay-host#The relay never holds owner keys#Owner key offered]]
#[test]
fn no_owner_keys_accepted_in_an_onboarding_payload() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::open(dir.path(), NODE, ENDPOINT).unwrap();
    let o = owner(0);
    for field in ["privateKey", "secretKeyMultibase", "ownerKey"] {
        let out = relay
            .onboard_payload(
                &o.vid,
                true,
                &payload(&o, &[(field, "zPRIVATE")]),
                NodeTime(NOW + 100),
            )
            .unwrap();
        assert_eq!(
            out,
            OnboardOutcome::Refused {
                stage: Stage::Admission,
                reason: PAYLOAD_MALFORMED.into()
            }
        );
        assert!(
            !relay
                .tenants()
                .host()
                .graph_path(&StoreName::for_vid(&o.vid))
                .exists(),
            "nothing is stored"
        );
        assert!(relay.system().registration(&o.vid).unwrap().is_none());
    }
    // the same payload without the extra field onboards
    let out = relay
        .onboard_payload(&o.vid, true, &payload(&o, &[]), NodeTime(NOW + 100))
        .unwrap();
    assert!(matches!(out, OnboardOutcome::Hosted { .. }), "{out:?}");
}

/// By construction: the relay's dependencies hold no owner-key type, and its source names none.
#[test]
fn no_owner_keys_by_type() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let deps = manifest.split("[dev-dependencies]").next().unwrap();
    for line in deps.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        assert!(
            !line.starts_with("credenza.") && !line.starts_with("credenza ="),
            "the facade (owner keys) is not a relay dependency"
        );
        assert!(
            !line.contains("keystore"),
            "no keystore crate but the relay's own: {line}"
        );
    }
    for entry in std::fs::read_dir(root.join("src")).unwrap() {
        let path = entry.unwrap().path();
        let src = std::fs::read_to_string(&path).unwrap();
        for needle in [
            "OwnerKey",
            "CompositeKey ",
            "KeyEncryptionKey",
            "import_wrapped",
        ] {
            assert!(!src.contains(needle), "{} names {needle}", path.display());
        }
    }
}
