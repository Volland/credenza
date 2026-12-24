//! `CredenzaTSPRoute` services in the owner's document (identity-resolution "Routes are published
//! in the owner document", design D7).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_crypto::seal::SealPrivateKey;
use cz_identity::{
    CREDENZA_TSP_ROUTE, OwnerLog, OwnerLogInput, check_extends, route_names, route_of,
    route_service,
};
use serde_json::json;

const RELAY: &str = "did:web:relay.example";

// @tg: verifies:: [[openspec:identity-resolution#Routes are published in the owner document#Route after onboarding]]
#[test]
fn routes_published_on_onboarding() {
    let update = composite(1);
    let assertion = composite(2).public_key();
    let (mut log, next) = OwnerLog::create_hybrid(
        &OwnerLogInput {
            location: "owner.example.com:alice",
            version_time: t("2027-01-01T00:00:00Z"),
            update_key: &update,
            assertion_key: &assertion,
        },
        &SealPrivateKey::from_seed(&[3; 32]).public_key(),
        &mut rng(5),
    )
    .unwrap();
    let before = log.verified().clone();
    assert_eq!(route_of(&before.latest().unwrap().document), None);
    // Onboarding to the relay adds a new DID version with the route.
    let next = log
        .publish_route(&next, &[RELAY], t("2027-02-01T00:00:00Z"), &mut rng(6))
        .unwrap();
    let after = log.verified().clone();
    assert_eq!(after.versions().len(), 2);
    assert_eq!(check_extends(&before, &after), Ok(1));
    let doc = &after.latest().unwrap().document;
    assert_eq!(route_of(doc), Some(vec![RELAY.to_string()]));
    assert!(route_names(doc, RELAY));
    let did = log.did().to_string();
    assert_eq!(doc["service"], json!([route_service(&did, &[RELAY])]));
    assert_eq!(doc["service"][0]["type"], CREDENZA_TSP_ROUTE);
    assert_eq!(
        doc["service"][0]["serviceEndpoint"]["route"],
        json!([RELAY])
    );
    // The log, served and verified again, still carries it (and only one route).
    let next = log
        .publish_route(
            &next,
            &["did:web:relay2.example"],
            t("2027-03-01T00:00:00Z"),
            &mut rng(7),
        )
        .unwrap();
    let doc = &log.verified().latest().unwrap().document;
    assert_eq!(doc["service"].as_array().unwrap().len(), 1);
    assert!(!route_names(doc, RELAY));
    log.drop_route(&next, t("2027-04-01T00:00:00Z"), &mut rng(8))
        .unwrap();
    let doc = &log.verified().latest().unwrap().document;
    assert_eq!(route_of(doc), None);
    assert!(doc.get("service").is_none());
    let reloaded = OwnerLog::from_jsonl(&log.to_jsonl(), now()).unwrap();
    assert_eq!(reloaded.verified().versions().len(), 4);
}

#[test]
fn routes_published_shape_is_strict() {
    let did = "did:webvh:QmPEQVM1JPTyrvEgBcDXwjK4TeyLGSX1PxjgyeAisdWM1p:example.com";
    for bad in [
        json!({"id": did, "service": [{"type": "TSPRoute", "serviceEndpoint": {"route": [RELAY]}}]}),
        json!({"id": did, "service": [{"type": CREDENZA_TSP_ROUTE, "serviceEndpoint": {"route": []}}]}),
        json!({"id": did, "service": [{"type": CREDENZA_TSP_ROUTE, "serviceEndpoint": {"route": [1]}}]}),
        json!({"id": did, "service": [{"type": CREDENZA_TSP_ROUTE, "serviceEndpoint": "https://x"}]}),
        json!({"id": did}),
    ] {
        assert_eq!(route_of(&bad), None, "{bad}");
    }
}
