//! The relay refuses routed traffic once the owner's re-resolved document drops it
//! (identity-resolution "Routes are published in the owner document").
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_crypto::seal::SealPrivateKey;
use cz_identity::{OwnerLog, OwnerLogInput, ROUTE_NOT_CURRENT, Role};
use cz_model::Stage;
use cz_resolve::{Resolver, ResolverConfig, check_route};

const RELAY: &str = "did:web:relay.example";
const LOG: &str = "https://example.com/alice/did.jsonl";

// @tg: verifies:: [[openspec:identity-resolution#Routes are published in the owner document#Owner moves away]]
#[test]
fn routes_published_owner_moves_away() {
    let update = composite(1);
    let assertion = composite(2).public_key();
    let (mut log, next) = OwnerLog::create_hybrid(
        &OwnerLogInput {
            location: "example.com:alice",
            version_time: t("2027-01-01T00:00:00Z"),
            update_key: &update,
            assertion_key: &assertion,
        },
        &SealPrivateKey::from_seed(&[3; 32]).public_key(),
        &mut rng(5),
    )
    .unwrap();
    let next = log
        .publish_route(&next, &[RELAY], t("2027-01-02T00:00:00Z"), &mut rng(6))
        .unwrap();
    let did = log.did().to_string();
    let fetch = MockFetch::new();
    fetch.set(LOG, Serve::Body(log.to_jsonl()));
    let relay = Resolver::new(&fetch, ResolverConfig::default());
    let t0 = ms("2027-01-03T00:00:00Z");
    let owner = relay.resolve(&did, Role::Owner, t0).unwrap();
    assert_eq!(check_route(&owner, RELAY), Ok(()));
    // The owner moves away: a later version drops the relay from the route.
    log.drop_route(&next, t("2027-01-03T00:00:10Z"), &mut rng(7))
        .unwrap();
    fetch.set(LOG, Serve::Body(log.to_jsonl()));
    // Until the relay re-resolves, it judges on what it resolved.
    let cached = relay.resolve(&did, Role::Owner, t0 + 1000).unwrap();
    assert!(cached.from_cache);
    assert_eq!(check_route(&cached, RELAY), Ok(()));
    // After the TTL it re-resolves and refuses new routed messages for that owner.
    let fresh = relay.resolve(&did, Role::Owner, t0 + 300_000).unwrap();
    assert!(!fresh.from_cache);
    assert_eq!(fresh.new_versions, 1);
    let refusal = check_route(&fresh, RELAY).unwrap_err();
    assert_eq!(refusal.stage, Stage::Envelope);
    assert_eq!(refusal.rule, ROUTE_NOT_CURRENT);
    assert_eq!(refusal.rule, "route-not-current");
    // A relay the route never named is refused too.
    assert!(check_route(&owner, "did:web:other.example").is_err());
}
