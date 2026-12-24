//! Grant proofs on the creation clock (identity-resolution "Credential proofs verify against the
//! key valid at creation", m2-tsp-identity design D3): the issuer key valid at `created`, never
//! later than receipt.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_grants::proof::{ASSERTION, KeyResolver, ProofFailure, verify_document};
use cz_identity::PublicKey;
use cz_ingest::IngestError;
use cz_model::Action;
use cz_store::NodeTime;

const AT_10: &str = "2027-01-10T00:00:00Z";

/// Agent A's history: K1 (composite 21) until node time 20, K2 (composite 22) from then on.
struct Rotating {
    rotated_at: NodeTime,
}

impl KeyResolver for Rotating {
    fn key_at(&self, vm: &str, at: NodeTime) -> Result<Option<PublicKey>, IngestError> {
        if !vm.ends_with("#key-1") {
            return Ok(None);
        }
        let seed = if at < self.rotated_at { 21 } else { 22 };
        Ok(Some(PublicKey::Composite(composite(seed).public_key())))
    }
}

fn agent(seed: u8) -> Party {
    Party {
        seed,
        key: composite(seed),
        did: "did:webvh:QmPEQVM1JPTyrvEgBcDXwjK4TeyLGSX1PxjgyeAisdWM1p:example.com:a".into(),
    }
}

// @tg: verifies:: [[openspec:identity-resolution#Credential proofs verify against the key valid at creation#Sub-grant presented after its issuer rotated]]
#[test]
fn created_clock_sub_grant_presented_after_issuer_rotated() {
    let keys = Rotating {
        rotated_at: at("2027-01-20T00:00:00Z"),
    };
    let presented = at("2027-01-30T00:00:00Z");
    let k1 = agent(21);
    let c = credential(
        &k1.did,
        &agent_b().did,
        scope(&["notes"], &[Action::Read], 0),
        None,
    );
    let sub = sign_at(&c, &k1, AT_10);
    assert_eq!(
        verify_document(&sub, &k1.did, ASSERTION, &keys, presented).unwrap(),
        Ok(true),
        "verifies against K1, valid at 10 in A's history"
    );
    // K2 cannot sign as of 10.
    let k2 = agent(22);
    let forged = sign_at(&c, &k2, AT_10);
    assert_eq!(
        verify_document(&forged, &k2.did, ASSERTION, &keys, presented).unwrap(),
        Ok(false)
    );
}

// @tg: verifies:: [[openspec:identity-resolution#Credential proofs verify against the key valid at creation#Future-dated proof]]
#[test]
fn created_clock_future_dated_grant_is_refused() {
    let keys = Rotating {
        rotated_at: at("2027-01-20T00:00:00Z"),
    };
    let k1 = agent(21);
    let c = credential(
        &k1.did,
        &agent_b().did,
        scope(&["notes"], &[Action::Read], 0),
        None,
    );
    let future = sign_at(&c, &k1, "2027-01-11T00:00:00Z");
    assert_eq!(
        verify_document(&future, &k1.did, ASSERTION, &keys, at(AT_10)).unwrap(),
        Err(ProofFailure::Malformed("ProofCreatedInFuture".into()))
    );
    // Through ingest: a grant created after its receipt is refused as malformed.
    let env = Env::new();
    let o = owner();
    let g = sign_at(
        &credential(
            &o.did,
            &agent_a().did,
            scope(&["notes"], &[Action::Read], 0),
            None,
        ),
        &o,
        "2027-01-16T00:00:00Z",
    );
    let out = env.send(grant_msg(&o, &g, None), &base(), T0);
    assert_eq!(
        refused(&out),
        (
            "grant-malformed".into(),
            Some("ProofCreatedInFuture".into())
        )
    );
}

fn at(s: &str) -> NodeTime {
    NodeTime(
        cz_identity::Timestamp::from_rfc3339(s)
            .unwrap()
            .unix_millis(),
    )
}
