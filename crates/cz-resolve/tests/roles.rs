//! The resolver checks the role before anything else, and resolves `did:peer:2` locally
//! (identity-resolution "DID methods follow the role").
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_identity::{DidMethod, IdentityError, PeerDid, Role};
use cz_resolve::{Resolved, Resolver, ResolverConfig};

#[test]
fn roles_resolver_refuses_owner_on_did_key_without_a_request() {
    let fetch = MockFetch::new();
    let r = Resolver::new(&fetch, ResolverConfig::default());
    let err = r
        .resolve(
            "did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG",
            Role::Owner,
            ms("2027-01-01T00:00:00Z"),
        )
        .unwrap_err();
    assert_eq!(
        err,
        IdentityError::UnsupportedDidMethod {
            method: "key".into(),
            role: "owner"
        }
    );
    assert_eq!(fetch.count(), 0);
}

// @tg: verifies:: [[openspec:identity-resolution#DID methods follow the role#Agent on did:peer:2]]
#[test]
fn roles_agent_on_did_peer_2_resolves_without_network() {
    let agent = PeerDid::generate(&mut rng(7));
    assert!(agent.did().starts_with("did:peer:2.Vz"));
    assert!(agent.did().contains(".Ez"));
    let fetch = MockFetch::new();
    let r = Resolver::new(&fetch, ResolverConfig::default());
    let now = ms("2027-01-01T00:00:00Z");
    let res = r.resolve(agent.did(), Role::Agent, now).unwrap();
    assert_eq!(res.method, DidMethod::Peer2);
    assert!(res.first_use);
    let Resolved::Peer(doc) = &res.resolved else {
        panic!("not a peer document")
    };
    assert_eq!(doc["id"], agent.did());
    // As a TSP sender, again much later: still no request.
    let again = r
        .resolve(agent.did(), Role::Agent, now + 10 * 86_400_000)
        .unwrap();
    assert!(!again.first_use);
    assert_eq!(fetch.count(), 0, "no network request for did:peer:2");
}
