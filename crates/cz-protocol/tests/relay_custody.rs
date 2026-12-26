//! On a relay, uncovered `node` types route as `owner`, but the system protocols stay `node`: the
//! relay holds them for the owner (ADR 0010, m2-relay-relationships task 5.5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use cz_model::Custody;
use cz_protocol::custody::relay_view;
use cz_protocol::system::system_protocols;

#[test]
fn system_protocols_keep_node_custody_without_a_delegation() {
    let system = system_protocols();
    assert!(!system.is_empty());
    for c in system {
        let v = relay_view(&c.protocol, "did:o", "did:node", &[], &[], 1);
        assert!(
            v.rules.iter().all(|t| t.custody == Custody::Node),
            "{} routed as owner custody",
            c.uri
        );
    }
}

#[test]
fn an_uncovered_node_type_routes_as_owner() {
    let mut p = system_protocols()[0].protocol.clone();
    p.hash = "zQmNotASystemProtocol".into();
    let v = relay_view(&p, "did:o", "did:node", &[], &[], 1);
    assert!(v.rules.iter().all(|t| t.custody == Custody::Owner));
}
