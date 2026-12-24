//! DID methods by role (identity-resolution "DID methods follow the role", design D1).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

use cz_identity::{
    DidMethod, IdentityError, Role, WebDid, check_node_vid, check_role, method_name,
};

const WEBVH: &str = "did:webvh:QmPEQVM1JPTyrvEgBcDXwjK4TeyLGSX1PxjgyeAisdWM1p:example.com:alice";

// @tg: verifies:: [[openspec:identity-resolution#DID methods follow the role#Owner on did:key]]
#[test]
fn roles_owner_on_did_key_is_unsupported() {
    let err = check_role(
        "did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG",
        Role::Owner,
    )
    .unwrap_err();
    assert_eq!(
        err,
        IdentityError::UnsupportedDidMethod {
            method: "key".into(),
            role: "owner"
        }
    );
}

#[test]
fn roles_follow_the_role_table() {
    assert_eq!(check_role(WEBVH, Role::Owner), Ok(DidMethod::Webvh));
    assert_eq!(check_role(WEBVH, Role::Node), Ok(DidMethod::Webvh));
    assert_eq!(
        check_role("did:web:relay.example", Role::Node),
        Ok(DidMethod::Web)
    );
    // An allowed method in the wrong role.
    for (did, role, method) in [
        ("did:web:relay.example", Role::Owner, "web"),
        (WEBVH, Role::Agent, "webvh"),
        (WEBVH, Role::Pairwise, "webvh"),
        (
            "did:peer:0z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG",
            Role::Agent,
            "peer:0",
        ),
        ("did:ethr:0xabc", Role::Node, "ethr"),
    ] {
        assert_eq!(
            check_role(did, role),
            Err(IdentityError::UnsupportedDidMethod {
                method: method.into(),
                role: role.as_str()
            }),
            "{did} as {role:?}"
        );
    }
    assert_eq!(method_name("did:key:z6Mk"), "key");
    // A malformed DID of an allowed method is invalid, not unsupported.
    assert!(matches!(
        check_role("did:web:Relay.Example", Role::Node),
        Err(IdentityError::DidInvalid { .. })
    ));
}

// @tg: verifies:: [[openspec:identity-resolution#DID methods follow the role#Node VID on another domain]]
#[test]
fn roles_node_vid_on_another_domain() {
    assert_eq!(
        check_node_vid("did:web:other.example", "relay.example"),
        Err(IdentityError::NodeVidOffDomain {
            domain: "other.example".into()
        })
    );
    assert_eq!(
        check_node_vid("did:web:relay.example", "relay.example"),
        Ok(DidMethod::Web)
    );
    assert_eq!(
        check_node_vid("did:web:relay.example%3A8443:nodes:a", "RELAY.example"),
        Ok(DidMethod::Web)
    );
    // A node VID on did:webvh is checked on its host as well.
    assert_eq!(
        check_node_vid(WEBVH, "relay.example"),
        Err(IdentityError::NodeVidOffDomain {
            domain: "example.com".into()
        })
    );
    // The domain check never accepts another role's method.
    assert!(matches!(
        check_node_vid("did:key:z6Mk", "relay.example"),
        Err(IdentityError::UnsupportedDidMethod { role: "node", .. })
    ));
}

#[test]
fn roles_did_web_urls() {
    let url = |d: &str| WebDid::parse(d).unwrap().document_url();
    assert_eq!(
        url("did:web:relay.example.org"),
        "https://relay.example.org/.well-known/did.json"
    );
    assert_eq!(
        url("did:web:example.com:user:alice"),
        "https://example.com/user/alice/did.json"
    );
    assert_eq!(
        url("did:web:example.com%3A3000"),
        "https://example.com:3000/.well-known/did.json"
    );
    for bad in [
        "did:web:",
        "did:web:localhost",
        "did:web:192.168.0.1",
        "did:web:example.com:..",
        "did:web:example.com:a%2Fb",
        "did:web:example.com/path",
        "did:web:example.com%3A0",
        "did:web:-bad.example",
    ] {
        assert!(WebDid::parse(bad).is_err(), "{bad}");
    }
}
