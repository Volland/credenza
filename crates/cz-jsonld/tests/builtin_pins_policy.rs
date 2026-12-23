//! The built-in policy context `urn:credenza:context:policy:v1` (m1-protocols-grants-policy task
//! 1.3, design D27): pinned by the SHA-256 of its bytes, served by the built-in store, and enough
//! to expand a policy document.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use cz_jsonld::{
    BUILTIN_CONTEXTS, BuiltinStore, ContextStore, Limits, PinManifest, expand, sha256,
};
use wasm_bindgen_test::wasm_bindgen_test;

const POLICY_V1: &str = "urn:credenza:context:policy:v1";

#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn builtin_pins_policy() {
    let (_, bytes, pin) = BUILTIN_CONTEXTS
        .iter()
        .find(|(u, _, _)| *u == POLICY_V1)
        .expect("policy context is built in");
    assert_eq!(&sha256(bytes), pin);
    assert_eq!(PinManifest::builtin().get(POLICY_V1), Some(pin));
    assert_eq!(BuiltinStore.get(POLICY_V1).as_deref(), Some(*bytes));
}

#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn builtin_pins_policy_expands_a_document() {
    let doc = br#"{
        "@context": "urn:credenza:context:policy:v1",
        "type": "PolicyDocument",
        "rules": [
            {"id": "no-strangers", "stage": "envelope", "deny": {"fact": {"pred": "blocked", "who": "sender"}}},
            {"id": "notify", "stage": "post", "when": "always", "effect": {"notify": {}}}
        ],
        "trustedIssuers": ["did:example:issuer"],
        "relationships": {"mode": "ownerApproved"},
        "delegation": {"maxDepth": 3}
    }"#;
    let ds = expand(
        doc,
        &BuiltinStore,
        &PinManifest::builtin(),
        &Limits::default(),
    )
    .unwrap();
    let text = format!("{ds:?}");
    assert!(
        text.contains("urn:credenza:policy#PolicyDocument"),
        "{text}"
    );
    assert!(text.contains("urn:credenza:policy#deny"), "{text}");
    assert!(text.contains("no-strangers"), "{text}");
    assert!(text.contains("did:example:issuer"), "{text}");
}
