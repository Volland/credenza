//! The built-in grant context `urn:credenza:context:grants:v1` (m1-protocols-grants-policy task
//! 1.3, design D27): its bytes hash to its pin, and a grant credential expands with it.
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

const GRANTS_V1: &str = "urn:credenza:context:grants:v1";

#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn builtin_pins_grants() {
    let (_, bytes, pin) = BUILTIN_CONTEXTS
        .iter()
        .find(|(url, _, _)| *url == GRANTS_V1)
        .expect("grants context is built in");
    assert_eq!(&sha256(bytes), pin);
    assert_eq!(BuiltinStore.get(GRANTS_V1).as_deref(), Some(*bytes));
    assert_eq!(PinManifest::builtin().get(GRANTS_V1), Some(pin));
}

#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn builtin_pins_grants_expands_a_grant() {
    let doc = br#"{
        "@context": ["https://www.w3.org/ns/credentials/v2", "urn:credenza:context:grants:v1"],
        "type": ["VerifiableCredential", "CredenzaGrant"],
        "issuer": "did:example:owner",
        "credentialSubject": {"id": "did:example:agent"},
        "kind": "delegation",
        "parent": "zQmParent",
        "scope": {
            "protocol": "P1",
            "protocolPath": ["notes"],
            "actions": ["read", "create"],
            "validFrom": "2027-01-01T00:00:00Z",
            "mayDelegate": 1,
            "history": false,
            "conditions": {"t": "always"},
            "filter": {"t": "any"}
        }
    }"#;
    let ds = expand(
        doc,
        &BuiltinStore,
        &PinManifest::builtin(),
        &Limits::default(),
    )
    .unwrap();
    let text: Vec<String> = ds.quads().iter().map(ToString::to_string).collect();
    for p in [
        "kind",
        "parent",
        "scope",
        "protocolPath",
        "actions",
        "mayDelegate",
    ] {
        let iri = format!("<urn:credenza:grants#{p}>");
        assert!(text.iter().any(|q| q.contains(&iri)), "{p} not projected");
    }
}
