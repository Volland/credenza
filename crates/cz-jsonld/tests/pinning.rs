//! Context pinning (m0-pinned-jsonld tasks 3.1 and 4.4): contexts are trusted only when their
//! bytes hash to the pin held apart from the store; unpinned contexts are never fetched.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{EXAMPLES, MapStore, pins_with_examples};
use cz_jsonld::{
    BUILTIN_CONTEXTS, BuiltinStore, ContextStore, JsonLdError, Limits, PinManifest, expand, sha256,
};
use wasm_bindgen_test::wasm_bindgen_test;

const DOC: &[u8] = include_bytes!("vectors/eddsa-rdfc-2022/unsigned.json");

fn run(store: &dyn ContextStore, pins: &PinManifest) -> Result<cz_jsonld::Dataset, JsonLdError> {
    expand(DOC, store, pins, &Limits::default())
}

#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn builtin_pins_match_builtin_bytes() {
    for (url, bytes, pin) in BUILTIN_CONTEXTS {
        assert_eq!(&sha256(bytes), pin, "{url}");
        assert_eq!(BuiltinStore.get(url).as_deref(), Some(*bytes));
        assert_eq!(PinManifest::builtin().get(url), Some(pin));
    }
    assert!(run(&MapStore::with_examples(), &pins_with_examples()).is_ok());
}

// @tg: verifies:: [[openspec:pinned-jsonld#Contexts are pinned by hash#Tampered context]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn tampered_context() {
    let mut store = MapStore::with_examples();
    let tampered = store.docs[EXAMPLES].clone();
    let mut bytes = tampered;
    let at = bytes.iter().position(|&b| b == b'{').unwrap();
    bytes.insert(at + 1, b' ');
    store.docs.insert(EXAMPLES.into(), bytes);
    assert_eq!(
        run(&store, &pins_with_examples()),
        Err(JsonLdError::ContextMismatch {
            url: EXAMPLES.into()
        })
    );
}

// @tg: verifies:: [[openspec:pinned-jsonld#Contexts are pinned by hash#Store rewrites its own hash]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn store_rewrites_its_own_hash() {
    let mut store = MapStore::with_examples();
    let changed = String::from_utf8(store.docs[EXAMPLES].clone())
        .unwrap()
        .replace("credentials/examples#", "credentials/elsewhere#");
    assert_ne!(changed.as_bytes(), store.docs[EXAMPLES].as_slice());
    // The store updates its own record of the hash to match; the manifest is unchanged.
    store.put(EXAMPLES, changed.as_bytes());
    assert_eq!(store.claimed_hashes[EXAMPLES], sha256(changed.as_bytes()));
    assert_eq!(
        run(&store, &pins_with_examples()),
        Err(JsonLdError::ContextMismatch {
            url: EXAMPLES.into()
        })
    );
}

// @tg: verifies:: [[openspec:pinned-jsonld#Unknown contexts are rejected#Remote context]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn remote_context() {
    // Not pinned: the store even has the bytes, and nothing could fetch them anyway (no loader is
    // compiled in; CI also runs this test with the network denied).
    let store = MapStore::with_examples();
    assert_eq!(
        run(&store, &PinManifest::builtin()),
        Err(JsonLdError::UnknownContext {
            url: EXAMPLES.into()
        })
    );
    let doc = br#"{"@context": "https://example.com/ctx.jsonld", "@id": "urn:x", "p": 1}"#;
    assert_eq!(
        expand(doc, &store, &pins_with_examples(), &Limits::default()),
        Err(JsonLdError::UnknownContext {
            url: "https://example.com/ctx.jsonld".into()
        })
    );
    // Pinned but missing from the store: also unknown.
    assert_eq!(
        run(&MapStore::default(), &pins_with_examples()),
        Err(JsonLdError::UnknownContext {
            url: "https://www.w3.org/ns/credentials/v2".into()
        })
    );
}
