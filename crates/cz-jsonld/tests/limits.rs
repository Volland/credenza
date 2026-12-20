//! Input and canonicalization bounds (m0-pinned-jsonld tasks 3.2, 3.3 and 4.4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{MapStore, pins_with_examples};
use cz_jsonld::{
    CanonHash, Dataset, JsonLdError, Limit, Limits, canonicalize, expand, parse_document,
};
use wasm_bindgen_test::wasm_bindgen_test;

const DOC: &[u8] = include_bytes!("vectors/eddsa-rdfc-2022/unsigned.json");

fn too_large(limit: Limit) -> Result<cz_jsonld::Dataset, JsonLdError> {
    Err(JsonLdError::InputTooLarge { limit })
}

#[test]
fn default_limits_are_documented() {
    assert_eq!(
        Limits::default(),
        Limits {
            max_bytes: 1 << 20,
            max_depth: 32,
            max_contexts: 16,
            max_quads: 100_000,
            max_hndq_calls: 10_000
        }
    );
}

// @tg: verifies:: [[openspec:pinned-jsonld#Inputs are bounded#Deeply nested document]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn deeply_nested_document() {
    let limits = Limits::default();
    // Object nesting, the costliest kind for json-ld's recursive expansion.
    let nested = |n: usize| {
        let mut d = String::from(r#"{"@context":{"@vocab":"urn:v#"},"@id":"urn:x","p":"#);
        d.push_str(&r#"{"p":"#.repeat(n));
        d.push('1');
        d.push_str(&"}".repeat(n));
        d.push('}');
        d
    };
    // Outer object + 31 levels: at the limit, accepted, on a 1 MiB wasm32 stack too; one more
    // level is refused before parsing.
    assert_eq!(limits.max_depth, 32);
    assert!(
        expand(
            nested(31).as_bytes(),
            &MapStore::default(),
            &pins_with_examples(),
            &limits
        )
        .is_ok()
    );
    assert_eq!(
        expand(
            nested(32).as_bytes(),
            &MapStore::default(),
            &pins_with_examples(),
            &limits
        ),
        too_large(Limit::Depth)
    );
    // Far deeper than any stack: still one bounded scan, no overflow.
    let deep = "[".repeat(1_000_000);
    assert_eq!(
        expand(
            deep.as_bytes(),
            &MapStore::default(),
            &pins_with_examples(),
            &limits
        ),
        too_large(Limit::Depth)
    );
}

// @tg: verifies:: [[openspec:pinned-jsonld#Inputs are bounded#Oversized document]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn oversized_document() {
    let limits = Limits {
        max_bytes: 1024,
        ..Limits::default()
    };
    // Valid JSON for the first 1024 bytes, garbage after: had the parser read past the limit it
    // would report invalid JSON, not the byte limit.
    let mut doc = br#"{"@id":"urn:x","urn:p":""#.to_vec();
    doc.resize(1024 - 2, b'a');
    doc.extend_from_slice(br#""}"#);
    assert_eq!(doc.len(), 1024);
    assert!(parse_document(&doc, &limits).is_ok());
    doc.extend_from_slice(b"\0\0garbage");
    assert_eq!(
        parse_document(&doc, &limits).map(|_| ()),
        Err(JsonLdError::InputTooLarge {
            limit: Limit::Bytes
        })
    );
    assert_eq!(
        expand(&doc, &MapStore::default(), &pins_with_examples(), &limits),
        too_large(Limit::Bytes)
    );
}

#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn too_many_contexts() {
    let store = MapStore::with_examples();
    let pins = pins_with_examples();
    // The vector loads two contexts (credentials v2 and examples v2).
    let two = Limits {
        max_contexts: 2,
        ..Limits::default()
    };
    assert!(expand(DOC, &store, &pins, &two).is_ok());
    let one = Limits {
        max_contexts: 1,
        ..Limits::default()
    };
    assert_eq!(expand(DOC, &store, &pins, &one), too_large(Limit::Contexts));
}

#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn too_many_quads() {
    let store = MapStore::with_examples();
    let pins = pins_with_examples();
    let eight = Limits {
        max_quads: 8,
        ..Limits::default()
    };
    assert_eq!(expand(DOC, &store, &pins, &eight).unwrap().quads().len(), 8);
    let seven = Limits {
        max_quads: 7,
        ..Limits::default()
    };
    assert_eq!(expand(DOC, &store, &pins, &seven), too_large(Limit::Quads));
}

fn nquads(text: &str) -> Dataset {
    Dataset::from_quads(
        oxttl::NQuadsParser::new()
            .for_slice(text.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap(),
    )
}

// @tg: verifies:: [[openspec:pinned-jsonld#Canonicalization is bounded#Poison dataset]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn poison_dataset() {
    // The RDFC-1.0 suite's negative poison test (test074): exponential without a bound.
    let poison = nquads(include_str!("suites/rdf-canon/tests/rdfc10/test074-in.nq"));
    let r = canonicalize(&poison, CanonHash::Sha256, &Limits::default());
    assert!(
        matches!(r, Err(JsonLdError::CanonicalizationLimit { calls: 10_000 })),
        "{r:?}"
    );
    // The suite's computable poison graphs finish under the default bound.
    let evil = nquads(include_str!("suites/rdf-canon/tests/rdfc10/test044-in.nq"));
    assert_eq!(
        canonicalize(&evil, CanonHash::Sha256, &Limits::default()).unwrap(),
        include_str!("suites/rdf-canon/tests/rdfc10/test044-rdfc10.nq")
    );
}
