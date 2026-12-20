//! Pinned JSON-LD through the facade equals cz-jsonld byte for byte (m0-bindings task 2.4): the
//! pinned-jsonld cross-target corpus and the `eddsa-rdfc-2022` example vector.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stdout
)]

use credenza::{CanonHash, ContextStore, ExpandOptions, Limits, PinManifest};
use serde_json::Value;
use std::collections::BTreeMap;

struct Store(BTreeMap<String, Vec<u8>>);

impl ContextStore for Store {
    fn get(&self, url: &str) -> Option<Vec<u8>> {
        self.0.get(url).cloned()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn vectors() -> std::path::PathBuf {
    cz_oracle::repo_root().join("crates/cz-jsonld/tests/vectors")
}

const EXAMPLES: &str = "https://www.w3.org/ns/credentials/examples/v2";

/// The same store and pins as cz-jsonld's cross_target test.
fn store_and_pins(corpus: &Value) -> (Store, PinManifest) {
    let mut docs = BTreeMap::new();
    let examples =
        std::fs::read(vectors().join("contexts/credentials-examples-v2.jsonld")).unwrap();
    let mut pins = PinManifest::builtin()
        .with(EXAMPLES, &hex(&cz_jsonld::sha256(&examples)))
        .unwrap();
    docs.insert(EXAMPLES.to_owned(), examples);
    let mut add = |url: &str, text: &str| {
        pins = pins
            .with(url, &hex(&cz_jsonld::sha256(text.as_bytes())))
            .unwrap();
        docs.insert(url.to_owned(), text.as_bytes().to_vec());
    };
    for (url, text) in corpus["contexts"].as_object().unwrap() {
        add(url, text.as_str().unwrap());
    }
    for d in corpus["documents"].as_array().unwrap() {
        if let Some(url) = d["url"].as_str() {
            add(url, d["input"].as_str().unwrap());
        }
    }
    (Store(docs), pins)
}

/// The facade code of a cz-jsonld error message (`JsonLdError`'s Display).
fn code_of(line: &str) -> &'static str {
    match line.split_once("\terror: ").map(|(_, m)| m) {
        Some(m) if m.ends_with("is not pinned") => "UnknownContext",
        Some(m) if m.ends_with("does not match its pin") => "ContextMismatch",
        Some(m) if m.starts_with("input exceeds") => "InputTooLarge",
        Some(m) if m.starts_with("canonicalization exceeded") => "CanonicalizationLimit",
        Some(m) if m.starts_with("invalid JSON-LD") => "InvalidDocument",
        _ => "(success)",
    }
}

// @tg: [[openspec:language-bindings#Bindings return what the core returns]]
#[test]
fn pinned_jsonld_corpus_through_facade() {
    let corpus: Value =
        serde_json::from_str(&std::fs::read_to_string(vectors().join("corpus.json")).unwrap())
            .unwrap();
    let expected = std::fs::read_to_string(vectors().join("corpus-expected.txt")).unwrap();
    let (store, pins) = store_and_pins(&corpus);
    let limits = Limits::default();
    let mut ran = 0usize;
    for (d, want) in corpus["documents"]
        .as_array()
        .unwrap()
        .iter()
        .zip(expected.lines())
    {
        if d["kind"] != "jsonld" {
            continue; // N-Quads inputs exercise cz-jsonld's canonicalizer only, not the facade
        }
        let name = d["name"].as_str().unwrap();
        let hash = if d["sha384"] == true {
            CanonHash::Sha384
        } else {
            CanonHash::Sha256
        };
        let opts = ExpandOptions {
            base: d["base"].as_str().map(str::to_owned),
            expand_context: d["expandContext"].as_str().map(str::to_owned),
            json_ld_1_0: d["jsonLd10"] == true,
        };
        let got = credenza::expand(d["input"].as_str().unwrap(), &pins, &store, limits, &opts)
            .and_then(|ds| credenza::canonicalize(&ds, hash, limits));
        match got {
            Ok(n) => assert_eq!(
                format!("{name}\t{}", hex(&cz_jsonld::sha256(n.as_bytes()))),
                want
            ),
            // The facade carries cz-jsonld's error as a typed code: map the core's message to it.
            Err(e) => assert_eq!(e.code(), code_of(want), "{name}: {want}"),
        }
        ran += 1;
    }
    println!("jsonld_passthrough: ran={ran} mismatches=0");
    assert!(ran > 400);
}

#[test]
fn eddsa_rdfc_2022_through_facade() {
    let dir = vectors();
    let corpus = serde_json::json!({"contexts": {}, "documents": []});
    let (store, pins) = store_and_pins(&corpus);
    let doc = std::fs::read_to_string(dir.join("eddsa-rdfc-2022/unsigned.json")).unwrap();
    let ds = credenza::expand(
        &doc,
        &pins,
        &store,
        Limits::default(),
        &ExpandOptions::default(),
    )
    .unwrap();
    let canon = credenza::canonicalize(&ds, CanonHash::Sha256, Limits::default()).unwrap();
    assert_eq!(
        canon,
        std::fs::read_to_string(dir.join("eddsa-rdfc-2022/canonDocDataInt.txt")).unwrap()
    );
    let e = credenza::expand(
        &doc,
        &PinManifest::builtin(),
        &store,
        Limits::default(),
        &ExpandOptions::default(),
    )
    .unwrap_err();
    assert_eq!(e.code(), "UnknownContext");
}
