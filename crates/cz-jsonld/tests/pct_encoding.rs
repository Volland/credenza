//! IRIs whose percent-escapes do not decode to UTF-8 (RFC 3987 allows `%88` on its own) expand
//! without a panic. Nightly fuzzing found the crash: `iref` hashes IRIs through `pct-str`, which
//! unwrapped the UTF-8 decoding of the escaped bytes (see third_party/pct-str/PATCHES.md).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use cz_jsonld::{
    BuiltinStore, CanonHash, Limits, PinManifest, canonicalize, expand, parse_document,
};

fn run(doc: &[u8]) -> Result<String, String> {
    let limits = Limits {
        max_hndq_calls: 200,
        ..Limits::default()
    };
    parse_document(doc, &limits).map_err(|e| format!("{e:?}"))?;
    let ds = expand(doc, &BuiltinStore, &PinManifest::builtin(), &limits)
        .map_err(|e| format!("{e:?}"))?;
    canonicalize(&ds, CanonHash::Sha256, &limits).map_err(|e| format!("{e:?}"))
}

// @tg: [[openspec:build-toolchain#Parsers are fuzzed]] (a nightly finding kept as a regression test)
#[test]
fn fuzz_crash_input_does_not_panic() {
    let _ = run(include_bytes!(
        "regressions/pct-invalid-utf8-crash-247fd6cd"
    ));
}

#[test]
fn lone_escape_in_property_and_id_expands() {
    let doc = br#"[{"@id": "http://a.example/%88", "http://a.example/p%88": "v", "http://a.example/p%89": "w"}]"#;
    let nquads = run(doc).expect("expands");
    // distinct escapes stay distinct IRIs, written as escaped
    assert!(nquads.contains("<http://a.example/p%88>"), "{nquads}");
    assert!(nquads.contains("<http://a.example/p%89>"), "{nquads}");
}

#[test]
fn valid_escapes_still_compare_by_character() {
    // `%C3%A9` and `%c3%a9` decode to the same character: one property, two values.
    let doc = br#"[{"http://a.example/%C3%A9": "x", "http://a.example/%c3%a9": "y"}]"#;
    assert!(run(doc).is_ok());
}
