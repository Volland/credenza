//! RFC 8785 known-answer vectors (m0-hybrid-crypto task 5.4): the six sample documents of the
//! reference implementation's test data and the Appendix B number table. Sources: SOURCES.md.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

use cz_crypto::jcs::{canonicalize, canonicalize_value};

const DOCS: [(&str, &[u8], &[u8]); 6] = [
    (
        "arrays",
        include_bytes!("vectors/rfc8785/input/arrays.json"),
        include_bytes!("vectors/rfc8785/output/arrays.json"),
    ),
    (
        "french",
        include_bytes!("vectors/rfc8785/input/french.json"),
        include_bytes!("vectors/rfc8785/output/french.json"),
    ),
    (
        "structures",
        include_bytes!("vectors/rfc8785/input/structures.json"),
        include_bytes!("vectors/rfc8785/output/structures.json"),
    ),
    (
        "unicode",
        include_bytes!("vectors/rfc8785/input/unicode.json"),
        include_bytes!("vectors/rfc8785/output/unicode.json"),
    ),
    (
        "values",
        include_bytes!("vectors/rfc8785/input/values.json"),
        include_bytes!("vectors/rfc8785/output/values.json"),
    ),
    (
        "weird",
        include_bytes!("vectors/rfc8785/input/weird.json"),
        include_bytes!("vectors/rfc8785/output/weird.json"),
    ),
];

const NUMBERS: &str = include_str!("vectors/rfc8785/numbers.txt");

// RFC 8785 sample documents.

// @tg: verifies:: [[openspec:hybrid-signatures#Known-answer vectors]]
#[wasm_bindgen_test::wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn jcs_rfc8785_documents() {
    for (name, input, output) in DOCS {
        assert_eq!(canonicalize(input).unwrap(), output, "{name}");
    }
}

/// Appendix B: each IEEE-754 bit pattern serializes to the listed text; NaN and Infinity have no
/// JSON form at all.
#[wasm_bindgen_test::wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn jcs_rfc8785_numbers() {
    let mut n = 0;
    for line in NUMBERS.lines() {
        let (hex, want) = line.split_once(' ').unwrap();
        let x = f64::from_bits(u64::from_str_radix(hex, 16).unwrap());
        if want.is_empty() {
            assert!(
                !x.is_finite() && serde_json::Number::from_f64(x).is_none(),
                "{hex}"
            );
            continue;
        }
        let v = serde_json::Value::Number(serde_json::Number::from_f64(x).unwrap());
        assert_eq!(
            String::from_utf8(canonicalize_value(&v).unwrap()).unwrap(),
            want,
            "{hex}"
        );
        n += 1;
    }
    assert_eq!(n, 24);
}
