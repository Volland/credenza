//! Every corpus line decodes and re-encodes to the same JCS bytes (m0-authz-model task 6.1,
//! m0-hybrid-crypto task 5.2).
#![allow(clippy::expect_used, clippy::panic)] // test helper (clippy.toml covers #[test] fns only)

use cz_model::decode_case;

/// Round-trip every line of `lean/oracle/cases/<file>`; the number of lines checked.
fn round_trip(file: &str) -> usize {
    let path = format!(
        "{}/../../lean/oracle/cases/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).expect("corpus file");
    let mut n = 0;
    for (i, line) in text.lines().filter(|l| !l.trim().is_empty()).enumerate() {
        let case = decode_case(line.as_bytes()).unwrap_or_else(|e| panic!("line {}: {e}", i + 1));
        let original: serde_json::Value = serde_json::from_str(line).expect("json");
        let again = serde_json::to_value(&case).expect("encode");
        assert_eq!(
            serde_json_canonicalizer::to_string(&original).expect("jcs"),
            serde_json_canonicalizer::to_string(&again).expect("jcs"),
            "{file} line {} ({})",
            i + 1,
            case.id
        );
        n += 1;
    }
    n
}

#[test]
fn corpus_round_trip() {
    let n = round_trip("authorization-model.jsonl");
    assert!(n >= 80, "corpus has {n} cases");
}

#[test]
fn json_roundtrip_accept() {
    let n = round_trip("hybrid-signatures.jsonl");
    assert!(n >= 18, "corpus has {n} cases");
}

/// The record-queries corpus (m1-records-api task 4.2): every case and its `expect` result
/// round-trip through the Rust types.
#[test]
fn json_roundtrip_query() {
    let mut n = 0;
    for kind in [
        "query-view",
        "query-noninterference",
        "named-smoke",
        "query-subscribe",
    ] {
        n += round_trip(&format!("query/{kind}.jsonl"));
        let path = format!(
            "{}/../../lean/oracle/cases/query/{kind}.jsonl",
            env!("CARGO_MANIFEST_DIR")
        );
        for line in std::fs::read_to_string(&path)
            .expect("corpus file")
            .lines()
            .filter(|l| !l.trim().is_empty())
        {
            let v: serde_json::Value = serde_json::from_str(line).expect("json");
            let want = v.get("expect").expect("expect").clone();
            let r: cz_model::CaseResult = serde_json::from_value(want.clone()).expect("result");
            assert_eq!(
                serde_json_canonicalizer::to_string(&want).expect("jcs"),
                serde_json_canonicalizer::to_string(&r).expect("jcs"),
            );
        }
    }
    assert!(n >= 50, "corpus has {n} cases");
}
