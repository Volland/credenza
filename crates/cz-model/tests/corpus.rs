//! Every corpus line decodes and re-encodes to the same JCS bytes (task 6.1).

use cz_model::decode_case;

#[test]
fn corpus_round_trip() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../lean/oracle/cases/authorization-model.jsonl"
    );
    let text = std::fs::read_to_string(path).expect("corpus file");
    let mut n = 0;
    for (i, line) in text.lines().filter(|l| !l.trim().is_empty()).enumerate() {
        let case = decode_case(line.as_bytes()).unwrap_or_else(|e| panic!("line {}: {e}", i + 1));
        let original: serde_json::Value = serde_json::from_str(line).expect("json");
        let again = serde_json::to_value(&case).expect("encode");
        assert_eq!(
            serde_json_canonicalizer::to_string(&original).expect("jcs"),
            serde_json_canonicalizer::to_string(&again).expect("jcs"),
            "line {} ({})",
            i + 1,
            case.id
        );
        n += 1;
    }
    assert!(n >= 80, "corpus has {n} cases");
}
