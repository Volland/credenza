//! The predicate catalogue (task 5.6, design D18): closed and versioned, with at least the
//! envelope and admission predicates the spec names; `catalogue.toml` equals the built-in one.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use cz_model::{Stage, Subject};
use cz_policy::Catalogue;

// @tg: verifies:: [[openspec:policy-records#Named predicates are computed by the core#Catalogue]]
#[test]
fn facts_catalogue() {
    let c = Catalogue::builtin();
    for p in [
        "blocked",
        "rate-exceeded",
        "size-exceeded",
        "quota-exceeded",
    ] {
        let s = c.get(p).unwrap_or_else(|| panic!("{p} missing"));
        assert_eq!(
            (s.stage, s.subject),
            (Stage::Envelope, Subject::Sender),
            "{p}"
        );
    }
    for p in [
        "issuer-untrusted",
        "no-presented-vc",
        "proof-below-postQuantum",
        "proof-below-hybrid",
    ] {
        let s = c.get(p).unwrap_or_else(|| panic!("{p} missing"));
        assert_eq!(s.stage, Stage::Admission, "{p}");
    }
    assert!(c.get("is-friendly").is_none());
    assert_eq!(c.version, 1);
}

#[test]
fn facts_catalogue_file_matches_builtin() {
    let text =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/catalogue.toml")).unwrap();
    let v: toml::Value = toml::from_str(&text).unwrap();
    let c = Catalogue::builtin();
    assert_eq!(v["version"].as_integer(), Some(i64::from(c.version)));
    let file = v["predicate"].as_array().unwrap();
    assert_eq!(file.len(), c.predicates.len());
    for (f, p) in file.iter().zip(&c.predicates) {
        assert_eq!(f["name"].as_str(), Some(p.name));
        let stage = match p.stage {
            Stage::Envelope => "envelope",
            Stage::Admission => "admission",
            Stage::Post => "post",
        };
        assert_eq!(f["stage"].as_str(), Some(stage), "{}", p.name);
        let subject = match p.subject {
            Subject::Sender => "sender",
            Subject::Author => "author",
        };
        assert_eq!(f["subject"].as_str(), Some(subject), "{}", p.name);
        assert_eq!(f["version"].as_integer(), Some(i64::from(p.version)));
    }
}
