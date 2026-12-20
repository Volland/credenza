//! Expansion writes nothing to stderr (third_party/json-ld-context-processing/PATCHES.md): a document
//! whose contexts raise JSON-LD warnings is expanded in a child process, whose stderr must be empty.
#![cfg(not(target_arch = "wasm32"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use cz_jsonld::{ExpandOptions, Limits, expand_document};

/// Embedded contexts with a keyword-like term value and a malformed `@vocab`: both are warnings.
const NOISY: &str =
    r#"{"@context":{"@vocab":"not an IRI","x":{"@id":"@ignoreMe"}},"x":"v","@id":"urn:a"}"#;

#[test]
fn expansion_child() {
    if std::env::var_os("CZ_QUIET_CHILD").is_none() {
        return;
    }
    let store = common::MapStore::with_examples();
    let pins = common::pins_with_examples();
    let _ = expand_document(
        NOISY.as_bytes(),
        &store,
        &pins,
        &Limits::default(),
        &ExpandOptions::default(),
    );
}

#[test]
fn expansion_prints_nothing() {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "expansion_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CZ_QUIET_CHILD", "1")
        .output()
        .unwrap();
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("keyword-like") && !stderr.contains("malformed IRI"),
        "stderr: {stderr}"
    );
}
