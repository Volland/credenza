//! The pinned did:webvh v1.0 test vectors (m1-storage-ingest task 4.1; notes N1): every vendored
//! `did.jsonl` of every implementation, and every `resolve-did` step of every `script.yaml`.
//!
//! - A positive scenario's logs verify, and each `resolve` step's expected document and metadata
//!   agree with the verified log (fields compared where the implementations agree on a format; see
//!   `compare_metadata`).
//! - A negative scenario's logs are refused with `LogInvalid`.
//! - `resolve-did` steps: `expectFetchUrl` is the DID-to-HTTPS transformation of the DID, and
//!   `expectError` is a refusal of the DID string (`DidInvalid`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

use cz_identity::{IdentityError, Timestamp, VerifiedLog, VerifyOptions, WebvhDid, WebvhLog};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

/// The verifier's clock for the vectors: after every genuine `versionTime` in the suite.
const NOW: &str = "2027-01-01T00:00:00Z";

#[derive(Debug, Default)]
struct Step {
    op: String,
    did: Option<String>,
    expect_url: Option<String>,
    expect_error: Option<String>,
    expect: Option<String>,
    version_number: Option<usize>,
}

#[derive(Debug, Default)]
struct Script {
    negative: bool,
    probe: bool,
    steps: Vec<Step>,
}

fn unquote(v: &str) -> String {
    v.trim().trim_matches('"').to_string()
}

/// The few `script.yaml` keys the harness needs, read line by line (the scripts are flat lists of
/// steps with scalar fields).
fn read_script(text: &str) -> Script {
    let mut s = Script::default();
    let mut cur: Option<Step> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if line == "negative: true" {
            s.negative = true;
        } else if line == "probe: true" {
            s.probe = true;
        } else if let Some(op) = line.strip_prefix("- op:") {
            if let Some(step) = cur.take() {
                s.steps.push(step);
            }
            cur = Some(Step {
                op: unquote(op),
                ..Step::default()
            });
        } else if let (Some(step), Some((k, v))) = (cur.as_mut(), line.split_once(':')) {
            let v = unquote(v.split(" #").next().unwrap_or(v));
            match k {
                "did" => step.did = Some(v),
                "expectFetchUrl" => step.expect_url = Some(v),
                "expectError" => step.expect_error = Some(v),
                "expect" => step.expect = Some(v),
                "versionNumber" => step.version_number = v.parse().ok(),
                _ => {}
            }
        }
    }
    if let Some(step) = cur.take() {
        s.steps.push(step);
    }
    s
}

fn vectors() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
    let mut dirs: Vec<PathBuf> = fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.join("script.yaml").is_file())
        .collect();
    dirs.sort();
    dirs
}

fn impls(scenario: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = fs::read_dir(scenario)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.join("did.jsonl").is_file())
        .collect();
    dirs.sort();
    dirs
}

fn name(p: &Path) -> String {
    p.file_name().unwrap().to_string_lossy().into_owned()
}

/// Compare the metadata fields every implementation writes the same way. `witness`, `watchers`
/// and `ttl` are written differently across implementations (null vs `{}`/`[]`, threshold as
/// number or string, the witness list before or after the last entry) and are not compared;
/// `updated` is compared only for resolutions of the latest version, since implementations differ
/// on whether it follows the requested version.
fn compare_metadata(
    log: &VerifiedLog,
    index: usize,
    head: bool,
    expected: &serde_json::Map<String, Value>,
) -> Result<(), String> {
    let md = log.metadata(index).ok_or("no such version")?;
    let mut ours: Vec<(&str, Value)> = vec![
        ("versionId", Value::from(md.version_id.clone())),
        ("versionTime", Value::from(md.version_time.clone())),
        ("versionNumber", Value::from(md.version_number)),
        ("created", Value::from(md.created.clone())),
        ("scid", Value::from(md.scid.clone())),
        ("portable", Value::from(md.portable)),
        ("deactivated", Value::from(md.deactivated)),
    ];
    if head {
        ours.push(("updated", Value::from(md.updated.clone())));
    }
    for (k, v) in ours {
        if let Some(e) = expected.get(k)
            && *e != v
        {
            return Err(format!("metadata {k}: expected {e}, got {v}"));
        }
    }
    Ok(())
}

/// The refusal each negative scenario's log must get. Scenarios whose subject is a DID string
/// (`resolve-did` steps) vendor an empty `did.jsonl`, refused as `empty-log`; their DIDs are
/// checked by `vectors_did_strings_transform_or_fail`.
const NEGATIVE_REASONS: &[(&str, &str)] = &[
    ("negative-cross-did-witness-replay", "witness"),
    ("negative-did-key-body-fragment-mismatch", "proof"),
    ("negative-dns-label-too-long", "empty-log"),
    ("negative-duplicate-witness-ids", "parameters"),
    ("negative-fragment-leaks-into-domain", "empty-log"),
    ("negative-lowercase-pct-port-ip", "empty-log"),
    ("negative-path-traversal-did", "empty-log"),
    ("negative-pct-encoded-ip-host", "empty-log"),
    ("negative-pct-encoded-traversal", "empty-log"),
    // The rewritten state.id SCID is not 46 base58 characters, so state.id is no did:webvh DID.
    ("negative-portable-scid-swap", "did"),
    ("negative-pre-rotation-omit-updatekeys", "pre-rotation"),
    ("negative-raw-unicode-domain", "empty-log"),
    ("negative-scid-mismatch-genesis", "scid"),
    ("negative-unknown-method-version", "method"),
    ("negative-versiontime-future", "version-time-future"),
    ("negative-versiontime-non-monotonic", "version-time"),
    ("negative-witness-update-threshold-not-met", "witness"),
    ("negative-wrong-cryptosuite", "cryptosuite"),
    ("negative-zero-witness-threshold", "parameters"),
];

/// Resolution results that answer a different version than their `resolve` step asks for: the
/// `python` implementation returns the latest version for `versionNumber: 1` and `2`. They are compared
/// with the version they name in their metadata (`versionId`), and listed here so that any other
/// such result fails.
const ANSWERS_OTHER_VERSION: &[&str] = &[
    "multi-update/python/resolutionResult.1.json",
    "multi-update/python/resolutionResult.2.json",
];

/// The document with the implicit services' spellings unified: the spec writes the `#files`
/// endpoint as `https://example.com/` and its id as `#files`; implementations write the id
/// relative (`java-eecc`) or absolute (the others), and `rust` drops the trailing `/`.
fn normalized(doc: &Value) -> Value {
    let mut doc = doc.clone();
    let did = doc
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if let Some(list) = doc.get_mut("service").and_then(Value::as_array_mut) {
        for s in list {
            if let Some(Value::String(id)) = s.get_mut("id")
                && let Some(frag) = id.strip_prefix(did.as_str())
                && (frag == "#files" || frag == "#whois")
            {
                let rel = frag.to_string();
                *id = rel;
            }
            let files = s.get("id").and_then(Value::as_str) == Some("#files");
            if let (true, Some(Value::String(e))) = (files, s.get_mut("serviceEndpoint")) {
                let trimmed = e.trim_end_matches('/').to_string();
                *e = trimmed;
            }
        }
    }
    doc
}

fn check_positive(
    label: &str,
    dir: &Path,
    log: &VerifiedLog,
    script: &Script,
) -> Result<(), String> {
    for step in script.steps.iter().filter(|s| s.op == "resolve") {
        let Some(file) = &step.expect else { continue };
        let expected: Value =
            serde_json::from_slice(&fs::read(dir.join(file)).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        let md = expected
            .get("didDocumentMetadata")
            .and_then(Value::as_object);
        let last = log.versions().len() - 1;
        let mut index = step.version_number.map_or(last, |n| n - 1);
        let named = md
            .and_then(|m| m.get("versionId"))
            .and_then(Value::as_str)
            .and_then(|vid| log.versions().iter().position(|v| v.version_id == vid));
        if let Some(named) = named.filter(|&n| n != index) {
            let key = format!("{label}/{file}");
            if !ANSWERS_OTHER_VERSION.contains(&key.as_str()) {
                return Err(format!("{file}: answers version {}", named + 1));
            }
            index = named;
        }
        let version = log.versions().get(index).ok_or("version missing")?;
        let doc = expected.get("didDocument").unwrap_or(&Value::Null);
        // Some implementations return a deactivated DID's document without implicit services.
        let same =
            normalized(doc) == normalized(&version.resolved_document()) || *doc == version.document;
        if !doc.is_null() && !same {
            return Err(format!("{file}: document differs"));
        }
        if let Some(md) = md {
            compare_metadata(log, index, index == last, md).map_err(|e| format!("{file}: {e}"))?;
        }
    }
    Ok(())
}

// @tg: verifies:: [[openspec:identity-resolution#did:webvh logs are verified in full#Test vectors]]
#[test]
fn vectors_logs_match_expected_results() {
    let now = Timestamp::from_rfc3339(NOW).unwrap();
    let mut passed = Vec::new();
    let mut failed = Vec::new();
    for scenario in vectors() {
        let script = read_script(&fs::read_to_string(scenario.join("script.yaml")).unwrap());
        for dir in impls(&scenario) {
            let label = format!("{}/{}", name(&scenario), name(&dir));
            let log = fs::read(dir.join("did.jsonl")).unwrap();
            let witness = fs::read(dir.join("did-witness.json")).ok();
            let opts = VerifyOptions {
                now,
                witness_proofs: witness.as_deref(),
                did: None,
            };
            let outcome = match (script.negative, WebvhLog::verify(&log, &opts)) {
                (false, Ok(v)) => {
                    check_positive(&label, &dir, &v, &script).map(|()| "verified".into())
                }
                (false, Err(e)) => Err(format!("refused: {e}")),
                (true, Err(IdentityError::LogInvalid { entry, reason })) => {
                    let want = NEGATIVE_REASONS
                        .iter()
                        .find(|(s, _)| *s == name(&scenario))
                        .map(|(_, r)| *r);
                    if want == Some(reason) {
                        Ok(format!("refused at entry {entry}: {reason}"))
                    } else {
                        Err(format!(
                            "refused at entry {entry}: {reason}, expected {want:?}"
                        ))
                    }
                }
                (true, Err(e)) => Err(format!("refused with {e:?}, expected LogInvalid")),
                (true, Ok(_)) => Err("accepted a negative vector".into()),
            };
            match outcome {
                Ok(how) => passed.push(format!("{label}: {how}")),
                Err(why) => failed.push(format!("{label}: {why}")),
            }
        }
    }
    eprintln!("did:webvh vectors passed ({}):", passed.len());
    for p in &passed {
        eprintln!("  {p}");
    }
    assert!(failed.is_empty(), "failed vectors:\n{}", failed.join("\n"));
    assert!(
        passed.len() >= 100,
        "expected the whole suite, ran {}",
        passed.len()
    );
}

// The `resolve-did` steps of the scripts.
// @tg: verifies:: [[openspec:identity-resolution#did:webvh logs are verified in full#Test vectors]] {level: integration}
#[test]
fn vectors_did_strings_transform_or_fail() {
    let mut checked = 0usize;
    let mut failed = Vec::new();
    for scenario in vectors() {
        let script = read_script(&fs::read_to_string(scenario.join("script.yaml")).unwrap());
        for step in script.steps.iter().filter(|s| s.op == "resolve-did") {
            let did = step.did.as_deref().unwrap();
            let got = WebvhDid::from_did_url(did).map(|(d, _)| d.log_url());
            let ok = match (&step.expect_url, &step.expect_error, &got) {
                (Some(url), _, Ok(u)) => url == u,
                (None, Some(_), Err(IdentityError::DidInvalid { .. })) => true,
                _ => false,
            };
            checked += 1;
            let kind = if script.probe { "probe" } else { "normative" };
            if ok {
                eprintln!("  {} ({kind}): {did} -> {got:?}", name(&scenario));
            } else {
                failed.push(format!("{}: {did} -> {got:?}", name(&scenario)));
            }
        }
    }
    assert!(
        failed.is_empty(),
        "failed DID steps:\n{}",
        failed.join("\n")
    );
    assert!(checked >= 20, "ran {checked} DID steps");
}
