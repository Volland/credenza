//! `cargo run -p cz-oracle --bin expected`: the Rust core's answer to every conformance case, for
//! the binding runners (m0-bindings task 6.1, design D4). Writes
//!
//! - `target/conformance/expected.jsonl`: one line per case, in a fixed order. Authorization and
//!   acceptance cases (the recorded oracle corpus and its regressions) carry the case and the JCS
//!   of the core's result; only the kinds of `cz_oracle::corpus::BINDING_KINDS`: the
//!   record-queries cases (`query-*` kinds) are answered over a store, not the model's owner file,
//!   and the bindings' records tests write, query and subscribe through the facade instead; JSON-LD cases (every JSON-LD document of the pinned-jsonld cross-target
//!   corpus) carry the input, its options and either the SHA-256 of the canonical N-Quads or the
//!   facade error code.
//! - `target/conformance/contexts.json`: the context documents the JSON-LD cases may load, by URL.
//!   A runner pins each by the SHA-256 of its bytes, adding to the built-in manifest.
//!
//! A runner passes when its binding gives `expected` for every line: `ran=<lines> mismatches=0`.
// @tg: implements:: [[openspec:language-bindings#Bindings return what the core returns]]
// `serde_json::Value[&str]` yields `Null` for a missing key or a non-object: it cannot panic.
#![allow(clippy::indexing_slicing)]

use cz_jsonld::{CanonHash, ExpandOptions, JsonLdError, Limits, PinManifest};
use serde_json::{Map, Value, json};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::Path;

const EXAMPLES: &str = "https://www.w3.org/ns/credentials/examples/v2";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn jcs(v: &impl serde::Serialize) -> Result<String, String> {
    serde_json_canonicalizer::to_string(v).map_err(|e| e.to_string())
}

struct Store(BTreeMap<String, String>);

impl cz_jsonld::ContextStore for Store {
    fn get(&self, url: &str) -> Option<Cow<'_, [u8]>> {
        // Built-ins first, as the facade's host-store adapter does.
        cz_jsonld::ContextStore::get(&cz_jsonld::BuiltinStore, url)
            .or_else(|| self.0.get(url).map(|t| Cow::Borrowed(t.as_bytes())))
    }
}

/// The facade's error code for a cz-jsonld error (`credenza::CredenzaError` variant name).
fn code(e: &JsonLdError) -> &'static str {
    match e {
        JsonLdError::ContextMismatch { .. } => "ContextMismatch",
        JsonLdError::UnknownContext { .. } => "UnknownContext",
        JsonLdError::InputTooLarge { .. } => "InputTooLarge",
        JsonLdError::CanonicalizationLimit { .. } => "CanonicalizationLimit",
        JsonLdError::InvalidDocument { .. } => "InvalidDocument",
    }
}

fn oracle_lines(root: &Path) -> Result<Vec<String>, String> {
    let files = cz_oracle::corpus::recorded_files(&root.join("lean/oracle/cases"));
    let mut out = Vec::new();
    for line in cz_oracle::corpus::load_lines(&files)? {
        let case: Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        let kind = case["kind"].as_str().unwrap_or_default();
        if !cz_oracle::corpus::BINDING_KINDS.contains(&kind) {
            continue;
        }
        let decoded = cz_model::decode_case(line.as_bytes()).map_err(|e| format!("{e:?}"))?;
        let expected = jcs(&cz_oracle::runner::rust_result(&decoded))?;
        out.push(jcs(&json!({
            "suite": "oracle",
            "id": case["id"],
            "case": case,
            "expected": expected,
        }))?);
    }
    Ok(out)
}

fn jsonld_lines(root: &Path) -> Result<(Vec<String>, BTreeMap<String, String>), String> {
    let vectors = root.join("crates/cz-jsonld/tests/vectors");
    let read = |p: &str| std::fs::read_to_string(vectors.join(p)).map_err(|e| format!("{p}: {e}"));
    let corpus: Value = serde_json::from_str(&read("corpus.json")?).map_err(|e| e.to_string())?;
    let mut contexts = BTreeMap::new();
    contexts.insert(
        EXAMPLES.to_owned(),
        read("contexts/credentials-examples-v2.jsonld")?,
    );
    for (url, text) in corpus["contexts"].as_object().into_iter().flatten() {
        contexts.insert(url.clone(), text.as_str().unwrap_or_default().to_owned());
    }
    let docs = corpus["documents"].as_array().cloned().unwrap_or_default();
    for d in &docs {
        if let (Some(url), Some(input)) = (d["url"].as_str(), d["input"].as_str()) {
            contexts.insert(url.to_owned(), input.to_owned());
        }
    }
    let mut pins = PinManifest::builtin();
    for (url, text) in &contexts {
        pins = pins.with(url, cz_jsonld::sha256(text.as_bytes()));
    }
    let store = Store(contexts);
    let limits = Limits::default();
    let mut out = Vec::new();
    for d in docs.iter().filter(|d| d["kind"] == "jsonld") {
        let input = d["input"].as_str().unwrap_or_default();
        let sha384 = d["sha384"] == true;
        let opts = ExpandOptions {
            base: d["base"].as_str().map(str::to_owned),
            expand_context: d["expandContext"].as_str().map(str::to_owned),
            json_ld_1_0: d["jsonLd10"] == true,
        };
        let hash = if sha384 {
            CanonHash::Sha384
        } else {
            CanonHash::Sha256
        };
        let result = cz_jsonld::expand_document(input.as_bytes(), &store, &pins, &limits, &opts)
            .and_then(|x| cz_jsonld::to_dataset(x, &limits))
            .and_then(|ds| cz_jsonld::canonicalize(&ds, hash, &limits));
        let expected = match result {
            Ok(n) => json!({ "nquadsSha256": hex(&cz_jsonld::sha256(n.as_bytes())) }),
            Err(e) => json!({ "error": code(&e) }),
        };
        let mut line = Map::new();
        line.insert("suite".into(), json!("jsonld"));
        line.insert("id".into(), d["name"].clone());
        line.insert("input".into(), json!(input));
        line.insert("base".into(), d["base"].clone());
        line.insert("expandContext".into(), d["expandContext"].clone());
        line.insert("jsonLd10".into(), json!(opts.json_ld_1_0));
        line.insert(
            "hash".into(),
            json!(if sha384 { "sha384" } else { "sha256" }),
        );
        line.insert("expected".into(), expected);
        out.push(jcs(&Value::Object(line))?);
    }
    Ok((out, store.0))
}

fn main() -> Result<(), String> {
    let root = cz_oracle::repo_root();
    let mut lines = oracle_lines(&root)?;
    let oracle = lines.len();
    let (jsonld, contexts) = jsonld_lines(&root)?;
    let n_jsonld = jsonld.len();
    lines.extend(jsonld);
    let dir = root.join("target/conformance");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let mut body = lines.join("\n");
    body.push('\n');
    std::fs::write(dir.join("expected.jsonl"), body).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("contexts.json"), jcs(&contexts)?).map_err(|e| e.to_string())?;
    writeln!(
        std::io::stdout(),
        "expected: {} lines ({oracle} oracle, {n_jsonld} jsonld) -> target/conformance/expected.jsonl",
        lines.len()
    )
    .map_err(|e| e.to_string())
}
