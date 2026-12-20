//! Spike S1 runner (m0-pinned-jsonld design D3). The W3C suites are the submodules pinned in
//! `crates/cz-jsonld/tests/suites/PINS`; nothing is fetched.

use spike_s1_json_ld::json_ld;
use std::path::PathBuf;

pub fn suites() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../crates/cz-jsonld/tests/suites")
}

pub struct Report {
    pub suite: &'static str,
    pub candidate: &'static str,
    pub passed: usize,
    pub total: usize,
    pub skipped: Vec<(String, String)>,
    pub failed: Vec<(String, String)>,
    /// Negative tests rejected under another W3C error code: passes (m0-pinned-jsonld decision
    /// "reject = pass", 2026-12-20), listed for the record.
    pub other_code: Vec<(String, String)>,
}

impl Report {
    fn new(suite: &'static str, candidate: &'static str) -> Self {
        Report {
            suite,
            candidate,
            passed: 0,
            total: 0,
            skipped: vec![],
            failed: vec![],
            other_code: vec![],
        }
    }
    fn record(&mut self, id: &str, r: Result<(), String>) {
        self.total += 1;
        match r {
            Ok(()) => self.passed += 1,
            Err(e) => self.failed.push((id.to_owned(), e)),
        }
    }
    pub fn line(&self) -> String {
        format!(
            "{} {}: {}/{} passed ({} rejected under another error code), {} skipped",
            self.suite,
            self.candidate,
            self.passed,
            self.total,
            self.other_code.len(),
            self.skipped.len()
        )
    }
}

fn read(p: &PathBuf) -> Result<String, String> {
    std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
}

/// The expansion tests in the pinned-context profile: the loader serves only the suite's own
/// files, mounted at the manifest's base IRI (they stand in for pinned contexts); JSON-LD 1.0-only
/// tests are skipped (Credenza processes JSON-LD 1.1).
pub fn expansion() -> Report {
    use json_ld::syntax::Parse as _;
    use json_ld::{JsonLdProcessor as _, Options, ProcessingMode, RemoteDocumentReference};
    let mut report = Report::new("expansion", "json-ld 0.21.4");
    let dir = suites().join("json-ld-api/tests");
    let manifest: serde_json::Value =
        serde_json::from_str(&read(&dir.join("expand-manifest.jsonld")).unwrap()).unwrap();
    let base = manifest["baseIri"].as_str().unwrap().to_owned();
    let loader = SuiteLoader {
        base: base.clone(),
        dir: dir.clone(),
    };
    let other = std::cell::RefCell::new(Vec::new());
    for t in manifest["sequence"].as_array().unwrap() {
        let id = t["@id"].as_str().unwrap();
        let opt = &t["option"];
        if opt["specVersion"] == "json-ld-1.0" {
            report.skipped.push((id.into(), "JSON-LD 1.0 only".into()));
            continue;
        }
        let input = iref::IriBuf::new(format!("{base}{}", t["input"].as_str().unwrap())).unwrap();
        let mut options: Options = Options::default();
        if let Some(b) = opt["base"].as_str() {
            options.base = Some(iref::IriBuf::new(b.to_owned()).unwrap());
        }
        if opt["processingMode"] == "json-ld-1.0" {
            options.processing_mode = ProcessingMode::JsonLd1_0;
        }
        if let Some(c) = opt["expandContext"].as_str() {
            options.expand_context = Some(json_ld::RemoteContextReference::iri(
                iref::IriBuf::new(format!("{base}{c}")).unwrap(),
            ));
        }
        let negative = t["@type"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == "jld:NegativeEvaluationTest");
        let run = || -> Result<(), String> {
            let doc = RemoteDocumentReference::iri(input.clone());
            let got = spike_s1_json_ld_block(doc.expand_with_using(
                json_ld::rdf_types::vocabulary::no_vocabulary_mut(),
                &loader,
                options.clone(),
            ));
            match (negative, got) {
                (true, Err(e)) => {
                    let want = t["expectErrorCode"].as_str().unwrap_or("");
                    if e.code().as_str() != want {
                        other.borrow_mut().push((
                            id.to_owned(),
                            format!("{}, expected {want}", e.code().as_str()),
                        ));
                    }
                    Ok(())
                }
                (true, Ok(_)) => Err(format!("expanded, expected {}", t["expectErrorCode"])),
                (false, Err(e)) => Err(format!("error {}", e.code().as_str())),
                (false, Ok(doc)) => {
                    let text = read(&dir.join(t["expect"].as_str().unwrap()))?;
                    let (json, _) =
                        json_ld::syntax::Value::parse_str(&text).map_err(|e| format!("{e:?}"))?;
                    let want = <json_ld::ExpandedDocument as json_ld::TryFromJson<_, _>>::try_from_json_in(
                        json_ld::rdf_types::vocabulary::no_vocabulary_mut(),
                        json,
                    )
                    .map_err(|e| format!("expected output: {e:?}"))?;
                    if doc == want {
                        Ok(())
                    } else {
                        Err("output differs".into())
                    }
                }
            }
        };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run))
            .unwrap_or_else(|_| Err("panicked".into()));
        report.record(id, r);
    }
    report.other_code = other.into_inner();
    report
}

/// Serves `base + path` from `dir/path`; anything else fails to load. The suite's stand-in for a
/// pinned-context store.
struct SuiteLoader {
    base: String,
    dir: PathBuf,
}

#[derive(Debug)]
struct NotPinned(String);
impl std::fmt::Display for NotPinned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "not pinned: {}", self.0)
    }
}
impl std::error::Error for NotPinned {}

impl json_ld::Loader for SuiteLoader {
    async fn load(&self, url: &iref::Iri) -> json_ld::LoadingResult<iref::IriBuf> {
        use json_ld::syntax::Parse as _;
        let fail = |why: String| json_ld::LoadError::new(url.to_owned(), NotPinned(why));
        let rel = url
            .as_str()
            .strip_prefix(&self.base)
            .ok_or_else(|| fail(url.to_string()))?;
        let rel = rel.split(['#', '?']).next().unwrap_or(rel);
        let text = std::fs::read_to_string(self.dir.join(rel)).map_err(|e| fail(e.to_string()))?;
        let (doc, _) =
            json_ld::syntax::Value::parse_str(&text).map_err(|e| fail(format!("{e:?}")))?;
        Ok(json_ld::RemoteDocument::new(
            Some(url.to_owned()),
            Some("application/ld+json".parse().unwrap()),
            doc,
        ))
    }
}

fn spike_s1_json_ld_block<F: std::future::Future>(f: F) -> F::Output {
    pollster_block(f)
}

fn pollster_block<F: std::future::Future>(f: F) -> F::Output {
    // json-ld's processor is async only by signature: the file loader never awaits I/O.
    use std::task::{Context, Poll, Waker};
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

pub enum Canon {
    RdfCanon(Option<usize>),
    SsiRdf,
}

/// The RDFC-1.0 suite. `RdfCanon(limit)` runs every test with that HNDQ call limit; `SsiRdf` has no
/// bound and runs only the tests a bounded run is not needed for (the negative poison test is
/// skipped: it would not terminate).
pub fn rdfc(c: Canon) -> Report {
    let dir = suites().join("rdf-canon/tests");
    let manifest: serde_json::Value =
        serde_json::from_str(&read(&dir.join("manifest.jsonld")).unwrap()).unwrap();
    let mut report = Report::new(
        "rdfc",
        match c {
            Canon::RdfCanon(_) => "rdf-canon 0.15.3",
            Canon::SsiRdf => "ssi-rdf 0.1.1",
        },
    );
    for t in manifest["entries"].as_array().unwrap() {
        let id = t["id"].as_str().unwrap();
        let ty = t["type"].as_str().unwrap();
        let sha384 = t["hashAlgorithm"] == "SHA384";
        let input = read(&dir.join(t["action"].as_str().unwrap())).unwrap();
        let hash = || {
            if sha384 {
                spike_s1_rdf_canon::Hash::Sha384
            } else {
                spike_s1_rdf_canon::Hash::Sha256
            }
        };
        let r: Result<(), String> = match (&c, ty) {
            (Canon::SsiRdf, "rdfc:RDFC10NegativeEvalTest") => {
                report
                    .skipped
                    .push((id.into(), "no HNDQ bound: would not terminate".into()));
                continue;
            }
            (Canon::SsiRdf, "rdfc:RDFC10MapTest") => {
                report
                    .skipped
                    .push((id.into(), "no issued-identifier map API used".into()));
                continue;
            }
            (Canon::SsiRdf, _) if sha384 => {
                report
                    .skipped
                    .push((id.into(), "SHA-384 not supported".into()));
                continue;
            }
            (_, "rdfc:RDFC10EvalTest") => {
                let want = read(&dir.join(t["result"].as_str().unwrap())).unwrap();
                let got = match &c {
                    Canon::RdfCanon(l) => spike_s1_rdf_canon::canonicalize(&input, hash(), *l),
                    Canon::SsiRdf => spike_s1_ssi_rdf::canonicalize(&input),
                };
                got.and_then(|g| {
                    if g == want {
                        Ok(())
                    } else {
                        Err("output differs".into())
                    }
                })
            }
            (Canon::RdfCanon(l), "rdfc:RDFC10MapTest") => {
                let want: std::collections::BTreeMap<String, String> =
                    serde_json::from_str(&read(&dir.join(t["result"].as_str().unwrap())).unwrap())
                        .unwrap();
                spike_s1_rdf_canon::issued(&input, hash(), *l).and_then(|g| {
                    let g: std::collections::BTreeMap<String, String> = g
                        .into_iter()
                        .map(|(k, v)| {
                            (
                                k.trim_start_matches("_:").into(),
                                v.trim_start_matches("_:").into(),
                            )
                        })
                        .collect();
                    if g == want {
                        Ok(())
                    } else {
                        Err(format!("map differs: {g:?}"))
                    }
                })
            }
            (Canon::RdfCanon(l), "rdfc:RDFC10NegativeEvalTest") => {
                match spike_s1_rdf_canon::canonicalize(&input, hash(), *l) {
                    Err(e) if e.contains("HndqCallLimitExceeded") => Ok(()),
                    Err(e) => Err(format!("other error {e}")),
                    Ok(_) => Err("canonicalized a poison dataset".into()),
                }
            }
            _ => Err(format!("unknown test type {ty}")),
        };
        report.record(id, r);
    }
    report
}
