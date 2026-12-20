//! Both implementations on every case, compared by JCS (differential-oracle "Results compared
//! canonically"); disagreements shrunk and recorded (" Disagreements become regression cases").

use crate::buckets::{Seen, buckets_of, kind_of};
use crate::deviations::Deviation;
use crate::generate::{Gen, shrink};
use crate::lean::LeanRunner;
use cz_crypto::accept;
use cz_model::{AcceptCase, Case, CaseBody, CaseResult, decode_case};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::PathBuf;

/// Cases per Lean process.
pub const BATCH: usize = 10_000;

/// The Rust result of a decoded case.
pub fn rust_result(c: &Case) -> CaseResult {
    match &c.body {
        CaseBody::Decide {
            state,
            policy,
            message,
        } => CaseResult::Decision {
            decision: cz_authz::decide(state, policy, message),
            wf: cz_authz::cond::policy_wf(policy),
        },
        CaseBody::Route {
            host,
            state,
            policy,
            message,
        } => CaseResult::Outcome {
            outcome: cz_authz::route(*host, state, policy, message),
        },
        CaseBody::Visible {
            state,
            grant,
            record,
            at,
        } => CaseResult::Visible {
            visible: cz_authz::visible(state, grant, record, *at),
        },
        CaseBody::Accept(AcceptCase::Composite { composite }) => CaseResult::Accepted {
            accepted: accept::accept_composite(*composite),
        },
        CaseBody::Accept(AcceptCase::Inbound { required, proofs }) => CaseResult::Inbound {
            inbound: accept::inbound_result(accept::accept_inbound(*required, proofs)),
        },
    }
}

/// One side's answer: a result value or an error message.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    Result(Value),
    Error(String),
}

impl Answer {
    fn jcs(&self) -> String {
        match self {
            Answer::Result(v) => {
                serde_json_canonicalizer::to_string(v).unwrap_or_else(|e| format!("<jcs: {e}>"))
            }
            Answer::Error(e) => format!("error: {e}"),
        }
    }
}

fn rust_answer(line: &str) -> (Option<(Case, CaseResult)>, Answer) {
    match decode_case(line.as_bytes()) {
        Err(e) => (None, Answer::Error(e.0)),
        Ok(c) => {
            let r = rust_result(&c);
            match serde_json::to_value(&r) {
                Ok(v) => (Some((c, r)), Answer::Result(v)),
                Err(e) => (None, Answer::Error(e.to_string())),
            }
        }
    }
}

fn lean_answer(v: &Value) -> Answer {
    match (v.get("result"), v.get("error")) {
        (Some(r), _) => Answer::Result(r.clone()),
        (None, Some(e)) => Answer::Error(e.as_str().unwrap_or("?").to_string()),
        _ => Answer::Error(format!("malformed result line {v}")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    Disagreement,
    Error,
}

/// A failing case, with the shrunk case and its regression file when it was generated.
#[derive(Debug, Clone)]
pub struct Failure {
    pub id: String,
    pub kind: FailureKind,
    pub rust: String,
    pub lean: String,
    pub case: String,
    pub shrunk: Option<String>,
    pub regression: Option<PathBuf>,
}

#[derive(Debug, Default)]
pub struct RunReport {
    pub cases: usize,
    pub failures: Vec<Failure>,
    pub deviated: Vec<String>,
    pub seen: Seen,
    /// Rust results by case id, for the metamorphic suites.
    pub rust: Vec<(String, Option<(Case, CaseResult)>)>,
}

impl RunReport {
    pub fn ok(&self) -> bool {
        self.failures.is_empty()
    }

    pub fn admissions(&self) -> usize {
        self.rust
            .iter()
            .filter(|(_, r)| {
                matches!(
                    r,
                    Some((
                        _,
                        CaseResult::Decision {
                            decision: cz_model::Decision::Admit { .. },
                            ..
                        }
                    )) | Some((
                        _,
                        CaseResult::Outcome {
                            outcome: cz_model::Outcome::Projected { .. }
                        }
                    ))
                )
            })
            .count()
    }

    /// Every failure: the case, both results, the shrunk case and its regression file.
    pub fn summary(&self) -> String {
        let mut s = format!(
            "{} case(s), {} failure(s)\n",
            self.cases,
            self.failures.len()
        );
        for f in self.failures.iter().take(5) {
            s.push_str(&format!(
                "{:?} {}\n  rust: {}\n  lean: {}\n  case: {}\n",
                f.kind, f.id, f.rust, f.lean, f.case
            ));
            if let Some(sh) = &f.shrunk {
                s.push_str(&format!("  shrunk: {sh}\n"));
            }
            if let Some(p) = &f.regression {
                s.push_str(&format!("  regression: {}\n", p.display()));
            }
        }
        s
    }

    fn absorb(&mut self, other: RunReport) {
        self.cases += other.cases;
        self.failures.extend(other.failures);
        self.deviated.extend(other.deviated);
        for (k, m) in other.seen {
            let e = self.seen.entry(k).or_default();
            for (b, n) in m {
                *e.entry(b).or_default() += n;
            }
        }
        self.rust.extend(other.rust);
    }
}

/// The harness: the Lean runner, accepted deviations and where regressions go.
pub struct Oracle {
    pub lean: LeanRunner,
    pub deviations: Vec<Deviation>,
    pub regressions: PathBuf,
    /// Keep Rust results in the report (metamorphic suites).
    pub keep_rust: bool,
}

/// The JSON line of a case.
pub fn case_line(id: &str, body: &CaseBody) -> Result<String, String> {
    let c = Case {
        id: id.to_string(),
        expect: None,
        body: body.clone(),
    };
    serde_json::to_string(&c).map_err(|e| e.to_string())
}

/// FNV-1a 64 of the bytes.
fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

impl Oracle {
    /// The Lean runner, `lean/oracle/deviations.toml` and `lean/oracle/cases/regressions`.
    pub fn from_repo() -> Result<Self, String> {
        let dir = crate::oracle_dir();
        Ok(Self {
            lean: LeanRunner::locate()?,
            deviations: crate::deviations::load(&dir.join("deviations.toml"))?,
            regressions: dir.join("cases").join("regressions"),
            keep_rust: false,
        })
    }

    /// Run case lines through both sides.
    // @tg: implements:: [[openspec:differential-oracle#Results compared canonically]]
    pub fn run_lines(&self, lines: &[String]) -> Result<RunReport, String> {
        let mut report = RunReport::default();
        for chunk in lines.chunks(BATCH) {
            let lean = self.lean.run(chunk)?;
            if lean.len() != chunk.len() {
                return Err(format!(
                    "Lean runner returned {} results for {} cases",
                    lean.len(),
                    chunk.len()
                ));
            }
            for (line, lv) in chunk.iter().zip(lean.iter()) {
                report.cases += 1;
                let parsed: Value = serde_json::from_str(line).unwrap_or(Value::Null);
                let id = parsed
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("?")
                    .to_string();
                let expect_error = parsed.get("expect").and_then(Value::as_str) == Some("error");
                if lv.get("id").and_then(Value::as_str) != Some(id.as_str())
                    && parsed.get("id").is_some()
                {
                    return Err(format!(
                        "Lean result out of order: expected id {id}, got {lv}"
                    ));
                }
                let (decoded, ra) = rust_answer(line);
                let la = lean_answer(lv);
                let fail = |kind| Failure {
                    id: id.clone(),
                    kind,
                    rust: ra.jcs(),
                    lean: la.jcs(),
                    case: line.clone(),
                    shrunk: None,
                    regression: None,
                };
                let failure = match (&ra, &la) {
                    (Answer::Error(_), Answer::Error(_)) if expect_error => None,
                    (Answer::Error(_), _) | (_, Answer::Error(_)) => Some(fail(FailureKind::Error)),
                    _ if expect_error => Some(fail(FailureKind::Error)),
                    _ if ra.jcs() == la.jcs() => None,
                    _ if self.deviations.iter().any(|d| d.case == id) => {
                        report.deviated.push(id.clone());
                        None
                    }
                    _ => Some(fail(FailureKind::Disagreement)),
                };
                if let Some(f) = failure {
                    report.failures.push(f);
                } else if let Some((c, r)) = &decoded {
                    let e = report.seen.entry(kind_of(&c.body).to_string()).or_default();
                    for b in buckets_of(&c.body, r) {
                        *e.entry(b).or_default() += 1;
                    }
                }
                if self.keep_rust {
                    report.rust.push((id, decoded));
                }
            }
        }
        Ok(report)
    }

    /// Whether one case fails (disagrees or errors).
    pub fn fails(&self, body: &CaseBody) -> bool {
        match case_line("shrink", body).and_then(|l| self.run_lines(&[l])) {
            Ok(r) => !r.ok(),
            Err(_) => true,
        }
    }

    /// Write a case to the regression directory, named after the hash of its JCS form.
    // @tg: implements:: [[openspec:differential-oracle#Disagreements become regression cases]]
    pub fn record_regression(&self, body: &CaseBody) -> Result<PathBuf, String> {
        let v = serde_json::to_value(Case {
            id: String::new(),
            expect: None,
            body: body.clone(),
        })
        .map_err(|e| e.to_string())?;
        let jcs = serde_json_canonicalizer::to_string(&v).map_err(|e| e.to_string())?;
        let hash = format!("{:016x}", fnv(jcs.as_bytes()));
        let line = case_line(&format!("regression/{hash}"), body)?;
        std::fs::create_dir_all(&self.regressions).map_err(|e| e.to_string())?;
        let path = self.regressions.join(format!("{hash}.jsonl"));
        std::fs::write(&path, format!("{line}\n"))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(path)
    }

    /// Generate `n` case lines from `gen`; `make` turns each generated body into the cases to run
    /// (none to skip it). Failures are shrunk and recorded as regression cases.
    pub fn run_generated(
        &self,
        generator: &Gen,
        n: usize,
        make: &dyn Fn(CaseBody) -> Vec<CaseBody>,
    ) -> Result<RunReport, String> {
        let mut report = RunReport::default();
        let mut lines: Vec<String> = Vec::new();
        let mut origin: Vec<u64> = Vec::new();
        let mut produced = 0usize;
        let mut i = 0u64;
        let cap = u64::try_from(n.saturating_mul(50)).unwrap_or(u64::MAX);
        while produced < n && i < cap {
            let body = generator.case(i)?;
            for (k, b) in make(body).iter().enumerate() {
                lines.push(case_line(&format!("gen/{}/{i}/{k}", generator.seed()), b)?);
                origin.push(i);
                produced += 1;
            }
            i += 1;
            if lines.len() >= BATCH || produced >= n || i >= cap {
                let mut r = self.run_lines(&lines)?;
                self.shrink_failures(generator, make, &mut r, &origin)?;
                report.absorb(r);
                lines.clear();
                origin.clear();
            }
        }
        Ok(report)
    }

    fn shrink_failures(
        &self,
        generator: &Gen,
        make: &dyn Fn(CaseBody) -> Vec<CaseBody>,
        r: &mut RunReport,
        origin: &[u64],
    ) -> Result<(), String> {
        let mut done: BTreeSet<u64> = BTreeSet::new();
        for f in r.failures.iter_mut().take(3) {
            let Some(i) =
                f.id.rsplit('/')
                    .nth(1)
                    .and_then(|x| x.parse::<u64>().ok())
                    .filter(|i| origin.contains(i))
            else {
                continue;
            };
            if !done.insert(i) {
                continue;
            }
            let mut tree = generator.tree(i)?;
            let mut fails = |b: &CaseBody| make(b.clone()).iter().any(|c| self.fails(c));
            let shrunk = shrink(tree.as_mut(), &mut fails, 256);
            if let Some(bad) = make(shrunk).into_iter().find(|c| self.fails(c)) {
                f.shrunk = Some(case_line("shrunk", &bad)?);
                f.regression = Some(self.record_regression(&bad)?);
            }
        }
        Ok(())
    }
}
