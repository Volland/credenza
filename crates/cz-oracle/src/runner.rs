//! Both implementations on every case, compared by JCS (differential-oracle "Results compared
//! canonically"); disagreements shrunk and recorded (" Disagreements become regression cases").

use crate::buckets::{Seen, buckets_of, kind_of};
use crate::deviations::Deviation;
use crate::generate::{Gen, shrink};
use crate::lean::LeanRunner;
use cz_core::watchdog::{
    Clock, IncidentLog, IncidentSink, NoClock, SystemClock, Watchdog, operator_log,
};
use cz_crypto::accept;
use cz_model::{AcceptCase, Case, CaseBody, CaseResult, decode_case};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

/// Cases per Lean process.
pub const BATCH: usize = 10_000;

/// The Rust result of a decoded case. Record queries run under a watchdog that never fires; the
/// harness ([`Oracle::run_lines`]) runs them under the real one ([`try_rust_result`]).
pub fn rust_result(c: &Case) -> CaseResult {
    let log = IncidentLog::new();
    try_rust_result(c, &NoClock, &log).unwrap_or_else(|e| {
        // unreachable: a watchdog over `NoClock` never fires
        CaseResult::Response {
            response: cz_model::query::Response::Error {
                e: cz_model::query::Err::InvalidQuery { field: e },
            },
        }
    })
}

/// `respond` behind the wire decoder (Lean `Oracle.respondWire`): a cursor token that does not
/// decode answers `InvalidQuery { field: "cursor" }` before any record is read.
fn respond_wire(
    state: &cz_model::query::QState,
    p: &cz_model::query::Principal,
    w: &cz_model::query::Wire,
    t: cz_model::Time,
    clock: &dyn Clock,
    sink: &dyn IncidentSink,
) -> Result<cz_model::query::Response, String> {
    match w.decode() {
        Err(e) => Ok(cz_model::query::Response::Error { e }),
        Ok(r) => {
            let watchdog = Watchdog::new(clock, sink, cz_query::watchdog_limit(&r));
            cz_query::respond_under(state, p, &r, t, &watchdog)
                .map_err(|e| format!("watchdog fired: {e}"))
        }
    }
}

/// The transaction time a wire request reads at (`asAtOfWire`).
fn as_at_of_wire(w: &cz_model::query::Wire, t: cz_model::Time) -> cz_model::Time {
    match w.decode() {
        Ok(r) => cz_query::request::as_at_of(&r, t),
        Err(_) => t,
    }
}

/// `viewSet s p t a` as entries (no watchdog: a harness computation).
pub fn view_entries(
    state: &cz_model::query::QState,
    p: &cz_model::query::Principal,
    t: cz_model::Time,
    as_at: cz_model::Time,
) -> Vec<cz_model::query::Entry> {
    let log = IncidentLog::new();
    let w = Watchdog::new(&NoClock, &log, Duration::ZERO);
    w.run("view", |g| {
        cz_query::GranteeView::build(state, p, t, as_at, g)
    })
    .map(|v| v.entries().to_vec())
    .unwrap_or_default()
}

/// The Rust result of a decoded case, record queries under a watchdog over `clock` raising into
/// `sink`; a fired watchdog is an error (design D11: never compared, a harness failure).
///
/// # Errors
///
/// A fired watchdog.
pub fn try_rust_result(
    c: &Case,
    clock: &dyn Clock,
    sink: &dyn IncidentSink,
) -> Result<CaseResult, String> {
    Ok(match &c.body {
        CaseBody::QueryView {
            state,
            principal,
            request,
            at,
        } => CaseResult::Response {
            response: respond_wire(state, principal, request, *at, clock, sink)?,
        },
        CaseBody::QueryNoninterference {
            state_a,
            state_b,
            principal,
            request,
            at,
        } => {
            let ra = respond_wire(state_a, principal, request, *at, clock, sink)?;
            let rb = respond_wire(state_b, principal, request, *at, clock, sink)?;
            let a = as_at_of_wire(request, *at);
            CaseResult::Responses {
                equal: ra == rb,
                view_equal: view_entries(state_a, principal, *at, a)
                    == view_entries(state_b, principal, *at, a),
                response_a: ra,
                response_b: rb,
            }
        }
        CaseBody::QueryNamed {
            state,
            state_b,
            principal,
            protocol,
            query_id,
            args,
            at,
        } => {
            let w = cz_model::query::Wire::Named {
                proto: protocol.clone(),
                qid: query_id.clone(),
                args: args.clone(),
            };
            let ra = respond_wire(state, principal, &w, *at, clock, sink)?;
            match state_b {
                None => CaseResult::Response { response: ra },
                Some(b) => {
                    let rb = respond_wire(b, principal, &w, *at, clock, sink)?;
                    CaseResult::Responses {
                        equal: ra == rb,
                        view_equal: view_entries(state, principal, *at, *at)
                            == view_entries(b, principal, *at, *at),
                        response_a: ra,
                        response_b: rb,
                    }
                }
            }
        }
        CaseBody::QuerySubscribe {
            state,
            grant,
            t0,
            filter,
            events,
        } => CaseResult::Outs {
            outs: cz_query::subscribe(&state.authz, grant, *t0, filter, events),
        },
        CaseBody::RelationshipStep {
            book,
            host,
            now,
            event,
        } => {
            let (book, receipt) = cz_relationship::step(book, *host, *now, event);
            CaseResult::RelationshipStep { book, receipt }
        }
        CaseBody::RelationshipTrace { book, host, events } => {
            let (book, receipts) = cz_relationship::run(book, *host, events);
            let accepted = cz_relationship::accepted(&book);
            CaseResult::RelationshipTrace {
                book,
                receipts,
                accepted,
            }
        }
        CaseBody::RelationshipAdmission {
            book,
            state,
            policy,
            message,
        } => CaseResult::RelationshipDecision {
            decision: cz_authz::decide(
                &cz_relationship::with_relationships(state, book),
                policy,
                message,
            ),
        },
        CaseBody::MailboxTrace { state, mbox, ops } => {
            let (mbox, replies) = cz_mailbox::run(state, mbox, ops);
            CaseResult::MailboxTrace { replies, mbox }
        }
        CaseBody::SyncExport { side, since } => {
            CaseResult::SyncExport(cz_sync::export_out(side, *since))
        }
        CaseBody::SyncImport {
            side,
            change_set,
            at,
        } => CaseResult::SyncImport {
            out: cz_sync::import_out(side, change_set, *at),
        },
        CaseBody::SyncTrace {
            owner,
            relay,
            steps,
        } => CaseResult::SyncTrace {
            observations: cz_sync::run(owner, relay, steps),
        },
        _ => authz_result(c),
    })
}

/// The Rust result of an authorization or acceptance case.
fn authz_result(c: &Case) -> CaseResult {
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
        CaseBody::QueryView { .. }
        | CaseBody::QueryNoninterference { .. }
        | CaseBody::QueryNamed { .. }
        | CaseBody::QuerySubscribe { .. }
        | CaseBody::RelationshipStep { .. }
        | CaseBody::RelationshipTrace { .. }
        | CaseBody::RelationshipAdmission { .. }
        | CaseBody::MailboxTrace { .. }
        | CaseBody::SyncExport { .. }
        | CaseBody::SyncImport { .. }
        | CaseBody::SyncTrace { .. } => rust_result(c),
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
            let clock = SystemClock::new();
            let r = match try_rust_result(&c, &clock, operator_log()) {
                Ok(r) => r,
                Err(e) => return (None, Answer::Error(e)),
            };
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
                // a record-queries corpus case carries its expected result: Rust must give it too
                let expected = parsed.get("expect").filter(|e| e.is_object()).cloned();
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
                    _ if expected
                        .as_ref()
                        .is_some_and(|e| Answer::Result(e.clone()).jcs() != ra.jcs()) =>
                    {
                        Some(Failure {
                            lean: format!(
                                "{} (expected {})",
                                la.jcs(),
                                expected.as_ref().map(|e| e.to_string()).unwrap_or_default()
                            ),
                            ..fail(FailureKind::Disagreement)
                        })
                    }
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
