//! The case-kind registry and coverage buckets (differential-oracle "Generated coverage").

use cz_authz::chain::{resolve, revoked_by};
use cz_authz::cond::filter_matches;
use cz_authz::decide::BUILTIN_REASONS;
use cz_authz::scope::{covers, in_window};
use cz_authz::view::view_of_record;
use cz_model::{
    AcceptCase, Action, CaseBody, CaseResult, Custody, Decision, Failure, GrantKind, Host,
    InboundResult, Outcome, Stage, Strength, Witness,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct KindEntry {
    pub spec: String,
    /// For a capability that is only partly critical path: the requirements whose scenarios need
    /// corpus cases. Empty means every requirement.
    #[serde(default)]
    pub requirements: Vec<String>,
    pub buckets: Vec<String>,
}

/// `lean/oracle/kinds.toml`.
#[derive(Debug, Clone, Deserialize)]
pub struct Kinds {
    pub kinds: BTreeMap<String, KindEntry>,
}

// @tg: implements:: [[openspec:differential-oracle#Shared case format]] {note: "case-kind registry"}
pub fn load_kinds(path: &Path) -> Result<Kinds, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

// @tg: implements:: [[openspec:hybrid-signatures#Acceptance cases in the oracle]] {note: "accept kind and buckets"}
pub fn kind_of(b: &CaseBody) -> &'static str {
    match b {
        CaseBody::Decide { .. } => "decide",
        CaseBody::Route { .. } => "route",
        CaseBody::Visible { .. } => "visible",
        CaseBody::Accept(_) => "accept",
        CaseBody::QueryView { .. } => "query-view",
        CaseBody::QueryNoninterference { .. } => "query-noninterference",
        CaseBody::QueryNamed { .. } => "query-named",
        CaseBody::QuerySubscribe { .. } => "query-subscribe",
        CaseBody::RelationshipStep { .. } => "relationship-step",
        CaseBody::RelationshipTrace { .. } => "relationship-trace",
        CaseBody::RelationshipAdmission { .. } => "relationship-admission",
        CaseBody::MailboxTrace { .. } => "mailbox-trace",
        CaseBody::SyncExport { .. } => "sync-export",
        CaseBody::SyncImport { .. } => "sync-import",
        CaseBody::SyncTrace { .. } => "sync-trace",
    }
}

fn stage_name(s: Stage) -> &'static str {
    match s {
        Stage::Envelope => "envelope",
        Stage::Admission => "admission",
        Stage::Post => "post",
    }
}

fn witness_name(w: &Witness) -> &'static str {
    match w {
        Witness::Owner => "owner",
        Witness::ProtocolAction { .. } => "protocolAction",
        Witness::GrantChain { .. } => "grantChain",
    }
}

fn sealed(c: Custody) -> &'static str {
    match c {
        Custody::Node => "sealedTo:node",
        Custody::Owner => "sealedTo:owner",
    }
}

fn refusal(stage: Stage, rule: &str) -> String {
    if BUILTIN_REASONS
        .iter()
        .any(|(st, r)| *st == stage && *r == rule)
    {
        format!("refuse:{}:{rule}", stage_name(stage))
    } else {
        format!("refuse:{}:policy", stage_name(stage))
    }
}

/// The buckets a case and its (agreed) result fall into.
pub fn buckets_of(b: &CaseBody, r: &CaseResult) -> Vec<String> {
    match (b, r) {
        (CaseBody::Decide { message, .. }, CaseResult::Decision { decision, .. }) => {
            let first = match decision {
                Decision::Admit { w } => format!("admit:{}", witness_name(w)),
                Decision::Refuse { stage, rule } => refusal(*stage, rule),
            };
            vec![first, sealed(message.sealed_to).to_string()]
        }
        (CaseBody::Route { host, message, .. }, CaseResult::Outcome { outcome }) => {
            let o = match outcome {
                Outcome::ReceiptOnly => "outcome:receiptOnly",
                Outcome::Projected { .. } => "outcome:projected",
                Outcome::Refused { .. } => "outcome:refused",
            };
            let h = match host {
                Host::Relay => "host:relay",
                Host::Core => "host:core",
            };
            vec![
                h.to_string(),
                sealed(message.sealed_to).to_string(),
                o.to_string(),
            ]
        }
        (
            CaseBody::Visible {
                state,
                grant,
                record,
                at,
            },
            CaseResult::Visible { visible },
        ) => {
            let why = if *visible {
                "true"
            } else if !in_window(&grant.scope.window, *at) {
                "false:expiry"
            } else if grant.kind != GrantKind::Delegation
                || !grant.scope.actions.contains(&Action::Read)
                || !covers(&grant.scope, &record.protocol, &record.path)
                || !filter_matches(&view_of_record(record), &grant.scope.filter)
            {
                "false:scope"
            } else if !grant.scope.history && grant.scope.window.start > record.added_at {
                "false:clipping"
            } else if resolve(state, &grant.id)
                .is_some_and(|c| c.iter().any(|g| revoked_by(state, &g.id, *at)))
            {
                "false:revocation"
            } else {
                "false:other"
            };
            vec![why.to_string()]
        }
        (CaseBody::Accept(AcceptCase::Composite { composite }), CaseResult::Accepted { .. }) => {
            let b = match (composite.ed25519, composite.ml_dsa_65) {
                (true, true) => "composite:both",
                (true, false) => "composite:ed25519Only",
                (false, true) => "composite:mlDsa65Only",
                (false, false) => "composite:neither",
            };
            vec![b.to_string()]
        }
        (CaseBody::Accept(AcceptCase::Inbound { .. }), CaseResult::Inbound { inbound }) => {
            let b = match inbound {
                InboundResult::Ok(Strength::Hybrid) => "ok:hybrid",
                InboundResult::Ok(Strength::PostQuantum) => "ok:postQuantum",
                InboundResult::Ok(Strength::Classical) => "ok:classical",
                InboundResult::Error(Failure::ProofTooWeak) => "error:proofTooWeak",
                InboundResult::Error(Failure::SignatureInvalid) => "error:signatureInvalid",
                InboundResult::Error(Failure::NoVerifiedProof) => "error:noVerifiedProof",
            };
            vec![b.to_string()]
        }
        (
            CaseBody::QueryView {
                state,
                principal,
                request,
                at,
            },
            CaseResult::Response { response },
        ) => crate::query_buckets::view(state, principal, request, *at, response),
        (
            CaseBody::QueryNoninterference {
                state_a,
                state_b,
                principal,
                request,
                at,
            },
            CaseResult::Responses { response_a, .. },
        ) => crate::query_buckets::noninterference(
            state_a, state_b, principal, request, *at, response_a,
        ),
        (
            CaseBody::QueryNamed {
                state,
                state_b,
                principal,
                protocol,
                query_id,
                args,
                at,
            },
            result,
        ) => {
            let response = match result {
                CaseResult::Response { response } => response,
                CaseResult::Responses { response_a, .. } => response_a,
                _ => return Vec::new(),
            };
            crate::query_buckets::named(
                state,
                state_b.as_ref(),
                principal,
                (protocol, query_id, args),
                *at,
                response,
            )
        }
        (
            CaseBody::QuerySubscribe {
                state,
                grant,
                t0,
                filter,
                events,
            },
            CaseResult::Outs { outs },
        ) => crate::query_buckets::subscribe(state, grant, *t0, filter, events, outs),
        (
            CaseBody::RelationshipStep {
                book,
                host,
                now,
                event,
            },
            CaseResult::RelationshipStep { .. },
        ) => crate::rel_buckets::step(book, *host, *now, event),
        (
            CaseBody::RelationshipTrace { book, host, events },
            CaseResult::RelationshipTrace { .. },
        ) => crate::rel_buckets::trace(book, *host, events),
        (
            CaseBody::RelationshipAdmission { book, message, .. },
            CaseResult::RelationshipDecision { decision },
        ) => crate::rel_buckets::admission(book, message, decision),
        (CaseBody::MailboxTrace { state, mbox, ops }, CaseResult::MailboxTrace { .. }) => {
            crate::mb_buckets::trace(state, mbox, ops)
        }
        (CaseBody::SyncExport { side, since }, CaseResult::SyncExport(out)) => {
            crate::sync_buckets::export(side, *since, out)
        }
        (
            CaseBody::SyncImport {
                side, change_set, ..
            },
            CaseResult::SyncImport { out },
        ) => crate::sync_buckets::import(side, change_set, out),
        (CaseBody::SyncTrace { steps, .. }, CaseResult::SyncTrace { observations }) => {
            crate::sync_buckets::trace(steps, observations)
        }
        _ => vec!["mismatched-result".to_string()],
    }
}

/// Buckets seen in a run, by kind.
pub type Seen = BTreeMap<String, BTreeMap<String, u64>>;

/// The registered buckets of the given kinds that did not occur, as `kind/bucket`.
// @tg: implements:: [[openspec:differential-oracle#Generated coverage]]
pub fn empty_buckets(kinds: &Kinds, seen: &Seen, only: &BTreeSet<String>) -> Vec<String> {
    let mut out = Vec::new();
    for (k, e) in &kinds.kinds {
        if !only.is_empty() && !only.contains(k) {
            continue;
        }
        for b in &e.buckets {
            let n = seen.get(k).and_then(|m| m.get(b)).copied().unwrap_or(0);
            if n == 0 {
                out.push(format!("{k}/{b}"));
            }
        }
    }
    out
}
