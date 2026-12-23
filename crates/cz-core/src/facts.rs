//! Facts before `decide` (design D19): the core evaluates each catalogue predicate the compiled
//! policy names, for the subject it names, from the envelope (envelope predicates) or from the
//! verified message and payload (admission predicates), and passes the results in `State.facts`.
//! A predicate that cannot be evaluated is an error: the message is refused by the rule that uses
//! it, with reason `predicate-error` (fail closed).

use cz_ingest::{Envelope, FactError, Verified};
use cz_model::{Stage, Strength, Subject, Vid};
use cz_policy::catalogue::{
    BLOCKED, ISSUER_UNTRUSTED, NO_PRESENTED_VC, PROOF_BELOW_HYBRID, PROOF_BELOW_POST_QUANTUM,
    QUOTA_EXCEEDED, RATE_EXCEEDED, SIZE_EXCEEDED,
};
use cz_policy::{Catalogue, CompiledPolicy};
use cz_store::OwnerStore;
use serde_json::Value;

use crate::read;

/// The media types whose data carries credentials.
const VC: &str = "application/vc";
const VP: &str = "application/vp";

fn error(predicate: &str, reason: impl Into<String>) -> FactError {
    FactError {
        predicate: predicate.to_string(),
        reason: reason.into(),
    }
}

/// The facts of the predicates the policy names, for the subjects it names: envelope predicates
/// when `payload` is `None`, admission predicates when it is the verified payload.
///
/// # Errors
///
/// The first predicate that cannot be evaluated.
// @tg: implements:: [[openspec:policy-records#Named predicates are computed by the core]]
pub fn compute_facts(
    envelope: &Envelope<'_>,
    payload: Option<&Verified<'_>>,
    policy: &CompiledPolicy,
    catalogue: &Catalogue,
    store: &OwnerStore,
) -> Result<Vec<(String, Vid)>, FactError> {
    let stage = if payload.is_some() {
        Stage::Admission
    } else {
        Stage::Envelope
    };
    let wanted: Vec<(String, Subject)> = policy
        .facts_used()
        .into_iter()
        .filter(|(p, _)| catalogue.get(p).is_some_and(|s| s.stage == stage))
        .collect();
    facts_for(&wanted, envelope, payload, policy, store)
}

/// The facts of exactly these `(predicate, subject)` pairs.
///
/// # Errors
///
/// The first predicate that cannot be evaluated.
pub fn facts_for(
    wanted: &[(String, Subject)],
    envelope: &Envelope<'_>,
    payload: Option<&Verified<'_>>,
    policy: &CompiledPolicy,
    store: &OwnerStore,
) -> Result<Vec<(String, Vid)>, FactError> {
    let mut out: Vec<(String, Vid)> = Vec::new();
    for (pred, who) in wanted {
        let vid = match who {
            Subject::Sender => envelope.sender,
            Subject::Author => envelope.author,
        };
        if evaluate(pred, vid, envelope, payload, policy, store)?
            && !out.iter().any(|(p, v)| p == pred && v == vid)
        {
            out.push((pred.clone(), vid.to_string()));
        }
    }
    Ok(out)
}

/// Whether predicate `pred` holds for `vid`.
///
/// # Errors
///
/// An unknown predicate, an admission predicate without a payload, a store failure, or a
/// credential whose issuer cannot be established.
pub fn evaluate(
    pred: &str,
    vid: &str,
    envelope: &Envelope<'_>,
    payload: Option<&Verified<'_>>,
    policy: &CompiledPolicy,
    store: &OwnerStore,
) -> Result<bool, FactError> {
    let limits = &policy.limits;
    match pred {
        BLOCKED => Ok(policy.blocked.iter().any(|b| b == vid)),
        SIZE_EXCEEDED => Ok(limits
            .max_envelope_bytes
            .is_some_and(|max| envelope.size > max)),
        RATE_EXCEEDED => {
            let Some(rate) = limits.rate else {
                return Ok(false);
            };
            rate_exceeded(store, vid, envelope.at, rate.count, rate.window_ms)
                .map_err(|e| error(pred, e.to_string()))
        }
        QUOTA_EXCEEDED => {
            let Some(quota) = limits.quota_bytes else {
                return Ok(false);
            };
            let items = read::items_from(store, vid).map_err(|e| error(pred, e.to_string()))?;
            let stored: u64 = items
                .iter()
                .map(|(_, size)| u64::try_from(*size).unwrap_or(0))
                .fold(0u64, u64::saturating_add);
            Ok(stored.saturating_add(envelope.size) > quota)
        }
        ISSUER_UNTRUSTED | NO_PRESENTED_VC | PROOF_BELOW_POST_QUANTUM | PROOF_BELOW_HYBRID => {
            let Some(v) = payload else {
                return Err(error(
                    pred,
                    "an admission predicate needs the verified payload",
                ));
            };
            admission(pred, v, policy)
        }
        other => Err(error(other, "not in the catalogue")),
    }
}

/// A sliding per-sender window in node time (design D22): the items (records and receipts) from
/// `vid` received in `(at - window, at]` number at least `count`.
pub fn rate_exceeded(
    store: &OwnerStore,
    vid: &str,
    at: u64,
    count: u64,
    window_ms: u64,
) -> Result<bool, crate::CoreError> {
    let at = i64::try_from(at).unwrap_or(i64::MAX);
    let from = at.saturating_sub(i64::try_from(window_ms).unwrap_or(i64::MAX));
    let n = read::items_from(store, vid)?
        .iter()
        .filter(|(t, _)| from < *t && *t <= at)
        .count();
    Ok(u64::try_from(n).unwrap_or(u64::MAX) >= count)
}

/// Whether the data carries credentials (a credential or a presentation).
fn carries_credentials(v: &Verified<'_>) -> bool {
    matches!(v.data_format, Some(VC | VP))
}

/// The credentials of the data: `(document index, issuer)`. A credential is document 0; a
/// presentation's embedded credential objects are documents 1, 2, ... (as `proofResult` layers
/// number them).
fn credentials<'a>(v: &Verified<'a>) -> Vec<(usize, Option<&'a str>)> {
    fn issuer(doc: &Value) -> Option<&str> {
        match doc.get("issuer") {
            Some(Value::String(s)) => Some(s.as_str()),
            Some(Value::Object(m)) => m.get("id").and_then(Value::as_str),
            _ => None,
        }
    }
    let Some(doc) = v.document else {
        return Vec::new();
    };
    match v.data_format {
        Some(VC) => vec![(0, issuer(doc))],
        Some(VP) => {
            let embedded: Vec<&Value> = match doc.get("verifiableCredential") {
                Some(Value::Array(a)) => a.iter().filter(|x| x.is_object()).collect(),
                Some(x @ Value::Object(_)) => vec![x],
                _ => Vec::new(),
            };
            embedded
                .into_iter()
                .enumerate()
                .map(|(i, d)| (i.saturating_add(1), issuer(d)))
                .collect()
        }
        _ => Vec::new(),
    }
}

/// The admission predicates (design D21), from the stored `proofResult` layers.
// @tg: implements:: [[openspec:policy-records#Admission rules see the verified payload]]
fn admission(pred: &str, v: &Verified<'_>, policy: &CompiledPolicy) -> Result<bool, FactError> {
    match pred {
        ISSUER_UNTRUSTED => {
            let mut untrusted = false;
            for (doc, issuer) in credentials(v) {
                // The issuer is established only by a verified proof whose method belongs to it.
                let bound = v.proofs.iter().any(|p| {
                    p.document == doc && p.issuer_bound && p.check == cz_model::Check::Verified
                });
                let Some(issuer) = issuer.filter(|_| bound) else {
                    return Err(error(
                        pred,
                        format!(
                            "the issuer of credential {doc} does not resolve to a verified, issuer-bound proof"
                        ),
                    ));
                };
                if !policy.trusted_issuers.iter().any(|t| t == issuer) {
                    untrusted = true;
                }
            }
            Ok(untrusted)
        }
        NO_PRESENTED_VC => {
            Ok(v.message.grant.is_none() && !(carries_credentials(v) && v.strength.is_some()))
        }
        PROOF_BELOW_POST_QUANTUM => {
            Ok(carries_credentials(v) && v.strength.is_none_or(|s| s < Strength::PostQuantum))
        }
        PROOF_BELOW_HYBRID => {
            Ok(carries_credentials(v) && v.strength.is_none_or(|s| s < Strength::Hybrid))
        }
        other => Err(error(other, "not an admission predicate")),
    }
}
