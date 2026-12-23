//! The row predicates of the model (Lean `Credenza.Query.View`): presence at a transaction time,
//! visibility, the order key, valid time and filter matching.
#![deny(clippy::disallowed_types)]

use cz_model::query::{Entry, Key, Principal, QFilter, Request, ValidTime};
use cz_model::{State, Time};

/// `presentAt`: added at or before `t` and not retracted at or before `t`.
pub fn present_at(e: &Entry, t: Time) -> bool {
    e.record.added_at <= t
        && match e.retracted_at {
            None => true,
            Some(tr) => t < tr,
        }
}

/// `canSee`: the owner sees everything, a grantee what `Authz.visible` allows at `t`.
pub fn can_see(authz: &State, p: &Principal, e: &Entry, t: Time) -> bool {
    match p {
        Principal::Owner => true,
        Principal::Grantee { g } => cz_authz::visible(authz, g, &e.record, t),
    }
}

/// `keyOf`: the order key `(addedAt, id)`.
pub fn key_of(e: &Entry) -> Key {
    Key {
        added_at: e.record.added_at,
        id: e.record.id.clone(),
    }
}

/// `validAt`: valid time `v` lies in `[validFrom, validUntil)`; an absent bound is unbounded.
// @tg: implements:: [[openspec:record-queries#Valid time selects with asOf]]
pub fn valid_at(e: &Entry, v: ValidTime) -> bool {
    e.valid_from.is_none_or(|f| f <= v) && e.valid_until.is_none_or(|u| v < u)
}

/// `QFilter.matches`.
pub fn matches(e: &Entry, f: &QFilter) -> bool {
    match f {
        QFilter::Any => true,
        QFilter::ProtocolIs { h } => e.record.protocol == *h,
        QFilter::PathUnder { p } => e.record.path.starts_with(p),
        QFilter::AuthorIn { vs } => vs.contains(&e.record.author),
        QFilter::RecipientIn { vs } => match &e.record.recipient {
            Some(r) => vs.contains(r),
            None => false,
        },
        QFilter::AttrEq { k, v } => e.attrs.iter().any(|(a, b)| a == k && b == v),
        QFilter::Not { f } => !matches(e, f),
        QFilter::And { a, b } => matches(e, a) && matches(e, b),
        QFilter::Or { a, b } => matches(e, a) || matches(e, b),
    }
}

/// `matchesQ`: the request's filter and, with `asOf v`, valid time `v`. The cursor is not part
/// of matching.
pub fn matches_q(q: &Request, e: &Entry) -> bool {
    matches(e, &q.filter) && q.as_of.is_none_or(|v| valid_at(e, v))
}

/// `afterKey`: the entry sorts strictly after the cursor (every entry, without one).
pub fn after_key(c: Option<&Key>, e: &Entry) -> bool {
    match c {
        None => true,
        Some(k) => *k < key_of(e),
    }
}
