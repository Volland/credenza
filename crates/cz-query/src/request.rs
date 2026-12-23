//! Request validation and the named-query gate (Lean `Credenza.Query.Respond`): decided from the
//! request and the node time alone, before the view is computed.
#![deny(clippy::disallowed_types)]

use cz_model::Time;
use cz_model::query::{Err, NamedQuery, Req};

/// The largest `limit` a query may ask for.
pub const MAX_LIMIT: u64 = 1000;

/// `validate`: `limit` in `1..=MAX_LIMIT`, then `asAt ≤ t`. Reads and named requests are valid
/// here (named parameters are checked by the gate).
///
/// # Errors
///
/// `InvalidQuery { field }` naming the first failing field.
// @tg: implements:: [[openspec:record-queries#Invalid requests are rejected before evaluation]]
pub fn validate(r: &Req, t: Time) -> Result<(), Err> {
    match r {
        Req::Query { q } => {
            if q.limit < 1 || MAX_LIMIT < q.limit {
                return Err(invalid("limit"));
            }
            match q.as_at {
                Some(a) if t < a => Err(invalid("asAt")),
                _ => Ok(()),
            }
        }
        Req::Read { .. } | Req::Named { .. } => Ok(()),
    }
}

/// `InvalidQuery { field }`.
pub fn invalid(field: &str) -> Err {
    Err::InvalidQuery {
        field: field.to_string(),
    }
}

/// A resolved named query and its arguments.
pub type NamedCall = (NamedQuery, Vec<(String, String)>);

/// `gateNamed`: no protocol declares a named query in this change, so every named request
/// answers `UnknownQuery`; `m3-named-queries` resolves it in the declared queries.
///
/// # Errors
///
/// `UnknownQuery` for every named request.
pub fn gate_named(r: &Req) -> Result<Option<NamedCall>, Err> {
    match r {
        Req::Named { .. } => Err(Err::UnknownQuery),
        Req::Query { .. } | Req::Read { .. } => Ok(None),
    }
}

/// `asAtOf`: the transaction time a request reads at: `asAt` of a query, else `t`.
pub fn as_at_of(r: &Req, t: Time) -> Time {
    match r {
        Req::Query { q } => q.as_at.unwrap_or(t),
        Req::Read { .. } | Req::Named { .. } => t,
    }
}
