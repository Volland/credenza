//! Request validation and the named-query gate (Lean `Credenza.Query.Respond`): decided from the
//! request and the node time alone, before the view is computed.
#![deny(clippy::disallowed_types)]

use cz_model::query::{Err, NamedQuery, Principal, Req};
use cz_model::{Action, Hash, Time};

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

/// `gateNamed` (Lean `Credenza.Query.gateNamed`): a named request resolves among the declared
/// queries of its protocol by hash, must be approved by the owner, and needs the `query` action on
/// that protocol for a grantee (the owner passes); its arguments must name exactly the declared
/// parameters. Every other request passes through.
///
/// # Errors
///
/// `UnknownQuery` for an undeclared or unapproved hash, `NoAuthority` for a grantee without the
/// `query` action on the protocol, `InvalidQuery { field: "args" }` for wrong arguments.
// @tg: implements:: [[openspec:record-queries#Named queries require approval and the query action]]
pub fn gate_named(
    approved: &[Hash],
    declared: &[(Hash, NamedQuery)],
    p: &Principal,
    r: &Req,
) -> Result<Option<NamedCall>, Err> {
    let Req::Named { proto, qid, args } = r else {
        return Ok(None);
    };
    let nq = declared
        .iter()
        .find(|(pr, q)| pr == proto && &q.hash == qid)
        .map(|(_, q)| q)
        .filter(|_| approved.contains(qid))
        .ok_or(Err::UnknownQuery)?;
    let authorized = match p {
        Principal::Owner => true,
        Principal::Grantee { g } => {
            g.scope.actions.contains(&Action::Query) && &g.scope.protocol == proto
        }
    };
    if !authorized {
        return Err(Err::NoAuthority);
    }
    let exact = nq.params.iter().all(|x| args.iter().any(|(k, _)| k == x))
        && args.iter().all(|(k, _)| nq.params.contains(k));
    if !exact {
        return Err(invalid("args"));
    }
    Ok(Some((nq.clone(), args.clone())))
}

/// `asAtOf`: the transaction time a request reads at: `asAt` of a query, else `t`.
pub fn as_at_of(r: &Req, t: Time) -> Time {
    match r {
        Req::Query { q } => q.as_at.unwrap_or(t),
        Req::Read { .. } | Req::Named { .. } => t,
    }
}
