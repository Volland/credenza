//! `query` and `read` over the grantee view (Lean `eval`, `pageOf`; design D2, D3). Every function
//! here takes a [`GranteeView`]; the owner file and the owner store are denied in this module.
#![deny(clippy::disallowed_types)]

use cz_core::watchdog::{Guard, Overrun};
use cz_model::query::{Entry, Err, Page, Req, Request, Response};

use crate::filter::{after_key, key_of, matches_q};
use crate::named::{dataset_of, eval_named};
use crate::request::NamedCall;
use crate::view::GranteeView;

/// `pageOf`: the matching rows strictly after the cursor, at most `limit` of them; `total` counts
/// every matching row of the view; `next` is the key of the last row when more rows follow.
/// Polls `guard` once per entry.
///
/// # Errors
///
/// [`Overrun`] when the watchdog stops the evaluation.
// @tg: implements:: [[openspec:record-queries#Every visible match is returned]]
// @tg: implements:: [[openspec:record-queries#Pagination is stable under appends]]
// @tg: implements:: [[openspec:record-queries#Responses depend only on the grantee view]]
pub fn page_of(view: &GranteeView, q: &Request, guard: &Guard<'_>) -> Result<Page, Overrun> {
    let mut total: u64 = 0;
    let mut rest: Vec<&Entry> = Vec::new();
    for e in view.entries() {
        guard.check()?;
        if matches_q(q, e) {
            total = total.saturating_add(1);
            if after_key(q.cursor.as_ref(), e) {
                rest.push(e);
            }
        }
    }
    let limit = usize::try_from(q.limit).unwrap_or(usize::MAX);
    let rows: Vec<Entry> = rest.iter().take(limit).map(|e| (*e).clone()).collect();
    let next = if limit < rest.len() {
        rows.last().map(key_of)
    } else {
        None
    };
    Ok(Page { rows, total, next })
}

/// `query`: one page.
///
/// # Errors
///
/// [`Overrun`] when the watchdog stops the evaluation.
pub fn query(view: &GranteeView, q: &Request, guard: &Guard<'_>) -> Result<Response, Overrun> {
    Ok(Response::Page {
        p: page_of(view, q, guard)?,
    })
}

/// `read`: the entry with this id, or `NotFound`, the same value whether the record does not
/// exist, is invisible, retracted or outside the grant (the view holds none of those).
///
/// # Errors
///
/// [`Overrun`] when the watchdog stops the evaluation.
// @tg: implements:: [[openspec:record-queries#Read hides existence]]
pub fn read(view: &GranteeView, id: &str, guard: &Guard<'_>) -> Result<Response, Overrun> {
    for e in view.entries() {
        guard.check()?;
        if e.record.id == id {
            return Ok(Response::Row { e: e.clone() });
        }
    }
    Ok(Response::Error { e: Err::NotFound })
}

/// `eval`: a request over the view alone (design D1).
///
/// # Errors
///
/// [`Overrun`] when the watchdog stops the evaluation.
pub fn eval(
    view: &GranteeView,
    named: Option<&NamedCall>,
    r: &Req,
    guard: &Guard<'_>,
) -> Result<Response, Overrun> {
    match r {
        Req::Query { q } => query(view, q, guard),
        Req::Read { id } => read(view, id, guard),
        Req::Named { .. } => Ok(match named {
            None => Response::Error {
                e: Err::UnknownQuery,
            },
            Some((nq, args)) => match eval_named(&dataset_of(view), nq, args) {
                Ok(bs) => Response::Bindings { bs },
                Err(l) => Response::Error {
                    e: Err::BudgetExceeded { l },
                },
            },
        }),
    }
}
