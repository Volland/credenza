//! Record queries, tier 1 (m1-records-api, `record-queries`): `query`, `read` and local
//! subscriptions, refining the Lean model `Credenza.Query` (design D9).
//!
//! `respond = eval ∘ viewSet` (design D1): [`respond`] validates the request from the request
//! alone, gates named queries, builds the [`GranteeView`] and evaluates over it. Evaluation
//! ([`records`], [`named`], [`subscribe`]) takes only the view; a `disallowed_types` rule
//! (`clippy.toml`) denies the owner file and the owner store in those modules.
//!
//! - [`view`]: [`GranteeView`], the visible entries present at `asAt`, in `(addedAt, id)` order.
//! - [`records`]: `query` (key-cursor pages) and `read` (uniform `NotFound`).
//! - [`subscribe`]: [`Subscription`], a state machine over the admission stream.
//! - [`store`]: the owner file read from an owner store, the store-backed view (only the named
//!   graphs of visible records are read) and the store-backed subscription stream.
//! - [`api`]: the JSON forms of the records API: requests, base64url key cursors, responses.
//!
//! Every [`respond`] runs under the wall-clock watchdog of `cz-core` (design D4, D11): a firing
//! answers [`InternalError`] with an opaque incident id, the only answer not produced by the model.
#![forbid(unsafe_code)]

pub mod api;
pub mod filter;
pub mod named;
pub mod records;
pub mod request;
pub mod store;
pub mod subscribe;
pub mod view;

use std::time::Duration;

use cz_core::watchdog::{Clock, Incident, Watchdog};
use cz_model::Time;
pub use cz_model::query::{
    Entry, Err, Ev, Key, Limit, NamedQuery, Out, Page, Principal, QFilter, Req, Request, Response,
    ValidTime,
};
pub use subscribe::{GRANT_REVOKED, Subscription, subscribe};
pub use view::GranteeView;

/// The owner file as queries see it: every entry, the authorization state, the approved protocols
/// and the declared named queries. Named only by the view builder, the store loader and
/// [`respond`].
#[allow(clippy::disallowed_types)]
pub type OwnerFile = cz_model::query::QState;

/// A fired watchdog: the only answer of [`respond`] the model does not produce. It carries only the
/// incident's opaque id; the operator gets the incident itself.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("InternalError: incident {incident}")]
pub struct InternalError {
    pub incident: String,
}

impl From<Incident> for InternalError {
    fn from(i: Incident) -> Self {
        InternalError { incident: i.id }
    }
}

/// The base of the worst case the watchdog allows: building the view.
pub const WORST_BASE: Duration = Duration::from_secs(1);
/// The worst case per row a request's `limit` allows.
pub const WORST_PER_ROW: Duration = Duration::from_millis(1);

/// The watchdog limit of a request (design D11): 10× the worst case its `limit` allows
/// (`WORST_BASE + limit × WORST_PER_ROW`; a read or named request counts as one row).
pub fn watchdog_limit(r: &Req) -> Duration {
    let rows = match r {
        Req::Query { q } => u32::try_from(q.limit.min(request::MAX_LIMIT)).unwrap_or(1),
        Req::Read { .. } | Req::Named { .. } => 1,
    };
    WORST_BASE
        .saturating_add(WORST_PER_ROW.saturating_mul(rows))
        .saturating_mul(10)
}

/// The clock of the default watchdog: the system's monotonic clock on native targets; on wasm32,
/// where the standard library has none, a clock that never fires (a host passes its own clock to
/// [`respond_under`]).
pub fn default_clock() -> &'static dyn Clock {
    #[cfg(not(target_family = "wasm"))]
    {
        static CLOCK: std::sync::OnceLock<cz_core::watchdog::SystemClock> =
            std::sync::OnceLock::new();
        CLOCK.get_or_init(cz_core::watchdog::SystemClock::new)
    }
    #[cfg(target_family = "wasm")]
    {
        &cz_core::watchdog::NoClock
    }
}

/// `respond s p r t` under the default watchdog (the default clock, reporting to the operator
/// log of `cz-core`), limited by [`watchdog_limit`].
///
/// # Errors
///
/// [`InternalError`] when the watchdog fires.
#[allow(clippy::disallowed_types)]
pub fn respond(
    file: &OwnerFile,
    p: &Principal,
    r: &Req,
    t: Time,
) -> Result<Response, InternalError> {
    let w = Watchdog::new(
        default_clock(),
        cz_core::watchdog::operator_log(),
        watchdog_limit(r),
    );
    respond_under(file, p, r, t, &w)
}

/// `respond s p r t` (Lean `Credenza.Query.respond`): validate, gate named requests, then evaluate
/// over `viewSet s p t (asAtOf r t)`, all under `watchdog`.
///
/// # Errors
///
/// [`InternalError`] when the watchdog fires.
// @tg: implements:: [[openspec:record-queries#Responses depend only on the grantee view]] {note: "respond = eval ∘ viewSet"}
// @tg: implements:: [[openspec:record-queries#Invalid requests are rejected before evaluation]] {note: "validate first"}
#[allow(clippy::disallowed_types)]
pub fn respond_under(
    file: &OwnerFile,
    p: &Principal,
    r: &Req,
    t: Time,
    watchdog: &Watchdog<'_>,
) -> Result<Response, InternalError> {
    if let Err(e) = request::validate(r, t) {
        return Ok(Response::Error { e });
    }
    let named = match request::gate_named(&file.approved, &file.named_queries, p, r) {
        Err(e) => return Ok(Response::Error { e }),
        Ok(n) => n,
    };
    let as_at = request::as_at_of(r, t);
    Ok(watchdog.run("respond", |guard| {
        let view = GranteeView::build(file, p, t, as_at, guard)?;
        records::eval(&view, named.as_ref(), r, guard)
    })?)
}
