//! Local subscriptions (design D6; Lean `Credenza.Query.Subscribe`): a state machine over the
//! admission stream, one event at a time. An admission is delivered when it was added after the
//! opening node time, is visible under the grant at its admission node time (under the
//! revocations seen so far), matches the filter and was not delivered before; the first
//! revocation of a link of the grant's chain ends the subscription with
//! `ended { reason: "grant-revoked" }`, and nothing is delivered after it.
//!
//! [`subscribe`] runs a whole trace (the oracle's `query-subscribe` kind); the store-backed
//! stream that feeds a [`Subscription`] from an owner store is
//! [`crate::store::StoreSubscription`].
#![deny(clippy::disallowed_types)]

use std::collections::BTreeSet;

use cz_model::query::{Entry, Ev, Out, Principal, QFilter};
use cz_model::{Grant, Hash, State, Time};

use crate::filter::matches;

/// The reason of the event that ends a subscription whose grant chain lost a link.
pub const GRANT_REVOKED: &str = "grant-revoked";

/// An open (or ended) subscription.
#[derive(Debug, Clone)]
pub struct Subscription {
    principal: Principal,
    t0: Time,
    filter: QFilter,
    /// The ids of the grant's chain at opening (`chainIds s g`), leaf first.
    chain: Vec<Hash>,
    /// The authorization state, with the revocations of the stream applied.
    authz: State,
    sent: BTreeSet<Hash>,
    ended: bool,
}

/// `chainIds s g`: the ids of the links of `g`'s chain in `authz` (none when it does not
/// resolve).
pub fn chain_ids(authz: &State, g: &Grant) -> Vec<Hash> {
    cz_authz::chain::resolve(authz, &g.id)
        .map(|c| c.iter().map(|l| l.id.clone()).collect())
        .unwrap_or_default()
}

impl Subscription {
    /// Opens a subscription at node time `t0` for `principal` with `filter`, over the
    /// authorization state `authz` at opening. The owner sees every admission and is never
    /// ended by a revocation.
    // @tg: implements:: [[openspec:record-queries#Subscriptions deliver exactly the visible admissions]]
    pub fn open(authz: &State, principal: Principal, t0: Time, filter: QFilter) -> Subscription {
        let chain = match &principal {
            Principal::Owner => Vec::new(),
            Principal::Grantee { g } => chain_ids(authz, g),
        };
        Subscription {
            principal,
            t0,
            filter,
            chain,
            authz: authz.clone(),
            sent: BTreeSet::new(),
            ended: false,
        }
    }

    /// Whether the subscription has ended.
    pub fn is_ended(&self) -> bool {
        self.ended
    }

    /// The opening node time.
    pub fn t0(&self) -> Time {
        self.t0
    }

    fn visible(&self, e: &Entry) -> bool {
        match &self.principal {
            Principal::Owner => true,
            Principal::Grantee { g } => {
                cz_authz::visible(&self.authz, g, &e.record, e.record.added_at)
            }
        }
    }

    /// One event of the stream: what it delivers, if anything. After the end, nothing.
    pub fn push(&mut self, ev: &Ev) -> Option<Out> {
        if self.ended {
            return None;
        }
        match ev {
            Ev::Admit { e } => {
                if self.t0 < e.record.added_at
                    && self.visible(e)
                    && matches(e, &self.filter)
                    && !self.sent.contains(&e.record.id)
                {
                    self.sent.insert(e.record.id.clone());
                    Some(Out::Deliver {
                        id: e.record.id.clone(),
                    })
                } else {
                    None
                }
            }
            Ev::Revoke { gid, tr } => {
                if self.chain.contains(gid) {
                    self.ended = true;
                    Some(Out::Ended {
                        reason: GRANT_REVOKED.to_string(),
                    })
                } else {
                    self.authz.revoked.push((gid.clone(), *tr));
                    None
                }
            }
        }
    }
}

/// `subscribe s g t0 f evs`: the output of a grantee subscription over a whole trace.
// @tg: implements:: [[openspec:record-queries#Subscriptions deliver exactly the visible admissions]] {note: "trace form, oracle kind query-subscribe"}
pub fn subscribe(authz: &State, g: &Grant, t0: Time, f: &QFilter, evs: &[Ev]) -> Vec<Out> {
    let mut s = Subscription::open(authz, Principal::Grantee { g: g.clone() }, t0, f.clone());
    evs.iter().filter_map(|ev| s.push(ev)).collect()
}
