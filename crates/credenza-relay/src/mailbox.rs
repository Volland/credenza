//! Each owner's mailbox on the relay (m2-mailbox design D9, D11, "Rust shape" `credenza-relay`):
//! the one `cz_mailbox::Mailbox` code path the owner's core runs, with the relay's host settings.
//!
//! - **Opacity:** the relay's mailbox is `Settings::relay`, so an owner-custody entry is opaque:
//!   the owner pulls it, a grantee never does (`mayPull`).
//! - **`unfetchedTtl`:** a relay setting in the system file (default 30 days, 1 to 365, refused
//!   outside), [`SystemFile::unfetched_ttl`](crate::system::SystemFile::unfetched_ttl).
//! - **Ticks:** [`Relay::tick_open`] ticks every open owner file; a file is also ticked when it
//!   opens ([`Relay::tenant`]), so a file that stayed closed past a deadline or `unfetchedTtl`
//!   gets the same result at its next open (design "Risks").
//! - **Subscriptions:** [`Relay::mailbox_subscribe`] holds the subscriber's `Tenant::subscribe`
//!   lease while its stream lives: each call opens or renews it and returns what the stream
//!   delivers after the cursor; a stream that ends (`grant-revoked`) releases it.
//!
//! - **TSP:** [`Relay::mailbox_payload`] answers a `credenza/mailbox/v1` operation from its
//!   authenticated TSP sender with the reply payload the host seals back to it; a `subscribe`
//!   goes through [`Relay::mailbox_subscribe`], so it holds the subscriber's lease too.
//!
//! Every operation runs as the owner's single writer, at the writer's node time.

use std::sync::Arc;

use cz_grants::GrantInputs;
use cz_mailbox::wire::{self, Resolved};
use cz_mailbox::{Delivery, Mailbox, Settings};
use cz_model::mailbox::{Op, PullFilter, Reply};
use cz_model::{Grant, State, Time};
use cz_protocol::Installed;
use cz_store::{NodeTime, OwnerStore};

use crate::quota::DAY_MS;
use crate::serve::base_of;
use crate::tenants::{FixedNow, Tenant};
use crate::{Relay, RelayError};

/// `unfetchedTtl` by default: 30 days.
pub const DEFAULT_UNFETCHED_TTL_MS: i64 = 30 * DAY_MS;
/// The least `unfetchedTtl`, in days.
pub const MIN_UNFETCHED_TTL_DAYS: i64 = 1;
/// The greatest `unfetchedTtl`, in days.
pub const MAX_UNFETCHED_TTL_DAYS: i64 = 365;
/// At most this many timeouts are written by one tick of one file (each its own transaction); the
/// next tick writes the rest.
pub const MAX_TIMEOUTS_PER_TICK: usize = 1024;
/// The lease a TSP `subscribe` opens or renews: 5 minutes; the subscriber renews it by
/// subscribing again with the last sequence it received.
pub const TSP_SUBSCRIPTION_TTL_MS: i64 = 300_000;

/// A subscription's step: what the stream delivers now, and the node time its lease expires at
/// (`None` once the stream ended and its lease was released).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionStep {
    pub delivery: Delivery,
    pub lease_expires: Option<i64>,
}

/// A TSP operation after its first write: answered, or a subscription step still to take under
/// the subscriber's lease.
enum Step {
    Answered(Vec<u8>),
    Subscribe {
        who: String,
        g: Option<Box<Grant>>,
        cursor: u64,
        filter: PullFilter,
    },
}

fn time(t: NodeTime) -> Time {
    u64::try_from(t.0).unwrap_or(0)
}

/// `op` at node time `t`: the writer's time replaces the caller's.
fn at_time(op: &Op, t: Time) -> Op {
    let mut op = op.clone();
    match &mut op {
        Op::Arrive { at, .. }
        | Op::Pull { at, .. }
        | Op::Ack { at, .. }
        | Op::Claim { at, .. }
        | Op::Release { at, .. }
        | Op::Tick { at, .. } => *at = t,
    }
    op
}

impl Relay {
    /// The relay's mailbox settings: host `relay`, its `unfetchedTtl`.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn mailbox_settings(&self) -> Result<Settings, RelayError> {
        let ttl = self.system().unfetched_ttl()?;
        Ok(Settings::relay(u64::try_from(ttl).unwrap_or(0)))
    }

    /// Runs `f` on `store`'s mailbox with the owner's decision state (its grants and revocations).
    fn with_mailbox<R>(
        &self,
        store: &OwnerStore,
        f: impl FnOnce(&Mailbox<'_>, &State) -> Result<R, RelayError>,
    ) -> Result<R, RelayError> {
        let base = base_of(store)?;
        let inputs = GrantInputs::load(store, &base)?;
        let state = inputs.state(store.vid());
        let installed = Installed::load(store)?;
        let mb = Mailbox::new(store, &installed, self.mailbox_settings()?);
        f(&mb, &state)
    }

    /// Ticks `tenant`'s mailbox at node time `now` until it has nothing left to do (or wrote
    /// [`MAX_TIMEOUTS_PER_TICK`] timeouts). Returns how many timeout entries it wrote.
    ///
    /// # Errors
    ///
    /// A store failure.
    // @tg: implements:: [[openspec:mailbox#Unfetched owner-custody payloads expire on the relay]] {note: "relay tick"}
    // @tg: implements:: [[openspec:mailbox#Requests time out at their deadline]] {note: "relay tick"}
    pub fn tick_tenant(&self, tenant: &Tenant, now: NodeTime) -> Result<usize, RelayError> {
        let mut n = 0;
        while n < MAX_TIMEOUTS_PER_TICK {
            let reply = tenant.write(&FixedNow(now.0), |store, at| {
                self.with_mailbox(store, |mb, s| Ok(mb.tick(s, time(at))?))
            })?;
            match reply {
                Reply::Appended { .. } => n += 1,
                _ => break,
            }
        }
        Ok(n)
    }

    /// Ticks every open owner file at node time `now` (the relay's scheduler calls it
    /// periodically). Returns the timeouts written per owner, for files that wrote any.
    ///
    /// # Errors
    ///
    /// The first store failure.
    pub fn tick_open(&self, now: NodeTime) -> Result<Vec<(String, usize)>, RelayError> {
        let mut out = Vec::new();
        for t in self.tenants().open_tenants() {
            let n = self.tick_tenant(&t, now)?;
            if n > 0 {
                out.push((t.owner_vid().to_string(), n));
            }
        }
        Ok(out)
    }

    /// Ticks a file that just opened, at the pool's node clock.
    pub(crate) fn tick_if_opened(&self, t: &Arc<Tenant>, opened: bool) -> Result<(), RelayError> {
        if opened {
            self.tick_tenant(t, NodeTime(self.tenants().now()))?;
        }
        Ok(())
    }

    /// Applies the mailbox operation `op` in `owner_vid`'s file, at the writer's node time (at
    /// least `now`). An arrival is not an operation: it is [`Relay::receive`] or
    /// [`Relay::hold_for_owner`].
    ///
    /// # Errors
    ///
    /// `UnknownOwner`, or a store failure.
    // @tg: implements:: [[openspec:mailbox#Owner-custody entries stay opaque on the relay]]
    pub fn mailbox_apply(
        &self,
        owner_vid: &str,
        op: &Op,
        now: NodeTime,
    ) -> Result<Reply, RelayError> {
        let tenant = self.tenant(owner_vid)?;
        tenant.write(&FixedNow(now.0), |store, at| {
            self.with_mailbox(store, |mb, s| Ok(mb.apply(s, &at_time(op, time(at)))?))
        })
    }

    /// The grant `id` of `owner_vid`'s decision state, for building operations.
    ///
    /// # Errors
    ///
    /// `UnknownOwner`, or a store failure.
    pub fn mailbox_grant(&self, owner_vid: &str, id: &str) -> Result<Option<Grant>, RelayError> {
        let tenant = self.tenant(owner_vid)?;
        self.with_mailbox(tenant.store(), |_, s| {
            Ok(s.grants.iter().find(|g| g.id == id).cloned())
        })
    }

    /// Opens or renews `who`'s subscription to `owner_vid`'s mailbox for `ttl_ms` (the
    /// `Tenant::subscribe` lease, held by `who`), and returns what the stream delivers after
    /// `cursor` under `filter` (D9). Once the grant's chain is revoked the stream ends with
    /// `grant-revoked` and the lease is released.
    ///
    /// # Errors
    ///
    /// `UnknownOwner`, or a store failure (`InvalidLease` when `ttl_ms` is not positive).
    // @tg: implements:: [[openspec:mailbox#Subscriptions end when their grant is revoked]] {note: "relay"}
    #[allow(clippy::too_many_arguments)]
    pub fn mailbox_subscribe(
        &self,
        owner_vid: &str,
        who: &str,
        g: Option<&Grant>,
        cursor: u64,
        filter: &PullFilter,
        ttl_ms: i64,
        now: NodeTime,
    ) -> Result<SubscriptionStep, RelayError> {
        let tenant = self.tenant(owner_vid)?;
        let clock = FixedNow(now.0);
        let delivery = tenant.write(&clock, |store, at| {
            self.with_mailbox(store, |mb, s| {
                Ok(mb.subscribe_from(s, who, g, cursor, filter, time(at))?)
            })
        })?;
        let lease_expires = if delivery.ended.is_some() {
            tenant.unsubscribe(&clock, who)?;
            None
        } else {
            Some(tenant.subscribe(&clock, who, ttl_ms)?)
        };
        Ok(SubscriptionStep {
            delivery,
            lease_expires,
        })
    }

    /// Ends `who`'s subscription to `owner_vid`'s mailbox; false when it held none.
    ///
    /// # Errors
    ///
    /// `UnknownOwner`, or a store failure.
    pub fn mailbox_unsubscribe(
        &self,
        owner_vid: &str,
        who: &str,
        now: NodeTime,
    ) -> Result<bool, RelayError> {
        self.tenant(owner_vid)?.unsubscribe(&FixedNow(now.0), who)
    }

    /// Answers the mailbox operation `payload` that the TSP sender `sender` sent to
    /// `owner_vid`'s mailbox, at the writer's node time: the reply payload for the host to seal to
    /// `sender`. A `subscribe` opens or renews `sender`'s subscription lease for
    /// [`TSP_SUBSCRIPTION_TTL_MS`]. A malformed operation, or one naming a grant `sender` does not
    /// hold, answers an error and changes nothing.
    ///
    /// # Errors
    ///
    /// `UnknownOwner`, or a store failure.
    // @tg: implements:: [[openspec:tsp-messaging#Mailbox operations are typed TSP payloads]] {note: "relay"}
    pub fn mailbox_payload(
        &self,
        owner_vid: &str,
        sender: &str,
        payload: &[u8],
        now: NodeTime,
    ) -> Result<Vec<u8>, RelayError> {
        let tenant = self.tenant(owner_vid)?;
        let step = tenant.write(&FixedNow(now.0), |store, at| {
            self.with_mailbox(store, |mb, s| {
                Ok(match wire::resolve(s, sender, payload, time(at)) {
                    Err(rule) => Step::Answered(wire::encode_reply(&wire::error(rule))),
                    Ok(Resolved::Apply(op)) => {
                        Step::Answered(wire::encode_reply(&mb.apply(s, &op)?))
                    }
                    Ok(Resolved::Subscribe {
                        who,
                        g,
                        cursor,
                        filter,
                    }) => Step::Subscribe {
                        who,
                        g: g.map(Box::new),
                        cursor,
                        filter,
                    },
                })
            })
        })?;
        match step {
            Step::Answered(reply) => Ok(reply),
            Step::Subscribe {
                who,
                g,
                cursor,
                filter,
            } => {
                let s = self.mailbox_subscribe(
                    owner_vid,
                    &who,
                    g.as_deref(),
                    cursor,
                    &filter,
                    TSP_SUBSCRIPTION_TTL_MS,
                    now,
                )?;
                Ok(wire::encode_delivery(&s.delivery.entries, s.delivery.ended))
            }
        }
    }
}
