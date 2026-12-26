//! Envelope-stage quotas (relay-host "Quotas are enforced at the envelope stage", "Refused
//! messages count toward the message quota"; design D4, D8).
//!
//! Before decryption the relay checks, per owner: the storage quota in bytes (owner file and
//! blobs), the message quota per rolling 24 hours of node time, and a per-sender rate limit. A
//! breach refuses with `(envelope, "quota-bytes" | "quota-messages" | "rate-limit")` and writes a
//! refusal receipt (sender, envelope CID and size, node time) in the owner's file. The owner VID
//! counts toward every quota but is never rate limited.
//!
//! A message that passes the envelope stage is counted at once, in the system file and outside the
//! owner transaction, so an admission refused or rolled back later still counts. Counts are kept
//! in per-minute buckets; the rolling 24 hours are the buckets of the last 1440 minutes. The
//! per-sender rate windows are held in memory only: they span a minute, and keeping them out of the
//! system file keeps correspondents' VIDs out of it too.
//!
//! After the operator's quotas, the owner's own envelope rules run (policy-records "Rate limits use
//! node-time windows", "Size, quota and block list at the envelope"; design D15): the compiled
//! policy in force at the node time, evaluated by `cz_tsp::stage_one::EnvelopePolicy` on an
//! `EnvelopeView` of this envelope alone. Its rate rule counts the sender's passed messages in
//! `(at − w, at]` (`cz_core::stage1`); its quota rule is the owner's file and blobs against the
//! owner's limit, apart from the operator's. A refusal writes the same receipt with the owner's
//! rule id. The owner VID is never refused by a rate rule, as by the operator's.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, PoisonError};

use cz_store::NodeTime;

use crate::tenants::FixedNow;
use crate::{Relay, RelayError};

/// Refusal rules of the envelope stage.
pub const QUOTA_BYTES: &str = "quota-bytes";
pub const QUOTA_MESSAGES: &str = "quota-messages";
pub const RATE_LIMIT: &str = "rate-limit";

/// One minute and one day of node time, in ms.
pub const MINUTE_MS: i64 = 60_000;
pub const DAY_MS: i64 = 24 * 60 * MINUTE_MS;

/// An owner's quota settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaSettings {
    /// Storage quota: owner file plus blobs, in bytes.
    pub bytes: u64,
    /// Messages per rolling 24 hours of node time.
    pub messages_per_day: u64,
    /// Messages per sender per rolling minute of node time.
    pub rate_per_minute: u64,
}

impl Default for QuotaSettings {
    fn default() -> QuotaSettings {
        QuotaSettings {
            bytes: 1 << 30,
            messages_per_day: 100_000,
            rate_per_minute: 60,
        }
    }
}

/// A message at the envelope stage, before decryption.
#[derive(Debug, Clone, Copy)]
pub struct Arrival<'a> {
    /// The receiver VID it is addressed to.
    pub receiver: &'a str,
    /// The TSP sender VID.
    pub sender: &'a str,
    /// The envelope as received (only its CID and size are kept on refusal).
    pub envelope: &'a [u8],
    /// Node arrival time.
    pub at: NodeTime,
}

/// The envelope stage's verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeOutcome {
    /// Passed: counted, and handed on for decryption.
    Passed,
    /// Refused with `(envelope, rule)`; `receipt` names the refusal receipt in the owner file.
    Refused { rule: String, receipt: String },
    /// Refused with `(envelope, "unknown-owner")`: no hosted owner serves the receiver. It
    /// carries nothing, so it is the same for a VID never hosted and one that offboarded, and
    /// no receipt exists (relay-host "Tenants are isolated", design D5).
    UnknownOwner,
}

/// The per-sender rate windows: arrival times within the last minute, per (owner, sender).
#[derive(Default)]
pub struct RateWindows {
    windows: Mutex<BTreeMap<(String, String), VecDeque<i64>>>,
}

impl RateWindows {
    /// Whether `sender` already sent `limit` messages to `owner` in the minute before `at`
    /// (`(at - 1 min, at]`); dropping arrivals that left the window.
    fn full(&self, owner: &str, sender: &str, at: i64, limit: u64) -> bool {
        let mut w = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        let q = w
            .entry((owner.to_string(), sender.to_string()))
            .or_default();
        while q.front().is_some_and(|t| *t <= at - MINUTE_MS) {
            q.pop_front();
        }
        u64::try_from(q.len()).unwrap_or(u64::MAX) >= limit
    }

    fn push(&self, owner: &str, sender: &str, at: i64) {
        let mut w = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        w.entry((owner.to_string(), sender.to_string()))
            .or_default()
            .push_back(at);
    }
}

/// The bytes an owner's data takes on disk: its graph file (with SQLite sidecars) and blobs.
fn dir_bytes(p: &std::path::Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(p) else {
        return 0;
    };
    rd.filter_map(Result::ok)
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => dir_bytes(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

impl Relay {
    /// The bytes `owner_vid`'s file and blobs take now.
    pub fn stored_bytes(&self, owner_vid: &str) -> u64 {
        let host = self.tenants.host();
        let name = cz_store::StoreName::for_vid(owner_vid);
        let graph = host.graph_path(&name);
        let mut total = 0u64;
        for sidecar in ["", "-wal", "-shm", "-journal"] {
            let mut f = graph.clone().into_os_string();
            f.push(sidecar);
            total = total.saturating_add(std::fs::metadata(&f).map_or(0, |m| m.len()));
        }
        total.saturating_add(dir_bytes(&host.blob_dir(&name)))
    }

    /// Runs the envelope stage on `a`: quotas, then counting.
    ///
    /// # Errors
    ///
    /// `UnknownOwner` when no hosted owner serves the receiver, or a store or graph failure.
    // @tg: implements:: [[openspec:relay-host#Quotas are enforced at the envelope stage]]
    pub fn envelope(&self, a: &Arrival<'_>) -> Result<EnvelopeOutcome, RelayError> {
        let tenant = match self.for_receiver(a.receiver) {
            Ok(t) => t,
            Err(RelayError::UnknownOwner) => return self.unknown_owner(a.at),
            Err(e) => return Err(e),
        };
        let owner = tenant.owner_vid().to_string();
        let q = self.system.quota(&owner)?;
        let size = u64::try_from(a.envelope.len()).unwrap_or(u64::MAX);
        let at = a.at.0;
        let stored = self.stored_bytes(&owner);
        let rule = if stored.saturating_add(size) > q.bytes {
            Some(QUOTA_BYTES.to_string())
        } else if self.system.messages_in_day(&owner, at)? >= q.messages_per_day {
            Some(QUOTA_MESSAGES.to_string())
        } else if a.sender != owner && self.rates.full(&owner, a.sender, at, q.rate_per_minute) {
            Some(RATE_LIMIT.to_string())
        } else {
            self.owner_stage_one(&tenant, a, size, stored)?
        };
        if let Some(rule) = rule {
            let rule = rule.as_str();
            let receipt = tenant.write(&FixedNow(at), |store, now| {
                store.write_refusal(&cz_store::Refusal {
                    sender: a.sender,
                    payload: a.envelope,
                    received_at: now,
                    stage: "envelope",
                    rule,
                })
            })?;
            return Ok(EnvelopeOutcome::Refused {
                rule: rule.to_string(),
                receipt,
            });
        }
        if a.sender != owner {
            self.rates.push(&owner, a.sender, at);
        }
        self.stage1
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(owner.clone())
            .or_default()
            .record(a.sender, at);
        self.system.count_message(&owner, at)?;
        Ok(EnvelopeOutcome::Passed)
    }

    /// The owner's envelope rules on `a`: the refusing rule's id, or `None`. `stored` is the
    /// bytes the owner's file and blobs take now.
    // @tg: implements:: [[openspec:policy-records#Size, quota and block list at the envelope]] {note: "on the relay"}
    // @tg: implements:: [[openspec:policy-records#Rate limits use node-time windows]] {note: "on the relay"}
    fn owner_stage_one(
        &self,
        tenant: &crate::tenants::Tenant,
        a: &Arrival<'_>,
        size: u64,
        stored: u64,
    ) -> Result<Option<String>, RelayError> {
        let owner = tenant.owner_vid();
        let store = tenant.store();
        let base = crate::serve::base_of(store)?;
        let compiled = cz_core::PolicyInputs::at(store, &base, a.at)?
            .compiled()
            .clone();
        let rate = compiled.limits.rate;
        let policy = cz_tsp::stage_one::EnvelopePolicy::of(&compiled);
        let recent = match rate {
            // the owner VID is never refused by a rate rule
            Some(r) if a.sender != owner => self
                .stage1
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(owner.to_string())
                .or_default()
                .recent(a.sender, a.at.0, r.window_ms),
            _ => 0,
        };
        let relationship = if cz_relationship::store::load(
            store,
            owner,
            cz_model::relationship::Mode::Auto,
            false,
            0,
        )
        .map(|b| cz_relationship::accepted(&b).iter().any(|v| v == a.sender))?
        {
            cz_tsp::envelope::RelationshipState::Established
        } else {
            cz_tsp::envelope::RelationshipState::None
        };
        let view = cz_tsp::envelope::EnvelopeView {
            sender: a.sender.to_string(),
            receiver: a.receiver.to_string(),
            // stage-one rules never read it: the envelope shows who it is sealed to only by the
            // receiver it names
            sealed_to: if a.receiver == self.node_vid {
                cz_model::Custody::Node
            } else {
                cz_model::Custody::Owner
            },
            size,
            at: u64::try_from(a.at.0).unwrap_or(0),
            relationship,
            counters: cz_tsp::envelope::SenderCounters {
                recent,
                stored_bytes: stored,
            },
        };
        Ok(cz_tsp::stage_one::StageOne::check(&policy, &view)
            .err()
            .map(|(_, rule)| rule))
    }
}
