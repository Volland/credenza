//! The relay's system file (relay-host "The system file holds only routing, quotas and
//! registry", design D1): a tiramemsu file of its own, beside the owner files, holding the owner
//! registry (owner VID, store name, node delegation grant id, onboarding and offboarding times)
//! the routing table from receiver VID to owner, and per-owner quota settings and message counts
//! (per-minute buckets), and the tombstones of deleted owners (design D7). It never holds record content, projections, receipts or owner-custody
//! bytes: nothing here is written from a message's payload.
//!
//! Subjects are named by the SHA-256 of the VID they describe, so the file's IRIs reveal no VID.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use cz_store::StoreName;
use cz_store::tiramemsu::{Backend, Db, ObjectId, OpenOptions, TxOptions, Valid, Value, View};

use crate::RelayError;
use crate::quota::{DAY_MS, MINUTE_MS, QuotaSettings};
use crate::tombstone::Tombstone;

/// The owner registry entry of a subject.
pub const OWNER_VID: &str = "urn:cz:relay:ownerVid";
/// The owner's store name (hex), which names its graph file and blob directory.
pub const STORE: &str = "urn:cz:relay:store";
/// The id of the node delegation grant the owner onboarded with.
pub const GRANT: &str = "urn:cz:relay:grant";
pub const ONBOARDED_AT: &str = "urn:cz:relay:onboardedAt";
pub const OFFBOARDED_AT: &str = "urn:cz:relay:offboardedAt";
/// An owner's inbound sync cursor: the owner transaction time of the last change set merged.
pub const SYNC_CURSOR: &str = "urn:cz:relay:syncCursor";
/// The subject whose buckets count `unknown-owner` refusals.
pub const UNKNOWN_OWNER_LOG: &str = "urn:cz:relay:unknownOwner";
/// A route subject's receiver VID.
pub const RECEIVER: &str = "urn:cz:relay:receiver";
/// A route subject's owner subject.
pub const ROUTES_TO: &str = "urn:cz:relay:routesTo";

/// An owner's storage quota in bytes, message quota per day and per-sender rate per minute.
pub const QUOTA_BYTES: &str = "urn:cz:relay:quotaBytes";
pub const QUOTA_MESSAGES: &str = "urn:cz:relay:quotaMessages";
pub const RATE_LIMIT: &str = "urn:cz:relay:rateLimit";
/// The relay's own settings (m2-mailbox D11): the subject of relay-wide values.
pub const SETTINGS: &str = "urn:cz:relay:settings";
/// `unfetchedTtl` in ms: unacked owner-custody payloads are deleted this long after arrival.
pub const UNFETCHED_TTL: &str = "urn:cz:relay:unfetchedTtl";
/// A message-count bucket: its owner subject, its minute of node time and its count.
pub const BUCKET_OF: &str = "urn:cz:relay:bucketOf";
pub const MINUTE: &str = "urn:cz:relay:minute";
pub const COUNT: &str = "urn:cz:relay:count";

/// A deleted owner's tombstone: its offboarding and deletion node times. The subject is named by
/// the keyed tag ([`crate::tombstone::TombstoneKey::tag`]), never by the VID or its hash.
pub const TOMBSTONE_OFFBOARDED_AT: &str = "urn:cz:relay:tombstoneOffboardedAt";
pub const TOMBSTONE_DELETED_AT: &str = "urn:cz:relay:tombstoneDeletedAt";

/// Every predicate the system file may hold: what its audit (`tests/system_file.rs`) accepts.
pub const PREDICATES: &[&str] = &[
    OWNER_VID,
    STORE,
    GRANT,
    ONBOARDED_AT,
    OFFBOARDED_AT,
    RECEIVER,
    ROUTES_TO,
    QUOTA_BYTES,
    QUOTA_MESSAGES,
    RATE_LIMIT,
    UNFETCHED_TTL,
    BUCKET_OF,
    MINUTE,
    COUNT,
    SYNC_CURSOR,
    TOMBSTONE_OFFBOARDED_AT,
    TOMBSTONE_DELETED_AT,
];

/// The subject of a tombstone with keyed tag `tag`.
pub fn tombstone_iri(tag: &str) -> String {
    format!("urn:cz:relay:tombstone:{tag}")
}

/// The subject of an owner's registry entry.
pub fn owner_iri(owner_vid: &str) -> String {
    format!(
        "urn:cz:relay:owner:{}",
        StoreName::for_vid(owner_vid).as_hex()
    )
}

/// The subject of a receiver VID's route.
pub fn route_iri(receiver: &str) -> String {
    format!(
        "urn:cz:relay:route:{}",
        StoreName::for_vid(receiver).as_hex()
    )
}

/// An owner hosted by the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub owner_vid: String,
    /// The node delegation grant id the owner onboarded with.
    pub grant_id: String,
    /// Node time of onboarding (ms).
    pub onboarded_at: i64,
    /// Node time of offboarding, once the owner left.
    pub offboarded_at: Option<i64>,
}

/// The system file.
// @tg: implements:: [[openspec:relay-host#The system file holds only routing, quotas and registry]]
pub struct SystemFile {
    db: Db,
    path: PathBuf,
    writer: Mutex<()>,
}

fn objects(view: &View<'_>, s: ObjectId, p: &str) -> Result<Vec<Value>, RelayError> {
    let Some(p) = view.encode(&Value::iri(p))? else {
        return Ok(Vec::new());
    };
    view.triples(Some(s), Some(p), None)?
        .into_iter()
        .map(|t| Ok(view.decode(t.o)?))
        .collect()
}

fn one(view: &View<'_>, s: ObjectId, p: &str) -> Result<Option<Value>, RelayError> {
    Ok(objects(view, s, p)?.into_iter().next())
}

fn text(v: Option<Value>) -> Option<String> {
    match v {
        Some(Value::Str(s)) => Some(s),
        _ => None,
    }
}

fn int(v: Option<Value>) -> Option<i64> {
    match v {
        Some(Value::Int(n)) => Some(n),
        _ => None,
    }
}

/// Replace every `(s, p, ?)` live now by `o`.
fn set(
    tx: &mut cz_store::tiramemsu::Tx<'_>,
    s: &str,
    p: &str,
    o: Value,
) -> cz_store::tiramemsu::Result<()> {
    let sid = tx.encode(Value::iri(s))?;
    let pid = tx.encode(Value::iri(p))?;
    tx.retract_matching(Some(sid), Some(pid), None)?;
    tx.assert(sid, pid, o, Valid::ALWAYS)?;
    Ok(())
}

impl SystemFile {
    /// The path of the system file under the relay root.
    pub fn path_in(root: &Path) -> PathBuf {
        root.join("system").join("system.tm")
    }

    /// Opens the system file under `root`, creating it when absent.
    ///
    /// # Errors
    ///
    /// An I/O or graph failure.
    pub fn open(root: &Path) -> Result<SystemFile, RelayError> {
        let path = Self::path_in(root);
        let db = if path.exists() {
            Db::open(&path, OpenOptions::default())?
        } else {
            std::fs::create_dir_all(root.join("system"))?;
            Db::create(&path, Backend::Sqlite, OpenOptions::default())?
        };
        Ok(SystemFile {
            db,
            path,
            writer: Mutex::new(()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn transact(
        &self,
        f: impl FnOnce(&mut cz_store::tiramemsu::Tx<'_>) -> cz_store::tiramemsu::Result<()>,
    ) -> Result<(), RelayError> {
        let _w = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        self.db.transact(TxOptions::default(), f)?;
        Ok(())
    }

    /// Registers an owner and routes its own VID to it. Registering again updates the grant and
    /// the onboarding time and clears an offboarding.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn register(&self, r: &Registration) -> Result<(), RelayError> {
        let owner = owner_iri(&r.owner_vid);
        let store = StoreName::for_vid(&r.owner_vid).as_hex();
        self.transact(|tx| {
            set(tx, &owner, OWNER_VID, Value::str(r.owner_vid.as_str()))?;
            set(tx, &owner, STORE, Value::str(store.as_str()))?;
            set(tx, &owner, GRANT, Value::str(r.grant_id.as_str()))?;
            set(tx, &owner, ONBOARDED_AT, Value::Int(r.onboarded_at))?;
            let sid = tx.encode(Value::iri(owner.as_str()))?;
            let pid = tx.encode(Value::iri(OFFBOARDED_AT))?;
            tx.retract_matching(Some(sid), Some(pid), None)?;
            if let Some(t) = r.offboarded_at {
                tx.assert(sid, pid, Value::Int(t), Valid::ALWAYS)?;
            }
            let route = route_iri(&r.owner_vid);
            set(tx, &route, RECEIVER, Value::str(r.owner_vid.as_str()))?;
            set(tx, &route, ROUTES_TO, Value::iri(owner.as_str()))?;
            Ok(())
        })
    }

    /// The registration of `owner_vid`, if it was ever onboarded.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn registration(&self, owner_vid: &str) -> Result<Option<Registration>, RelayError> {
        let view = self.db.now();
        let Some(s) = view.encode(&Value::iri(owner_iri(owner_vid)))? else {
            return Ok(None);
        };
        self.read_registration(&view, s)
    }

    fn read_registration(
        &self,
        view: &View<'_>,
        s: ObjectId,
    ) -> Result<Option<Registration>, RelayError> {
        let Some(owner_vid) = text(one(view, s, OWNER_VID)?) else {
            return Ok(None);
        };
        Ok(Some(Registration {
            owner_vid,
            grant_id: text(one(view, s, GRANT)?).unwrap_or_default(),
            onboarded_at: int(one(view, s, ONBOARDED_AT)?).unwrap_or(0),
            offboarded_at: int(one(view, s, OFFBOARDED_AT)?),
        }))
    }

    /// Every registered owner, by owner VID.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn owners(&self) -> Result<Vec<Registration>, RelayError> {
        let view = self.db.now();
        let Some(p) = view.encode(&Value::iri(OWNER_VID))? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for t in view.triples(None, Some(p), None)? {
            if let Some(r) = self.read_registration(&view, t.s)? {
                out.push(r);
            }
        }
        out.sort_by(|a, b| a.owner_vid.cmp(&b.owner_vid));
        out.dedup_by(|a, b| a.owner_vid == b.owner_vid);
        Ok(out)
    }

    /// Replaces `owner_vid`'s registry entry, every route to it and its message-count buckets
    /// with `tombstone`, in one transaction: after this the system file names the owner only by
    /// its keyed tag (relay-host "Offboarded owners leave only a tombstone").
    ///
    /// # Errors
    ///
    /// A graph failure.
    // @tg: implements:: [[openspec:relay-host#Offboarded owners leave only a tombstone]] {note: "registry replaced by the tombstone"}
    pub fn retire_owner(&self, owner_vid: &str, tombstone: &Tombstone) -> Result<(), RelayError> {
        let stone = tombstone_iri(&tombstone.tag);
        let owner = owner_iri(owner_vid);
        let view = self.db.now();
        let Some(o) = view.encode(&Value::iri(owner.as_str()))? else {
            return Ok(());
        };
        if self.registration(owner_vid)?.is_none() {
            return Ok(());
        }
        let mut subjects = vec![o];
        for p in [ROUTES_TO, BUCKET_OF] {
            if let Some(p) = view.encode(&Value::iri(p))? {
                subjects.extend(
                    view.triples(None, Some(p), Some(o))?
                        .into_iter()
                        .map(|t| t.s),
                );
            }
        }
        self.transact(|tx| {
            for s in &subjects {
                tx.retract_matching(Some(*s), None, None)?;
            }
            set(
                tx,
                &stone,
                TOMBSTONE_OFFBOARDED_AT,
                Value::Int(tombstone.offboarded_at),
            )?;
            set(
                tx,
                &stone,
                TOMBSTONE_DELETED_AT,
                Value::Int(tombstone.deleted_at),
            )
        })
    }

    /// The tombstone with keyed tag `tag`, if any. Only the operator's check reads it.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn tombstone(&self, tag: &str) -> Result<Option<Tombstone>, RelayError> {
        let view = self.db.now();
        let Some(s) = view.encode(&Value::iri(tombstone_iri(tag)))? else {
            return Ok(None);
        };
        let (Some(offboarded_at), Some(deleted_at)) = (
            int(one(&view, s, TOMBSTONE_OFFBOARDED_AT)?),
            int(one(&view, s, TOMBSTONE_DELETED_AT)?),
        ) else {
            return Ok(None);
        };
        Ok(Some(Tombstone {
            tag: tag.to_string(),
            offboarded_at,
            deleted_at,
        }))
    }

    /// Every tombstone, by tag.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn tombstones(&self) -> Result<Vec<Tombstone>, RelayError> {
        let view = self.db.now();
        let Some(p) = view.encode(&Value::iri(TOMBSTONE_DELETED_AT))? else {
            return Ok(Vec::new());
        };
        let mut tags = Vec::new();
        for t in view.triples(None, Some(p), None)? {
            if let Value::Iri(s) = view.decode(t.s)?
                && let Some(tag) = s.strip_prefix("urn:cz:relay:tombstone:")
            {
                tags.push(tag.to_string());
            }
        }
        tags.sort();
        tags.dedup();
        let mut out = Vec::new();
        for tag in tags {
            out.extend(self.tombstone(&tag)?);
        }
        Ok(out)
    }

    /// Routes messages for `receiver` (an agent, pairwise or node-facing VID of the owner) to
    /// `owner_vid`'s instance.
    ///
    /// # Errors
    ///
    /// `UnknownOwner` when `owner_vid` is not registered, or a graph failure.
    pub fn add_route(&self, receiver: &str, owner_vid: &str) -> Result<(), RelayError> {
        if self.registration(owner_vid)?.is_none() {
            return Err(RelayError::UnknownOwner);
        }
        let route = route_iri(receiver);
        let owner = owner_iri(owner_vid);
        self.transact(|tx| {
            set(tx, &route, RECEIVER, Value::str(receiver))?;
            set(tx, &route, ROUTES_TO, Value::iri(owner.as_str()))?;
            Ok(())
        })
    }

    /// The owner VID whose instance serves `receiver`, read from the routing table alone (no
    /// owner file is opened).
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn route(&self, receiver: &str) -> Result<Option<String>, RelayError> {
        let view = self.db.now();
        let Some(r) = view.encode(&Value::iri(route_iri(receiver)))? else {
            return Ok(None);
        };
        let Some(Value::Iri(owner)) = one(&view, r, ROUTES_TO)? else {
            return Ok(None);
        };
        let Some(o) = view.encode(&Value::iri(owner))? else {
            return Ok(None);
        };
        Ok(text(one(&view, o, OWNER_VID)?))
    }

    /// `owner_vid`'s quota settings: the stored ones, else the defaults.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn quota(&self, owner_vid: &str) -> Result<QuotaSettings, RelayError> {
        let d = QuotaSettings::default();
        let view = self.db.now();
        let Some(s) = view.encode(&Value::iri(owner_iri(owner_vid)))? else {
            return Ok(d);
        };
        let get = |p: &str, dflt: u64| -> Result<u64, RelayError> {
            Ok(int(one(&view, s, p)?)
                .and_then(|n| u64::try_from(n).ok())
                .unwrap_or(dflt))
        };
        Ok(QuotaSettings {
            bytes: get(QUOTA_BYTES, d.bytes)?,
            messages_per_day: get(QUOTA_MESSAGES, d.messages_per_day)?,
            rate_per_minute: get(RATE_LIMIT, d.rate_per_minute)?,
        })
    }

    /// Sets `owner_vid`'s quota settings.
    ///
    /// # Errors
    ///
    /// `UnknownOwner` when it is not registered, or a graph failure.
    pub fn set_quota(&self, owner_vid: &str, q: &QuotaSettings) -> Result<(), RelayError> {
        if self.registration(owner_vid)?.is_none() {
            return Err(RelayError::UnknownOwner);
        }
        let owner = owner_iri(owner_vid);
        let n = |v: u64| Value::Int(i64::try_from(v).unwrap_or(i64::MAX));
        self.transact(|tx| {
            set(tx, &owner, QUOTA_BYTES, n(q.bytes))?;
            set(tx, &owner, QUOTA_MESSAGES, n(q.messages_per_day))?;
            set(tx, &owner, RATE_LIMIT, n(q.rate_per_minute))?;
            Ok(())
        })
    }

    /// The relay's `unfetchedTtl` in ms (m2-mailbox D11): the stored one, else 30 days.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn unfetched_ttl(&self) -> Result<i64, RelayError> {
        let view = self.db.now();
        let Some(s) = view.encode(&Value::iri(SETTINGS))? else {
            return Ok(crate::mailbox::DEFAULT_UNFETCHED_TTL_MS);
        };
        Ok(int(one(&view, s, UNFETCHED_TTL)?).unwrap_or(crate::mailbox::DEFAULT_UNFETCHED_TTL_MS))
    }

    /// Sets the relay's `unfetchedTtl` to `ms`, which must be a whole number of days from 1 to 365.
    ///
    /// # Errors
    ///
    /// `InvalidSetting` outside that range (nothing is written), or a graph failure.
    // @tg: implements:: [[openspec:mailbox#Unfetched owner-custody payloads expire on the relay]] {note: "setting"}
    pub fn set_unfetched_ttl(&self, ms: i64) -> Result<(), RelayError> {
        if ms % DAY_MS != 0
            || !(crate::mailbox::MIN_UNFETCHED_TTL_DAYS..=crate::mailbox::MAX_UNFETCHED_TTL_DAYS)
                .contains(&(ms / DAY_MS))
        {
            return Err(RelayError::InvalidSetting(format!(
                "unfetchedTtl must be 1 to 365 days, got {ms} ms"
            )));
        }
        self.transact(|tx| set(tx, SETTINGS, UNFETCHED_TTL, Value::Int(ms)))
    }

    /// `owner_vid`'s inbound sync cursor (0 before any change set is merged). Owner sync (M3)
    /// advances it; a restore sets it back to the backup's.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn sync_cursor(&self, owner_vid: &str) -> Result<i64, RelayError> {
        let view = self.db.now();
        let Some(s) = view.encode(&Value::iri(owner_iri(owner_vid)))? else {
            return Ok(0);
        };
        Ok(int(one(&view, s, SYNC_CURSOR)?).unwrap_or(0))
    }

    /// Sets `owner_vid`'s inbound sync cursor.
    ///
    /// # Errors
    ///
    /// `UnknownOwner` when it is not registered, or a graph failure.
    pub fn set_sync_cursor(&self, owner_vid: &str, cursor: i64) -> Result<(), RelayError> {
        if self.registration(owner_vid)?.is_none() {
            return Err(RelayError::UnknownOwner);
        }
        let owner = owner_iri(owner_vid);
        self.transact(|tx| set(tx, &owner, SYNC_CURSOR, Value::Int(cursor)))
    }

    /// Counts one message for `owner_vid` at node time `at` (design D8): its own transaction on the
    /// system file, whatever happens to the message afterwards. Buckets older than a day are
    /// retracted in the same transaction.
    ///
    /// # Errors
    ///
    /// A graph failure.
    // @tg: implements:: [[openspec:relay-host#Refused messages count toward the message quota]]
    pub fn count_message(&self, owner_vid: &str, at: i64) -> Result<(), RelayError> {
        self.bump(&owner_iri(owner_vid), at)
    }

    /// Logs an `unknown-owner` refusal at node time `at`: a count in the minute's bucket of
    /// [`UNKNOWN_OWNER_LOG`], with neither the payload nor the receiver VID, so the log does not
    /// tell a VID never hosted from one that offboarded.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn log_unknown_owner(&self, at: i64) -> Result<(), RelayError> {
        self.bump(UNKNOWN_OWNER_LOG, at)
    }

    /// `unknown-owner` refusals in the rolling 24 hours of node time ending at `at`.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn unknown_owner_in_day(&self, at: i64) -> Result<u64, RelayError> {
        self.in_day(UNKNOWN_OWNER_LOG, at)
    }

    /// Adds one to the bucket of `owner`'s (a subject IRI) minute of `at`, retracting buckets a
    /// day old.
    fn bump(&self, owner: &str, at: i64) -> Result<(), RelayError> {
        let owner = owner.to_string();
        let minute = at.div_euclid(MINUTE_MS);
        let bucket = format!("{owner}:minute:{minute}");
        // read and write under the writer lock, so concurrent counts are not lost
        let _w = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let view = self.db.now();
        let current = match view.encode(&Value::iri(bucket.as_str()))? {
            Some(b) => int(one(&view, b, COUNT)?).unwrap_or(0),
            None => 0,
        };
        let stale: Vec<String> = self
            .buckets(&view, &owner)?
            .into_iter()
            .filter(|(m, _)| *m <= minute - DAY_MS / MINUTE_MS)
            .map(|(m, _)| format!("{owner}:minute:{m}"))
            .collect();
        self.db.transact(TxOptions::default(), |tx| {
            set(tx, &bucket, BUCKET_OF, Value::iri(owner.as_str()))?;
            set(tx, &bucket, MINUTE, Value::Int(minute))?;
            set(tx, &bucket, COUNT, Value::Int(current.saturating_add(1)))?;
            for b in &stale {
                let sid = tx.encode(Value::iri(b.as_str()))?;
                tx.retract_matching(Some(sid), None, None)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// `(minute, count)` of every live bucket of `owner` (an owner subject IRI).
    fn buckets(&self, view: &View<'_>, owner: &str) -> Result<Vec<(i64, i64)>, RelayError> {
        let (Some(p), Some(o)) = (
            view.encode(&Value::iri(BUCKET_OF))?,
            view.encode(&Value::iri(owner))?,
        ) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for t in view.triples(None, Some(p), Some(o))? {
            if let (Some(m), Some(c)) = (int(one(view, t.s, MINUTE)?), int(one(view, t.s, COUNT)?))
            {
                out.push((m, c));
            }
        }
        Ok(out)
    }

    /// Messages counted for `owner_vid` in the rolling 24 hours of node time ending at `at`: the
    /// buckets of the last 1440 minutes, the current one included.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn messages_in_day(&self, owner_vid: &str, at: i64) -> Result<u64, RelayError> {
        self.in_day(&owner_iri(owner_vid), at)
    }

    fn in_day(&self, owner: &str, at: i64) -> Result<u64, RelayError> {
        let minute = at.div_euclid(MINUTE_MS);
        let view = self.db.now();
        let n: i64 = self
            .buckets(&view, owner)?
            .into_iter()
            .filter(|(m, _)| *m > minute - DAY_MS / MINUTE_MS && *m <= minute)
            .map(|(_, c)| c)
            .sum();
        Ok(u64::try_from(n).unwrap_or(0))
    }

    /// Every statement live now, decoded as `(subject, predicate, object)` debug strings: the
    /// dump the system-file audit reads.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn dump(&self) -> Result<Vec<(String, String, String)>, RelayError> {
        let view = self.db.now();
        view.triples(None, None, None)?
            .into_iter()
            .map(|t| {
                Ok((
                    format!("{:?}", view.decode(t.s)?),
                    format!("{:?}", view.decode(t.p)?),
                    format!("{:?}", view.decode(t.o)?),
                ))
            })
            .collect()
    }
}
