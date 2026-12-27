//! The mailbox over an owner file (m2-mailbox design D1–D11, "Rust shape"): [`Mailbox`] reads the
//! model's [`MailBox`] back from the receipts ingest wrote, decides every operation with
//! [`crate::model::apply`], and then makes the writes that decision implies. So the public
//! operations refine the proven model by construction; what this module adds is the mapping
//! between the owner file and the model's box.
//!
//! The mapping (design "Rust shape" table):
//!
//! - An **entry** is an admitted message record (a record with `op`, not a presented grant or an
//!   imported DID version) or a relay's receipt-only or held receipt. Its sequence is the
//!   transaction that wrote its `kind` statement, which is the ingest transaction (D1, D2). Its hash
//!   is the record id, or the receipt IRI for a receipt.
//! - A **timeout entry** is a request record's `timedOut` statement: its sequence is the
//!   transaction that wrote it (one per transaction, `cz_ingest::record_timeouts`), its hash
//!   `timedOut:<request id>` and its subject `urn:cz:timedOut:<request id>`. Its node time is the
//!   statement's value, the request's deadline (the model records the tick's time; no operation
//!   reads it, and the deadline is at most the tick's time).
//! - A **refusal** is a receipt with a stage and a rule.
//! - **Acked** is an `urn:cz:p:acked` statement (or the store's `ackedAt`), and **blob** means the
//!   item has a data CID whose content is neither expired nor erased. A relay's receipt-only
//!   receipt has no payload to keep, so its blob is absent from the start.
//! - A **lease** is the tiramemsu lease on `(urn:cz:mailbox:leases, entry subject)`. Its holder is
//!   the owner VID or `urn:cz:grant:<grant id>`, and the holder VID of a grant lease is that grant's
//!   grantee (D7).
//! - `last` is the file's last transaction number; `lastAt` is the caller's node time.
//!
//! Each operation reads, decides and writes without locking: the caller is the owner file's single
//! writer (the relay's tenant, or the device's store), as for ingest.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use cz_authz::chain::find_grant;
use cz_ingest::mailbox::{ACKED, GRANT_HOLDER_PREFIX, LEASES, TIMED_OUT_PREFIX, record_acks};
use cz_ingest::{IngestError, record_timeouts, vocab as iv};
use cz_model::mailbox::{
    AckTarget, Entry, Kind, Lease, MailBox, Op, PullFilter, Refusal, Reply, Retention,
};
use cz_model::{Custody, Grant, Host, Record, Stage, State, Time};
use cz_store::tiramemsu::{self, LeaseClaim, ObjectId, Value, View};
use cz_store::{NodeTime, OwnerStore, StoreError, vocab as sv};

use crate::model::{self, chain_revoked};

/// The policy cap on entry lease durations, by default (D7).
pub const DEFAULT_MAX_LEASE: Time = 300_000;
/// One day in milliseconds.
pub const DAY: Time = 86_400_000;
/// The relay's `unfetchedTtl` by default: 30 days (D11).
pub const DEFAULT_UNFETCHED_TTL: Time = 30 * DAY;
/// The rule a subscription ends with when its grant's chain is revoked (D9).
pub const GRANT_REVOKED: &str = "grant-revoked";

/// What the mailbox needs from the installed protocols: a type's custody and its reply ttl.
pub trait Protocols {
    /// The custody of the type at `path` of `protocol` (`node` when unknown).
    fn custody(&self, protocol: &str, path: &[String]) -> Custody;
    /// The reply ttl of the type at `path` of `protocol`, when it is a request type.
    fn reply_ttl(&self, protocol: &str, path: &[String]) -> Option<Time>;
}

impl Protocols for cz_protocol::Installed {
    fn custody(&self, protocol: &str, path: &[String]) -> Custody {
        self.get(protocol)
            .and_then(|c| c.type_spec(path))
            .map_or(Custody::Node, |t| t.custody)
    }

    fn reply_ttl(&self, protocol: &str, path: &[String]) -> Option<Time> {
        self.get(protocol)
            .and_then(|c| c.type_spec(path))
            .and_then(|t| t.response.as_ref())
            .map(|r| r.ttl_ms)
    }
}

/// The mailbox settings of one owner file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// `core` on devices, `relay` in `credenza-relay`.
    pub host: Host,
    /// The cap on entry lease durations.
    pub max_lease: Time,
    /// On the relay, unacked opaque payloads are deleted this long after arrival (D11).
    pub unfetched_ttl: Time,
}

impl Settings {
    /// A device's mailbox.
    pub fn core() -> Self {
        Self {
            host: Host::Core,
            max_lease: DEFAULT_MAX_LEASE,
            unfetched_ttl: DEFAULT_UNFETCHED_TTL,
        }
    }

    /// A relay's mailbox with this `unfetchedTtl`.
    pub fn relay(unfetched_ttl: Time) -> Self {
        Self {
            host: Host::Relay,
            max_lease: DEFAULT_MAX_LEASE,
            unfetched_ttl,
        }
    }
}

/// Why a mailbox operation failed without deciding: the owner file failed or holds statements the
/// mailbox cannot read back. Nothing of a failed write is committed.
#[derive(Debug, thiserror::Error)]
pub enum MailboxError {
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("ingest: {0}")]
    Ingest(#[from] IngestError),
    #[error("graph: {0}")]
    Graph(#[from] tiramemsu::Error),
}

/// What a subscription delivers now (D9): the entries its filter and `mayPull` let through, and,
/// once the grant's chain is revoked, the rule it ends with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    pub entries: Vec<Entry>,
    pub ended: Option<&'static str>,
}

/// The mailbox of one owner file.
pub struct Mailbox<'a> {
    store: &'a OwnerStore,
    protocols: &'a dyn Protocols,
    settings: Settings,
}

fn time(n: i64) -> Time {
    u64::try_from(n).unwrap_or(0)
}

fn node(t: Time) -> NodeTime {
    NodeTime(i64::try_from(t).unwrap_or(i64::MAX))
}

fn stage_of(s: &str) -> Option<Stage> {
    match s {
        "envelope" => Some(Stage::Envelope),
        "admission" => Some(Stage::Admission),
        "post" => Some(Stage::Post),
        _ => None,
    }
}

/// The subject an entry's `acked` statement and lease use.
pub fn subject_of(hash: &str) -> String {
    if hash.starts_with("urn:") {
        hash.to_string()
    } else if hash.starts_with("timedOut:") {
        format!("urn:cz:{hash}")
    } else {
        format!("urn:cz:record:{hash}")
    }
}

/// The entry hash of a subject: the inverse of [`subject_of`].
pub fn hash_of(subject: &str) -> String {
    if let Some(id) = iv::record_id(subject) {
        id.to_string()
    } else if let Some(rest) = subject.strip_prefix(TIMED_OUT_PREFIX) {
        format!("timedOut:{rest}")
    } else {
        subject.to_string()
    }
}

/// The lease holder IRI of `who` acting under `g` (D7).
pub fn holder_iri(owner: &str, who: &str, g: Option<&Grant>) -> String {
    match g {
        Some(g) if who != owner => format!("{GRANT_HOLDER_PREFIX}{}", g.id),
        _ => who.to_string(),
    }
}

fn lease_holder_iri(l: &Lease) -> String {
    match &l.grant {
        Some(gid) => format!("{GRANT_HOLDER_PREFIX}{gid}"),
        None => l.holder.clone(),
    }
}

struct Reader<'v, 'a> {
    view: &'v View<'a>,
}

impl Reader<'_, '_> {
    fn pid(&self, p: &str) -> Result<Option<ObjectId>, MailboxError> {
        Ok(self.view.encode(&Value::iri(p))?)
    }

    fn one(&self, s: ObjectId, p: &str) -> Result<Option<Value>, MailboxError> {
        let Some(p) = self.pid(p)? else {
            return Ok(None);
        };
        match self
            .view
            .triples(Some(s), Some(p), None)?
            .into_iter()
            .next()
        {
            Some(t) => Ok(Some(self.view.decode(t.o)?)),
            None => Ok(None),
        }
    }

    fn text(&self, s: ObjectId, p: &str) -> Result<Option<String>, MailboxError> {
        Ok(match self.one(s, p)? {
            Some(Value::Str(v)) => Some(v),
            Some(Value::Iri(v)) => Some(v),
            _ => None,
        })
    }

    fn int(&self, s: ObjectId, p: &str) -> Result<Option<i64>, MailboxError> {
        Ok(match self.one(s, p)? {
            Some(Value::Int(n)) => Some(n),
            _ => None,
        })
    }

    fn has(&self, s: ObjectId, p: &str) -> Result<bool, MailboxError> {
        Ok(self.one(s, p)?.is_some())
    }

    fn acked(&self, subject: &str) -> Result<bool, MailboxError> {
        let Some(s) = self.view.encode(&Value::iri(subject))? else {
            return Ok(false);
        };
        Ok(self.has(s, ACKED)? || self.has(s, sv::ACKED_AT)?)
    }

    fn blob(&self, s: ObjectId) -> Result<bool, MailboxError> {
        Ok(self.has(s, sv::DATA_CID)?
            && !self.has(s, sv::EXPIRED_AT)?
            && !self.has(s, sv::ERASED_AT)?)
    }

    fn retention(&self, s: ObjectId) -> Result<Retention, MailboxError> {
        Ok(match self.text(s, sv::RETENTION)?.as_deref() {
            Some("until-ack") => Retention::UntilAck,
            Some("ttl") => Retention::Ttl {
                expires_at: time(self.int(s, sv::EXPIRES_AT)?.unwrap_or(0)),
            },
            _ => Retention::Forever,
        })
    }
}

impl<'a> Mailbox<'a> {
    pub fn new(store: &'a OwnerStore, protocols: &'a dyn Protocols, settings: Settings) -> Self {
        Self {
            store,
            protocols,
            settings,
        }
    }

    pub fn settings(&self) -> Settings {
        self.settings
    }

    fn opaque(&self, custody: Custody) -> bool {
        self.settings.host == Host::Relay && custody == Custody::Owner
    }

    fn record_entry(
        &self,
        r: &Reader<'_, '_>,
        s: ObjectId,
        subject: &str,
        seq: u64,
    ) -> Result<Option<Entry>, MailboxError> {
        let Some(op) = r.text(s, iv::OP)? else {
            return Ok(None);
        };
        if r.has(s, iv::PRESENTED_IN)? || r.has(s, iv::IMPORTED_BY)? {
            return Ok(None);
        }
        let Some(id) = iv::record_id(subject) else {
            return Ok(None);
        };
        let protocol = r.text(s, iv::PROTOCOL_HASH)?.unwrap_or_default();
        let path: Vec<String> = r
            .text(s, iv::PATH)?
            .and_then(|p| serde_json::from_str(&p).ok())
            .unwrap_or_default();
        let added_at = time(r.int(s, sv::RECEIVED_AT)?.unwrap_or(0));
        let sender = r.text(s, sv::SENDER)?.unwrap_or_default();
        let custody = self.protocols.custody(&protocol, &path);
        let deadline = if op == "create" {
            self.protocols
                .reply_ttl(&protocol, &path)
                .map(|ttl| added_at.saturating_add(ttl))
        } else {
            None
        };
        let record = Record {
            id: id.to_string(),
            protocol,
            path,
            author: r.text(s, iv::AUTHOR)?.unwrap_or_else(|| sender.clone()),
            recipient: r.text(s, iv::RECIPIENT)?,
            parent: r.text(s, iv::PARENT)?,
            added_at,
        };
        Ok(Some(Entry {
            seq,
            hash: id.to_string(),
            kind: Kind::Message,
            sender,
            record,
            custody,
            is_opaque: self.opaque(custody),
            retention: r.retention(s)?,
            deadline,
            acked: r.acked(subject)?,
            blob: r.blob(s)?,
        }))
    }

    fn receipt_entry(
        &self,
        r: &Reader<'_, '_>,
        s: ObjectId,
        subject: &str,
        seq: u64,
    ) -> Result<Option<Entry>, MailboxError> {
        match r.text(s, iv::OUTCOME)?.as_deref() {
            Some("receiptOnly") | Some(iv::HELD) => {}
            _ => return Ok(None),
        }
        let sender = r.text(s, sv::SENDER)?.unwrap_or_default();
        let added_at = time(r.int(s, sv::RECEIVED_AT)?.unwrap_or(0));
        let record = Record {
            id: subject.to_string(),
            protocol: String::new(),
            path: Vec::new(),
            author: sender.clone(),
            recipient: r.text(s, iv::INNER_RECEIVER)?,
            parent: None,
            added_at,
        };
        Ok(Some(Entry {
            seq,
            hash: subject.to_string(),
            kind: Kind::Message,
            sender,
            record,
            custody: Custody::Owner,
            is_opaque: self.opaque(Custody::Owner),
            retention: r.retention(s)?,
            deadline: None,
            acked: r.acked(subject)?,
            blob: r.blob(s)?,
        }))
    }

    /// The model's box of this owner file at node time `at`, with the leases live at `at`.
    ///
    /// # Errors
    ///
    /// A graph failure.
    // @tg: implements:: [[openspec:mailbox#The mailbox sequence is the transaction number]]
    // @tg: implements:: [[openspec:mailbox#Every accepted arrival has exactly one entry]]
    // @tg: implements:: [[openspec:mailbox#Order is FIFO per sender only]]
    pub fn snapshot(&self, s: &State, at: Time) -> Result<MailBox, MailboxError> {
        let view = self.store.db().now();
        let r = Reader { view: &view };
        let mut entries = Vec::new();
        let mut refused = Vec::new();
        if let Some(kind) = r.pid(sv::KIND)? {
            for t in view.triples(None, Some(kind), None)? {
                let Value::Iri(subject) = view.decode(t.s)? else {
                    continue;
                };
                let seq = t.t_add.0;
                let entry = match view.decode(t.o)? {
                    Value::Iri(k) if k == sv::KIND_RECORD => {
                        self.record_entry(&r, t.s, &subject, seq)?
                    }
                    Value::Iri(k) if k == sv::KIND_RECEIPT => {
                        if let (Some(stage), Some(rule)) =
                            (r.text(t.s, sv::STAGE)?, r.text(t.s, sv::RULE)?)
                        {
                            if let Some(stage) = stage_of(&stage) {
                                refused.push(Refusal {
                                    hash: subject.clone(),
                                    stage,
                                    rule,
                                    at: time(r.int(t.s, sv::RECEIVED_AT)?.unwrap_or(0)),
                                });
                            }
                            None
                        } else {
                            self.receipt_entry(&r, t.s, &subject, seq)?
                        }
                    }
                    _ => None,
                };
                entries.extend(entry);
            }
        }
        if let Some(p) = r.pid(iv::TIMED_OUT)? {
            for t in view.triples(None, Some(p), None)? {
                let Value::Iri(subject) = view.decode(t.s)? else {
                    continue;
                };
                let Some(request) = self.record_entry(&r, t.s, &subject, 0)? else {
                    continue;
                };
                let at_deadline = match view.decode(t.o)? {
                    Value::Int(n) => time(n),
                    _ => request.record.added_at,
                };
                let hash = model::timeout_hash(&request.hash);
                let mut record = request.record.clone();
                record.added_at = at_deadline;
                entries.push(Entry {
                    seq: t.t_add.0,
                    acked: r.acked(&subject_of(&hash))?,
                    hash,
                    kind: Kind::TimedOut {
                        request: request.hash.clone(),
                    },
                    sender: self.store.vid().to_string(),
                    record,
                    custody: request.custody,
                    is_opaque: request.is_opaque,
                    retention: Retention::Forever,
                    deadline: None,
                    blob: false,
                });
            }
        }
        entries.sort_by_key(|e| e.seq);
        refused.sort_by(|a, b| a.at.cmp(&b.at).then_with(|| a.hash.cmp(&b.hash)));
        let mut leases = Vec::new();
        if let Some(subj) = r.pid(LEASES)? {
            let at_i = i64::try_from(at).unwrap_or(i64::MAX);
            for (ls, key, lease) in view.leases(at_i)? {
                if ls != subj {
                    continue;
                }
                let (Value::Iri(key), Value::Iri(holder)) =
                    (view.decode(key)?, view.decode(lease.holder)?)
                else {
                    continue;
                };
                let (holder, grant) = match holder.strip_prefix(GRANT_HOLDER_PREFIX) {
                    Some(gid) => (
                        find_grant(s, gid).map_or_else(|| holder.clone(), |g| g.grantee.clone()),
                        Some(gid.to_string()),
                    ),
                    None => (holder.clone(), None),
                };
                leases.push(Lease {
                    hash: hash_of(&key),
                    holder,
                    expires: time(lease.expires_at),
                    grant,
                });
            }
        }
        Ok(MailBox {
            owner: self.store.vid().to_string(),
            host: self.settings.host,
            last: self.store.last_t()?,
            last_at: at,
            max_lease: self.settings.max_lease,
            unfetched_ttl: self.settings.unfetched_ttl,
            entries,
            leases,
            refused,
        })
    }

    /// The entries after `cursor` that `filter` matches, in sequence order, whoever may see them
    /// (the owner's view).
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn entries_after(
        &self,
        s: &State,
        cursor: u64,
        filter: &PullFilter,
        at: Time,
    ) -> Result<Vec<Entry>, MailboxError> {
        Ok(self
            .snapshot(s, at)?
            .entries
            .into_iter()
            .filter(|e| e.seq > cursor && model::filter_matches(filter, e))
            .collect())
    }

    /// Decides `op` with the model on the current box, makes the writes the decision implies,
    /// and returns the model's reply (for a tick that appends a timeout, with the sequence the
    /// timeout was written at). An arrival is not a mailbox operation: ingest makes it.
    ///
    /// # Errors
    ///
    /// A store or graph failure.
    pub fn apply(&self, s: &State, op: &Op) -> Result<Reply, MailboxError> {
        match op {
            Op::Arrive { .. } => Ok(Reply::Error {
                rule: "arrival-is-ingest".to_string(),
            }),
            Op::Pull { at, .. } => {
                let b = self.snapshot(s, *at)?;
                Ok(model::apply(s, &b, op).1)
            }
            Op::Ack { at, .. } => self.ack_op(s, op, *at),
            Op::Claim { who, g, h, at, .. } => self.claim_op(s, op, who, g.as_ref(), h, *at),
            Op::Release { who, h, at } => self.release_op(s, who, h, *at),
            Op::Tick { at, .. } => self.tick(s, *at),
        }
    }

    /// `pull` (D4, D5): the entries after `cursor` that `mayPull` allows and `filter` matches, at
    /// most `limit`. Writes nothing.
    ///
    /// # Errors
    ///
    /// A graph failure.
    // @tg: implements:: [[openspec:mailbox#Pull returns visible entries after the cursor]]
    // @tg: implements:: [[openspec:mailbox#Paging from the last sequence loses nothing]]
    #[allow(clippy::too_many_arguments)]
    pub fn pull(
        &self,
        s: &State,
        who: &str,
        g: Option<&Grant>,
        cursor: u64,
        filter: &PullFilter,
        limit: u64,
        at: Time,
    ) -> Result<Vec<Entry>, MailboxError> {
        let op = Op::Pull {
            who: who.to_string(),
            g: g.cloned(),
            cursor,
            f: filter.clone(),
            limit,
            at,
        };
        match self.apply(s, &op)? {
            Reply::Entries { es } => Ok(es),
            _ => Ok(Vec::new()),
        }
    }

    /// `ack` of one entry or of every entry up to a sequence (D3, D10).
    ///
    /// # Errors
    ///
    /// A store or graph failure.
    pub fn ack(
        &self,
        s: &State,
        who: &str,
        g: Option<&Grant>,
        target: &AckTarget,
        at: Time,
    ) -> Result<Reply, MailboxError> {
        self.apply(
            s,
            &Op::Ack {
                who: who.to_string(),
                g: g.cloned(),
                target: target.clone(),
                at,
            },
        )
    }

    /// `claim` of an entry lease for `dur`, capped at `maxLease` (D7, D8).
    ///
    /// # Errors
    ///
    /// A store or graph failure.
    pub fn claim(
        &self,
        s: &State,
        who: &str,
        g: Option<&Grant>,
        h: &str,
        dur: Time,
        at: Time,
    ) -> Result<Reply, MailboxError> {
        self.apply(
            s,
            &Op::Claim {
                who: who.to_string(),
                g: g.cloned(),
                h: h.to_string(),
                dur,
                at,
            },
        )
    }

    /// `release` of `who`'s lease on `h`.
    ///
    /// # Errors
    ///
    /// A store or graph failure.
    pub fn release(&self, s: &State, who: &str, h: &str, at: Time) -> Result<Reply, MailboxError> {
        self.apply(
            s,
            &Op::Release {
                who: who.to_string(),
                h: h.to_string(),
                at,
            },
        )
    }

    // @tg: implements:: [[openspec:mailbox#Ack keeps the receipt and applies retention]]
    // @tg: implements:: [[openspec:mailbox#Ack up to a cursor covers only what the acker may ack]]
    fn ack_op(&self, s: &State, op: &Op, at: Time) -> Result<Reply, MailboxError> {
        let b = self.snapshot(s, at)?;
        let (b2, reply) = model::apply(s, &b, op);
        let newly: Vec<(&Entry, &Entry)> = b
            .entries
            .iter()
            .zip(&b2.entries)
            .filter(|(e, e2)| !e.acked && e2.acked)
            .collect();
        let subjects: Vec<String> = newly.iter().map(|(e, _)| subject_of(&e.hash)).collect();
        record_acks(self.store, &subjects, node(at))?;
        // Hygiene (D7): a lease on an acked entry whose grant chain is revoked at `at` is not live
        // for the model; release it from the volatile table too.
        for l in b.leases.iter().filter(|l| {
            newly.iter().any(|(e, _)| e.hash == l.hash)
                && l.grant
                    .as_ref()
                    .is_some_and(|gid| chain_revoked(s, gid, at))
        }) {
            self.store
                .release_lease(LEASES, &subject_of(&l.hash), &lease_holder_iri(l))?;
        }
        for (e, e2) in newly {
            if e.blob && !e2.blob {
                let subject = subject_of(&e.hash);
                if e.retention == Retention::UntilAck {
                    self.store.ack(&subject, node(at))?;
                } else {
                    self.store.release_blob(&subject, node(at))?;
                }
            }
        }
        Ok(reply)
    }

    // @tg: implements:: [[openspec:mailbox#Leases are exclusive and expire at node time]]
    // @tg: implements:: [[openspec:mailbox#Leases end when their grant is revoked]]
    fn claim_op(
        &self,
        s: &State,
        op: &Op,
        who: &str,
        g: Option<&Grant>,
        h: &str,
        at: Time,
    ) -> Result<Reply, MailboxError> {
        let b = self.snapshot(s, at)?;
        let (_, reply) = model::apply(s, &b, op);
        let Reply::Leased { expires } = reply else {
            return Ok(reply);
        };
        let holder = holder_iri(&b.owner, who, g);
        let key = subject_of(h);
        let until = i64::try_from(expires).unwrap_or(i64::MAX);
        // The model granted the claim, so another holder's lease on `h` live by expiry is one
        // whose grant chain is revoked at `at` (D7): it is released in the claim's transaction.
        let stale = b
            .leases
            .iter()
            .find(|l| l.hash == h && lease_holder_iri(l) != holder)
            .map(lease_holder_iri);
        let claim = match stale {
            Some(old) => {
                self.store
                    .claim_lease_replacing(LEASES, &key, &old, &holder, node(at), until)?
            }
            None => self
                .store
                .claim_lease(LEASES, &key, &holder, node(at), until)?,
        };
        Ok(match claim {
            LeaseClaim::Granted(_) => Reply::Leased { expires },
            LeaseClaim::Held(_) => Reply::Error {
                rule: "lease-held".to_string(),
            },
        })
    }

    fn release_op(&self, s: &State, who: &str, h: &str, at: Time) -> Result<Reply, MailboxError> {
        let b = self.snapshot(s, at)?;
        for l in b.leases.iter().filter(|l| l.hash == h && l.holder == who) {
            self.store
                .release_lease(LEASES, &subject_of(h), &lease_holder_iri(l))?;
        }
        Ok(Reply::Released)
    }

    /// `tick` at node time `at` (D6, D11): ttl payloads past their time and, on the relay, unacked
    /// opaque payloads past `addedAt + unfetchedTtl` lose their blob; then the earliest expired
    /// request with no reply and no timeout gets one timeout entry, in its own transaction.
    ///
    /// # Errors
    ///
    /// A store or graph failure.
    // @tg: implements:: [[openspec:mailbox#Requests time out at their deadline]]
    // @tg: implements:: [[openspec:mailbox#Unfetched owner-custody payloads expire on the relay]]
    pub fn tick(&self, s: &State, at: Time) -> Result<Reply, MailboxError> {
        let b = self.snapshot(s, at)?;
        let tx = b.last.saturating_add(1);
        let (b2, reply) = model::apply(s, &b, &Op::Tick { tx, at });
        self.store.sweep_expired(node(at))?;
        for (e, e2) in b.entries.iter().zip(&b2.entries) {
            if e.blob && !e2.blob && e.is_opaque {
                self.store.release_blob(&subject_of(&e.hash), node(at))?;
            }
        }
        if let Reply::Appended { .. } = reply {
            let request = b2.entries.last().and_then(|t| match &t.kind {
                Kind::TimedOut { request } => b.entries.iter().find(|e| e.hash == *request),
                Kind::Message => None,
            });
            if let Some(r) = request {
                let deadline = i64::try_from(r.deadline.unwrap_or(at)).unwrap_or(i64::MAX);
                record_timeouts(self.store, &[(subject_of(&r.hash), deadline)])?;
                return Ok(Reply::Appended {
                    seq: self.store.last_t()?,
                });
            }
        }
        Ok(reply)
    }

    /// `subscribe_from` (D9): what a subscription after `cursor` delivers now: the entries its
    /// filter matches that `mayPull` allows at each entry's own node time, up to the first entry
    /// at whose time the grant's chain is revoked; and `grant-revoked` once that chain is revoked
    /// at `at`. The caller re-runs it after each commit and closes the stream when it has ended.
    ///
    /// # Errors
    ///
    /// A graph failure.
    // @tg: implements:: [[openspec:mailbox#Subscriptions end when their grant is revoked]]
    pub fn subscribe_from(
        &self,
        s: &State,
        who: &str,
        g: Option<&Grant>,
        cursor: u64,
        filter: &PullFilter,
        at: Time,
    ) -> Result<Delivery, MailboxError> {
        let b = self.snapshot(s, at)?;
        let who_vid = who.to_string();
        let entries = model::subscription_deliveries(s, &b, &who_vid, g, cursor, filter);
        let ended = match g {
            Some(g) if who != b.owner && chain_revoked(s, &g.id, at) => Some(GRANT_REVOKED),
            _ => None,
        };
        Ok(Delivery { entries, ended })
    }
}
