//! Grant hooks (m1-protocols-grants-policy, grant-lifecycle): the points where a grant-aware
//! inputs provider (`cz-grants`) takes part in ingest, and the grant statements ingest writes and
//! reads back. Ingest stays the only write path (adr:0024): the hooks decide, ingest writes.
//!
//! - [`GrantHooks::present`] runs after the author signature and before `decide`: it verifies a
//!   presentation attached to the message and returns its grants, which join the decision state
//!   and are stored as `credenza:grants` records in the message's transaction when it is admitted.
//! - [`GrantHooks::admit`] runs after `decide` admits: the built-in rules of `credenza:grants`
//!   (who may write a grant or a revocation), and what the record carries ([`Effect`]).
//! - [`GrantHooks::relay_may_project`] lets a relay keep only a receipt without a valid node
//!   delegation.
//!
//! Each stored grant has a node `urn:cz:grant:<id>` with its record, kind, issuer, grantee, parent,
//! `proofOk` and, once revoked, `revokedAt` and `revokedBy` (see [`crate::vocab`]).

use cz_model::{Grant, GrantKind, Message as ModelMessage, State, Witness};
use cz_store::tiramemsu::{self, Tx, Valid, Value};
use cz_store::{AssertIn, Cid, NodeTime, OwnerStore, PartGraph};

use crate::decode::{Message, ProtocolRef};
use crate::read::{self, iri};
use crate::rules::Refusal;
use crate::{IngestError, vocab};

/// What a hook sees of the message being ingested.
pub struct HookMessage<'a> {
    pub store: &'a OwnerStore,
    /// The decoded message.
    pub message: &'a Message,
    /// The attached data, if any.
    pub data: Option<&'a [u8]>,
    /// The record id the message gets if admitted.
    pub record: Cid,
    /// The TSP sender (the author for local entry).
    pub sender: &'a str,
    /// A presentation attached to the message (first contact, relay grants).
    pub presentation: Option<&'a [u8]>,
    /// The decision state: before `present`, the stored grants; after, with the presented ones.
    pub state: &'a State,
    pub now: NodeTime,
}

/// A grant to add to the decision state and, when `store` is set, to write as a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantEntry {
    /// The grant id: the sha2-256 multihash of the credential's JCS form.
    pub id: String,
    /// The credential's JCS bytes, kept as the record's data.
    pub credential: Vec<u8>,
    /// The model grant derived from the credential and its issuer-proof check.
    pub grant: Grant,
    /// Whether the grant is written when the message is admitted.
    pub store: bool,
}

/// What an admitted message does beyond its own record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Nothing more.
    None,
    /// The message's data is this grant: its record carries it.
    Grant(Box<GrantEntry>),
    /// The message's grant is already stored in this record: ingest writes nothing.
    Existing(Cid),
    /// A revocation: every grant of `ids` is revoked at the message's node time, by `by`, and the
    /// records admitted under them are flagged.
    Revoke { ids: Vec<String>, by: String },
}

/// Why a hook stopped the message: a refusal (a receipt is written) or a store failure.
#[derive(Debug)]
pub enum HookHalt {
    Refuse(Refusal),
    Error(IngestError),
}

impl From<Refusal> for HookHalt {
    fn from(r: Refusal) -> Self {
        HookHalt::Refuse(r)
    }
}

impl From<IngestError> for HookHalt {
    fn from(e: IngestError) -> Self {
        HookHalt::Error(e)
    }
}

/// Grant handling plugged into ingest by a [`crate::CompiledInputs`] provider.
pub trait GrantHooks {
    /// The `credenza:grants` protocol (URI and hash) the provider compiled.
    fn protocol(&self) -> &ProtocolRef;

    /// Verifies the presentation attached to `m` (if any) and returns its grants.
    ///
    /// # Errors
    ///
    /// A refusal (`grant-presentation-invalid`, `relay-holder-mismatch`, `issuer-unresolvable`,
    /// `grant-malformed`, …) or a store failure.
    fn present(&self, m: &HookMessage<'_>) -> Result<Vec<GrantEntry>, HookHalt>;

    /// The built-in rules of `credenza:grants` for a message `decide` admitted under `witness`.
    ///
    /// # Errors
    ///
    /// A refusal (`no-authority`, `grant-not-attenuated`, …) or a store failure.
    fn admit(&self, m: &HookMessage<'_>, witness: &Witness) -> Result<Effect, HookHalt>;

    /// On a relay, whether the node may project `m` (a valid node delegation covers it).
    fn relay_may_project(&self, state: &State, m: &ModelMessage) -> bool {
        let _ = (state, m);
        true
    }
}

/// The node of grant `id`.
pub fn grant_iri(id: &str) -> String {
    format!("urn:cz:grant:{id}")
}

fn kind_name(k: GrantKind) -> &'static str {
    match k {
        GrantKind::Delegation => "delegation",
        GrantKind::Relay => "relay",
    }
}

/// Whether grant `id` is stored (its node names a record).
///
/// # Errors
///
/// A store failure.
pub fn is_stored(store: &OwnerStore, id: &str) -> Result<bool, IngestError> {
    Ok(grant_record(store, id)?.is_some())
}

/// The record that carries grant `id`, when it is stored.
///
/// # Errors
///
/// A store failure.
pub fn grant_record(store: &OwnerStore, id: &str) -> Result<Option<String>, IngestError> {
    let view = store.db().now();
    let Some(s) = read::id(&view, &iri(&grant_iri(id)))? else {
        return Ok(None);
    };
    Ok(read::iri_of(read::one(&view, s, vocab::GRANT_RECORD)?))
}

/// Writes the node of a stored grant, pointing at the record that carries its credential.
pub(crate) fn stage_grant(tx: &mut Tx<'_>, e: &GrantEntry, record: &str) -> tiramemsu::Result<()> {
    let g = iri(&grant_iri(&e.id));
    let all = Valid::ALWAYS;
    tx.assert_in(
        PartGraph::System,
        &g,
        iri(vocab::GRANT_ID),
        Value::str(&*e.id),
        all,
    )?;
    tx.assert_in(
        PartGraph::System,
        &g,
        iri(vocab::GRANT_RECORD),
        iri(record),
        all,
    )?;
    tx.assert_in(
        PartGraph::System,
        &g,
        iri(vocab::GRANT_KIND),
        Value::str(kind_name(e.grant.kind)),
        all,
    )?;
    tx.assert_in(
        PartGraph::System,
        &g,
        iri(vocab::GRANT_ISSUER),
        Value::str(&*e.grant.issuer),
        all,
    )?;
    tx.assert_in(
        PartGraph::System,
        &g,
        iri(vocab::GRANTEE),
        Value::str(&*e.grant.grantee),
        all,
    )?;
    if let Some(p) = &e.grant.parent {
        tx.assert_in(
            PartGraph::System,
            &g,
            iri(vocab::GRANT_PARENT),
            Value::str(&**p),
            all,
        )?;
    }
    tx.assert_in(
        PartGraph::System,
        &g,
        iri(vocab::GRANT_PROOF_OK),
        Value::Bool(e.grant.proof_ok),
        all,
    )?;
    tx.assert_in(
        PartGraph::ItemOf(record),
        iri(record),
        iri(vocab::CARRIES_GRANT),
        g,
        all,
    )?;
    Ok(())
}

/// Revokes the grants `ids` at node time `now` by `by` (each once: revocation is permanent and
/// keeps its first time), retracts their records' projected graphs, and flags every record
/// admitted under any of them with `grantRevokedAt`. Returns how many grants were revoked.
pub(crate) fn stage_revoke(
    tx: &mut Tx<'_>,
    ids: &[String],
    by: &str,
    now: NodeTime,
) -> tiramemsu::Result<u64> {
    let mut n = 0;
    let p_at = tx.encode(iri(vocab::REVOKED_AT))?;
    for id in ids {
        let g = tx.encode(iri(&grant_iri(id)))?;
        if !tx.live_rows(Some(g), Some(p_at), None)?.is_empty() {
            continue;
        }
        tx.assert_in(PartGraph::System, g, p_at, Value::Int(now.0), Valid::ALWAYS)?;
        tx.assert_in(
            PartGraph::System,
            g,
            iri(vocab::REVOKED_BY),
            Value::str(by),
            Valid::ALWAYS,
        )?;
        n += 1;
        let p_rec = tx.encode(iri(vocab::GRANT_RECORD))?;
        let records: Vec<_> = tx
            .live_rows(Some(g), Some(p_rec), None)?
            .into_iter()
            .map(|r| r.o)
            .collect();
        for r in records {
            if let Value::Iri(rec) = tx.decode(cz_store::tiramemsu::ObjectId::from_raw(r))? {
                crate::project::retract_graph(tx, &rec)?;
            }
        }
        flag(tx, id, now)?;
    }
    Ok(n)
}

/// Flags the records admitted under grant `id` with `grantRevokedAt = now`, once.
fn flag(tx: &mut Tx<'_>, id: &str, now: NodeTime) -> tiramemsu::Result<()> {
    let Some(p_grant) = tx.lookup(&iri(vocab::ADMITTED_GRANT))? else {
        return Ok(());
    };
    let Some(o) = tx.lookup(&Value::str(id))? else {
        return Ok(());
    };
    let p_rev = tx.encode(iri(vocab::GRANT_REVOKED_AT))?;
    for row in tx.live_rows(None, Some(p_grant), Some(o))? {
        let s = cz_store::tiramemsu::ObjectId::from_raw(row.s);
        if tx.live_rows(Some(s), Some(p_rev), None)?.is_empty() {
            tx.assert_in(
                PartGraph::System,
                s,
                p_rev,
                Value::Int(now.0),
                Valid::ALWAYS,
            )?;
        }
    }
    Ok(())
}

/// A grant as stored: its id, the record carrying it, the credential bytes (the record's data,
/// `None` once erased or expired), the issuer-proof result and its revocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredGrant {
    pub id: String,
    pub record: String,
    pub credential: Option<Vec<u8>>,
    pub proof_ok: bool,
    /// Node time of the revocation.
    pub revoked_at: Option<i64>,
    /// The VID that revoked it.
    pub revoked_by: Option<String>,
    /// Node time the record carrying it was received.
    pub received_at: Option<i64>,
}

/// Every grant of the owner store, in id order.
///
/// # Errors
///
/// A store failure.
pub fn stored_grants(store: &OwnerStore) -> Result<Vec<StoredGrant>, IngestError> {
    let rows = {
        let view = store.db().now();
        let Some(p) = read::id(&view, &iri(vocab::GRANT_ID))? else {
            return Ok(Vec::new());
        };
        let mut rows = Vec::new();
        for t in view.triples(None, Some(p), None)? {
            let id = match view.decode(t.o)? {
                Value::Str(s) => s,
                _ => continue,
            };
            let Some(record) = read::iri_of(read::one(&view, t.s, vocab::GRANT_RECORD)?) else {
                continue;
            };
            let proof_ok = matches!(
                read::one(&view, t.s, vocab::GRANT_PROOF_OK)?,
                Some(Value::Bool(true))
            );
            let revoked_at = read::int(read::one(&view, t.s, vocab::REVOKED_AT)?);
            let revoked_by = read::string(read::one(&view, t.s, vocab::REVOKED_BY)?);
            rows.push((id, record, proof_ok, revoked_at, revoked_by));
        }
        rows
    };
    let mut out = Vec::with_capacity(rows.len());
    for (id, record, proof_ok, revoked_at, revoked_by) in rows {
        let info = store.item(&record)?;
        out.push(StoredGrant {
            credential: store.read_data(&record)?,
            received_at: info.and_then(|i| i.received_at).map(|t| t.0),
            id,
            record,
            proof_ok,
            revoked_at,
            revoked_by,
        });
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out.dedup_by(|a, b| a.id == b.id);
    Ok(out)
}
