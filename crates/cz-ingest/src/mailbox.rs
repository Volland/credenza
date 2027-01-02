//! The mailbox's own writes (m2-mailbox design D2): the `acked` statement of an ack. An arrival is
//! the ingest transaction itself, a timeout is `record_timeouts` (one transaction per timeout, so
//! each has its own sequence number), and a refusal is the refusal receipt; entry leases are
//! volatile and written through `cz_store::OwnerStore::claim_lease`.

use cz_store::tiramemsu::{self, Tx, Valid, Value};
use cz_store::{AssertIn, NodeTime, OwnerStore, PartGraph};

use crate::read::{self, iri};
use crate::{IngestError, IngestOutcome};

/// `(entry subject, acked, ms)`: the entry was acked at this node time. Written once, by the first
/// ack that covers the entry (D10); never retracted.
pub const ACKED: &str = "urn:cz:p:acked";
/// The subject of the volatile entry leases: a lease on `(LEASES, entry subject)` (D7).
pub const LEASES: &str = "urn:cz:mailbox:leases";
/// The prefix of a timeout entry's subject, `urn:cz:timedOut:<request record id>`: the subject its
/// `acked` statement and its lease use.
pub const TIMED_OUT_PREFIX: &str = "urn:cz:timedOut:";
/// The holder prefix of a grantee's entry lease, `urn:cz:grant:<grant id>` (D7).
pub const GRANT_HOLDER_PREFIX: &str = "urn:cz:grant:";

/// Writes `acked` at `now` on each of `subjects`, in one transaction (the ack's). Returns how many
/// were written (no transaction when `subjects` is empty).
///
/// # Errors
///
/// A store failure; nothing is then written.
pub fn record_acks(
    store: &OwnerStore,
    subjects: &[String],
    now: NodeTime,
) -> Result<u64, IngestError> {
    if subjects.is_empty() {
        return Ok(0);
    }
    store.commit(&[], |tx| {
        for s in subjects {
            tx.assert_in(
                PartGraph::ItemOf(s),
                iri(s),
                iri(ACKED),
                Value::Int(now.0),
                Valid::ALWAYS,
            )?;
        }
        Ok(())
    })?;
    Ok(u64::try_from(subjects.len()).unwrap_or(u64::MAX))
}

/// The mailbox sequence of an arrival: the transaction that wrote the item `outcome` names (D1).
/// For `Existing`, the sequence of the entry already there; `None` for a refusal, which is outside
/// the sequence. Transaction numbers only increase, so an arrival can never regress the sequence.
///
/// # Errors
///
/// A store failure.
// @tg: implements:: [[openspec:mailbox#Duplicate arrivals are idempotent]]
// @tg: implements:: [[openspec:mailbox#Refused arrivals get a receipt but no entry]]
pub fn arrival_seq(
    store: &OwnerStore,
    outcome: &IngestOutcome,
) -> Result<Option<u64>, IngestError> {
    let item = match outcome {
        IngestOutcome::Admitted { record, .. } | IngestOutcome::Existing { record } => {
            cz_store::vocab::record_iri(record)
        }
        IngestOutcome::ReceiptOnly { receipt } => receipt.clone(),
        IngestOutcome::Refused { .. } => return Ok(None),
    };
    item_seq(store, &item)
}

/// The transaction that wrote item `item`'s `kind` statement.
///
/// # Errors
///
/// A store failure.
pub fn item_seq(store: &OwnerStore, item: &str) -> Result<Option<u64>, IngestError> {
    let view = store.db().now();
    let (Some(s), Some(p)) = (
        read::id(&view, &iri(item))?,
        view.encode(&iri(cz_store::vocab::KIND))?,
    ) else {
        return Ok(None);
    };
    Ok(view
        .triples(Some(s), Some(p), None)?
        .into_iter()
        .next()
        .map(|t| t.t_add.0))
}

/// The entry leases live at `now` that are held under one of the grants `ids`: `(key, holder)`
/// pairs on `urn:cz:mailbox:leases`, read before a revocation's transaction so that it can release
/// them (m2-mailbox design D7, task 5.7). A transaction cannot list leases; the caller is the owner
/// file's single writer, so nothing claims between this read and that transaction.
///
/// # Errors
///
/// A store failure.
pub(crate) fn leases_under(
    store: &OwnerStore,
    ids: &[String],
    now: NodeTime,
) -> Result<Vec<(String, String)>, IngestError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let view = store.db().now();
    let Some(subject) = read::id(&view, &iri(LEASES))? else {
        return Ok(Vec::new());
    };
    let holders: Vec<String> = ids
        .iter()
        .map(|id| format!("{GRANT_HOLDER_PREFIX}{id}"))
        .collect();
    let mut out = Vec::new();
    for (s, key, lease) in view.leases(now.0)? {
        if s != subject {
            continue;
        }
        if let (Value::Iri(key), Value::Iri(holder)) =
            (view.decode(key)?, view.decode(lease.holder)?)
            && holders.contains(&holder)
        {
            out.push((key, holder));
        }
    }
    Ok(out)
}

/// Releases `leases` (from [`leases_under`]) in `tx`.
pub(crate) fn stage_release(tx: &mut Tx<'_>, leases: &[(String, String)]) -> tiramemsu::Result<()> {
    for (key, holder) in leases {
        tx.release_lease(iri(LEASES), iri(key), iri(holder))?;
    }
    Ok(())
}
