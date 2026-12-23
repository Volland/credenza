//! Grant requests (grant-lifecycle "Grant requests need owner approval", design D13): `request`
//! records under `credenza:grants` carry a proposed scope and a TTL and confer no authority; the
//! owner answers with a grant (equal or narrower) or a `decline` as the request's child. This
//! module lists the requests and their deadlines, for the owner's approval UI and for the
//! `timedOut` receipt that `cz-protocol`'s response TTL writes (task 2.8).

use cz_ingest::{IngestError, ProtocolRef};
use cz_store::{Cid, NodeTime, OwnerStore};

use crate::inputs::LoadedGrant;
use crate::protocol::{GrantRequestDoc, PATH_DECLINE, PATH_REQUEST};

/// A stored grant request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRequest {
    pub record: Cid,
    pub requester: String,
    pub request: GrantRequestDoc,
    /// The node time the request was received.
    pub received_at: u64,
    /// `received_at + requestTtl`, in node-time milliseconds.
    pub deadline: u64,
    /// Answered by a grant or a decline.
    pub answered: bool,
}

impl PendingRequest {
    /// Unanswered after its deadline at node time `now`.
    pub fn timed_out(&self, now: NodeTime) -> bool {
        !self.answered && u64::try_from(now.0).is_ok_and(|t| t > self.deadline)
    }
}

/// The grant requests stored under `protocol`, oldest first; `grants` are the loaded grants (an
/// approval is a grant whose record's parent is the request).
///
/// # Errors
///
/// A store failure.
// @tg: implements:: [[openspec:grant-lifecycle#Grant requests need owner approval]] {confidence: partial}
pub fn requests(
    store: &OwnerStore,
    protocol: &ProtocolRef,
    grants: &[LoadedGrant],
) -> Result<Vec<PendingRequest>, IngestError> {
    let mut found = Vec::new();
    let mut declined = Vec::new();
    for iri in store.items()? {
        let Some(cid) = cz_ingest::vocab::record_id(&iri).and_then(|c| Cid::parse(c).ok()) else {
            continue;
        };
        let Some(r) = cz_ingest::inspect::model_record(store, &cid)? else {
            continue;
        };
        if r.protocol != protocol.hash {
            continue;
        }
        if r.path == [PATH_REQUEST, PATH_DECLINE] {
            declined.extend(r.parent);
            continue;
        }
        if r.path != [PATH_REQUEST] {
            continue;
        }
        let Some(data) = store.read_data(&iri)? else {
            continue;
        };
        let Ok(request) = GrantRequestDoc::parse(&data) else {
            continue;
        };
        found.push(PendingRequest {
            record: cid,
            requester: r.author,
            deadline: r
                .added_at
                .saturating_add(request.request_ttl.saturating_mul(1000)),
            received_at: r.added_at,
            request,
            answered: false,
        });
    }
    for p in &mut found {
        let id = p.record.to_string();
        p.answered = declined.contains(&id)
            || grants
                .iter()
                .any(|g| g.request.as_deref() == Some(id.as_str()));
    }
    found.sort_by_key(|p| (p.received_at, p.record.to_string()));
    Ok(found)
}
