//! Reads under a grant (grant-lifecycle "Revocation removes read access immediately"): a read at
//! node time `t` returns a record only when `visible` holds at `t`, so a revoked grant reads
//! nothing from its revocation's node time on, and the answer is the same as for a record that
//! does not exist.

use cz_authz::chain::find_grant;
use cz_authz::visible;
use cz_ingest::IngestError;
use cz_store::{Cid, NodeTime, OwnerStore};

use crate::GrantInputs;

/// The data of `record` read by `reader` under grant `grant` at node time `t`, or `None` (not
/// found) when the grant is unknown, not `reader`'s, not a delegation, revoked at or before `t`,
/// or does not make the record visible, exactly as for a record that does not exist.
///
/// # Errors
///
/// A store failure.
// @tg: implements:: [[openspec:grant-lifecycle#Revocation removes read access immediately]] {confidence: partial}
pub fn read_under(
    store: &OwnerStore,
    inputs: &GrantInputs<'_>,
    reader: &str,
    grant: &str,
    record: &Cid,
    t: NodeTime,
) -> Result<Option<Vec<u8>>, IngestError> {
    let state = inputs.state(store.vid());
    let Some(g) = find_grant(&state, grant) else {
        return Ok(None);
    };
    if g.grantee != reader {
        return Ok(None);
    }
    let Some(r) = cz_ingest::inspect::model_record(store, record)? else {
        return Ok(None);
    };
    let Ok(at) = u64::try_from(t.0) else {
        return Ok(None);
    };
    if !visible(&state, g, &r, at) {
        return Ok(None);
    }
    Ok(store.read_data(&cz_store::vocab::record_iri(record))?)
}
