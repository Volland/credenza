//! The author-signature re-check of a merged record (`m3-sync` D2, `m3-sync-blobs` task 3.1): the
//! receiver of a change set verifies again that the record's author signed its message, against the
//! DID documents it holds or that came with the change set.

use cz_crypto::accept::accept_composite;
use cz_crypto::composite::{CTX, Primitives, check_rfc10073, decode_composite_signature};
use cz_identity::PublicKey;
use cz_store::{NodeTime, OwnerStore};
use serde_json::Value as Json;

use crate::did::{self, Stored};
use crate::{IngestError, decode::SIGNING_PREFIX};

/// What a merged record states about its author signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorEvidence<'a> {
    /// The author DID.
    pub author: &'a str,
    /// The signed message as stored (its JCS text).
    pub message_jcs: &'a [u8],
    /// The detached composite signature (multibase `u`).
    pub author_sig: &'a str,
}

fn verifies_under(doc: &Json, ev: &AuthorEvidence<'_>) -> bool {
    let Ok(sig) = decode_composite_signature(ev.author_sig) else {
        return false;
    };
    let mut m = Vec::with_capacity(SIGNING_PREFIX.len() + ev.message_jcs.len());
    m.extend_from_slice(SIGNING_PREFIX);
    m.extend_from_slice(ev.message_jcs);
    did::assertion_methods(doc).iter().any(|vm| {
        matches!(&vm.key, PublicKey::Composite(k)
            if check_rfc10073(&mut Primitives, k, &m, CTX, &sig).is_ok_and(accept_composite))
    })
}

/// Whether the author signed the message under one of the documents: the stored document of the
/// author valid at node time `at`, or any of `extra`, the DID version data that came with a change
/// set (the plaintext of the version blobs). A version that is not a document is skipped.
///
/// The receiver cannot see which key was valid when the owner first admitted the record, so any
/// assertion method of any of these documents counts; that the record verified under a real
/// document of its author is what the re-check establishes.
///
/// # Errors
///
/// A store failure reading the stored document.
pub fn author_verifies(
    store: &OwnerStore,
    ev: &AuthorEvidence<'_>,
    extra: &[Vec<u8>],
    at: NodeTime,
) -> Result<bool, IngestError> {
    if let Stored::Document(doc) = did::document_at(store, ev.author, at)?
        && verifies_under(&doc, ev)
    {
        return Ok(true);
    }
    for data in extra {
        if let Ok(Some(doc)) = did::version_document(ev.author, data)
            && verifies_under(&doc, ev)
        {
            return Ok(true);
        }
    }
    Ok(false)
}
