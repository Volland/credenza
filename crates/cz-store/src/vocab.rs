//! IRIs of the statements `cz-store` writes. Ingest and the records API read and extend the same
//! vocabulary.

use crate::cid::Cid;

/// The store's own subject: layout version and owner VID.
pub const STORE: &str = "urn:cz:store";
/// `(store, layoutVersion, n)`: the layout version, written in the store's first transaction.
pub const LAYOUT_VERSION: &str = "urn:cz:p:layoutVersion";
/// `(store, ownerVid, "did:...")`: the owner VID the store belongs to.
pub const OWNER_VID: &str = "urn:cz:p:ownerVid";

/// `(item, kind, Record | Receipt)`.
pub const KIND: &str = "urn:cz:p:kind";
/// The kind of a record node.
pub const KIND_RECORD: &str = "urn:cz:Record";
/// The kind of a receipt node.
pub const KIND_RECEIPT: &str = "urn:cz:Receipt";
/// `(item, receivedAt, ms)`: node time of receipt, epoch milliseconds.
pub const RECEIVED_AT: &str = "urn:cz:p:receivedAt";
/// `(item, retention, "forever" | "ttl" | "until-ack")`.
pub const RETENTION: &str = "urn:cz:p:retention";
/// `(item, expiresAt, ms)`: when a `ttl` item expires, in node time.
pub const EXPIRES_AT: &str = "urn:cz:p:expiresAt";
/// `(item, dataCid, "b...")`: the CID of the item's blob.
pub const DATA_CID: &str = "urn:cz:p:dataCid";
/// `(item, contentKey, hex)`: the blob's ChaCha20-Poly1305 key, a `sys:sensitive` literal sealed
/// under the item's data-subject key, so erasing the item destroys it (notes N3).
pub const CONTENT_KEY: &str = "urn:cz:p:contentKey";
/// `(item, expiredAt, ms)`: node time at which retention expired the item's content.
pub const EXPIRED_AT: &str = "urn:cz:p:expiredAt";
/// `(item, ackedAt, ms)`: node time at which an `until-ack` item was acknowledged.
pub const ACKED_AT: &str = "urn:cz:p:ackedAt";
/// `(item, erasedAt, ms)`: node time of the owner's erasure.
pub const ERASED_AT: &str = "urn:cz:p:erasedAt";
/// `(item, erasureRequest, "b...")`: the CID of the signed erasure request.
pub const ERASURE_REQUEST: &str = "urn:cz:p:erasureRequest";

/// `(urn:cz:erasure:<cid>, signedErasure, "hex")`: the signed erasure request, so the erasure log
/// travels in a change set.
pub const SIGNED_ERASURE: &str = "urn:cz:p:signedErasure";

/// `(receipt, sender, vid)`: who sent the refused message.
pub const SENDER: &str = "urn:cz:p:sender";
/// `(receipt, payloadCid, "b...")`: the CID of the refused payload.
pub const PAYLOAD_CID: &str = "urn:cz:p:payloadCid";
/// `(receipt, payloadSize, n)`: its size in bytes.
pub const PAYLOAD_SIZE: &str = "urn:cz:p:payloadSize";
/// `(receipt, stage, "admission" | ...)`: the pipeline stage that refused.
pub const STAGE: &str = "urn:cz:p:stage";
/// `(receipt, rule, "erase-not-owner" | ...)`: the rule id of the refusal.
pub const RULE: &str = "urn:cz:p:rule";

/// tiramemsu's sensitivity flag: a predicate whose literals are sealed per data subject.
pub const SYS_SENSITIVE: &str = "urn:tiramemsu:sys:sensitive";

/// The IRI of the record whose signed message has CID `cid` (design D8).
pub fn record_iri(cid: &Cid) -> String {
    format!("urn:cz:record:{cid}")
}

/// The IRI of the receipt with id `id`.
pub fn receipt_iri(id: &Cid) -> String {
    format!("urn:cz:receipt:{id}")
}

/// The named graph a record's data is projected into (design D13).
pub fn record_graph(cid: &Cid) -> String {
    format!("urn:cz:record:{cid}")
}
