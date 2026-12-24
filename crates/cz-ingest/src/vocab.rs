//! The IRIs ingest writes beside `cz_store::vocab`: record-node statements, layers, the projection
//! and stored DID versions. Record nodes are `urn:cz:record:<cid>` (design D8), and their projected
//! graph has the same IRI (design D13).

// --- record node (record-ingest "Record nodes are immutable") ------------------------------------

/// `(record, op, "create" | ...)`: the message's operation.
pub const OP: &str = "urn:cz:p:op";
/// `(record, mediaType, "application/vc")`: the message's `dataFormat`.
pub const MEDIA_TYPE: &str = "urn:cz:p:mediaType";
/// `(record, protocolUri, uri)`.
pub const PROTOCOL_URI: &str = "urn:cz:p:protocolUri";
/// `(record, protocolHash, hash)`.
pub const PROTOCOL_HASH: &str = "urn:cz:p:protocolHash";
/// `(record, path, "[\"thread\",\"reply\"]")`: the path as a JSON array.
pub const PATH: &str = "urn:cz:p:path";
/// `(record, author, vid)`.
pub const AUTHOR: &str = "urn:cz:p:author";
/// `(record, recipient, vid)`.
pub const RECIPIENT: &str = "urn:cz:p:recipient";
/// `(record, parent, "b...")`: the parent record's id (for `update` and `delete`, the target).
pub const PARENT: &str = "urn:cz:p:parent";
/// `(record, grant, id)`: the grant the message names.
pub const GRANT: &str = "urn:cz:p:grant";
/// `(record, dataSize, n)`: the data's size in bytes.
pub const DATA_SIZE: &str = "urn:cz:p:dataSize";
/// `(record, dateCreated, "2027-…Z")`: the author's claimed creation time (never trusted).
pub const DATE_CREATED: &str = "urn:cz:p:dateCreated";
/// `(record, signedMessage, JCS(message))`: the signed message bytes (adr:0013).
pub const SIGNED_MESSAGE: &str = "urn:cz:p:signedMessage";
/// `(record, authorSig, "u…")`: the author's detached composite signature.
pub const AUTHOR_SIG: &str = "urn:cz:p:authorSig";

// --- layers ---------------------------------------------------------------------------------------

/// `(record, authorSignature, "verified")`: verified once at ingest, never on read.
pub const AUTHOR_SIGNATURE: &str = "urn:cz:p:authorSignature";
/// `(record, verificationMethod, "did:…#key-1")`: the method the author signature verified with.
pub const VERIFICATION_METHOD: &str = "urn:cz:p:verificationMethod";
/// `(record, signatureVerifiedAt, ms)`: the node time of receipt the author signature was verified
/// at, against the key valid then (identity-resolution "Messages verify against the key valid at
/// receipt"); later rotations never change it.
pub const SIGNATURE_VERIFIED_AT: &str = "urn:cz:p:signatureVerifiedAt";
/// `(record, admittedUnder, JCS(witness))`: the `decide` witness.
pub const ADMITTED_UNDER: &str = "urn:cz:p:admittedUnder";
/// `(record, admittedProtocol, hash)`: the protocol hash the record was admitted under.
pub const ADMITTED_PROTOCOL: &str = "urn:cz:p:admittedProtocol";
/// `(record, admittedGrant, id)`: one per grant of a `grantChain` witness (revocation lookup).
pub const ADMITTED_GRANT: &str = "urn:cz:p:admittedGrant";
/// `(record, grantRevokedAt, ms)`: a grant of the record's witness was revoked at this node time.
pub const GRANT_REVOKED_AT: &str = "urn:cz:p:grantRevokedAt";
/// `(record, proofResult, JCS({"index","suite","cls","check","method","issuerBound"}))`: one per issuer proof.
pub const PROOF_RESULT: &str = "urn:cz:p:proofResult";
/// `(record, proofStrength, "classical" | "postQuantum" | "hybrid")`.
pub const PROOF_STRENGTH: &str = "urn:cz:p:proofStrength";
/// `(record, verification, "unverified")`: projected under `allowUnverified` without a verified proof.
pub const VERIFICATION: &str = "urn:cz:p:verification";
/// `(new record, supersedes, old record)`: an admitted `update`.
pub const SUPERSEDES: &str = "urn:cz:p:supersedes";
/// `(delete record, retracts, record)`: an admitted `delete`.
pub const RETRACTS: &str = "urn:cz:p:retracts";
/// `(request record, timedOut, ms)`: its reply deadline passed in node time with no admitted reply
/// (protocol-definitions "Request and response pairs").
pub const TIMED_OUT: &str = "urn:cz:p:timedOut";

// --- projection (design D13; erasure-safe literals, see `project`) -------------------------------

/// `(record, literal, <record>#l<n>)`: the handle of the record's `n`-th projected literal.
pub const LITERAL: &str = "urn:cz:p:literal";
/// `(Stmt(record literal handle), literalValue, JSON [lex, datatype, lang])`: `sys:sensitive`, so
/// sealed under the record's data-subject key and destroyed by the record's erasure.
pub const LITERAL_VALUE: &str = "urn:cz:p:literalValue";
/// `(Stmt(projected statement), sourceGraph, term)`: the statement's graph inside the data
/// (presentations embed credentials as graphs).
pub const SOURCE_GRAPH: &str = "urn:cz:p:sourceGraph";

// --- stored DID versions (identity-resolution "Resolved documents are stored with valid time") ---

/// The built-in protocol DID version records are stored under.
pub const DIDS_PROTOCOL: &str = "credenza:dids";
/// `(DID, didVersion, record)`, valid over `[versionTime, next versionTime)`.
pub const DID_VERSION: &str = "urn:cz:p:didVersion";
/// `(record, did, "did:…")`.
pub const DID: &str = "urn:cz:p:did";
/// `(record, versionNumber, n)`: the log line, from 1 (0 for `did:peer:2`).
pub const VERSION_NUMBER: &str = "urn:cz:p:versionNumber";
/// `(record, versionTime, ms)`.
pub const VERSION_TIME: &str = "urn:cz:p:versionTime";
/// `(record, importedBy, vid)`: the owner who imported it.
pub const IMPORTED_BY: &str = "urn:cz:p:importedBy";

// --- grants (grant-lifecycle; the node of a grant is `urn:cz:grant:<id>`) -------------------------

/// `(grant, grantId, id)`: the grant id (sha2-256 multihash of the credential's JCS form).
pub const GRANT_ID: &str = "urn:cz:p:grantId";
/// `(grant, grantRecord, record)`: the `credenza:grants` record whose data is the credential.
pub const GRANT_RECORD: &str = "urn:cz:p:grantRecord";
/// `(grant, grantKind, "delegation" | "relay")`.
pub const GRANT_KIND: &str = "urn:cz:p:grantKind";
/// `(grant, grantIssuer, vid)`.
pub const GRANT_ISSUER: &str = "urn:cz:p:grantIssuer";
/// `(grant, grantee, vid)`.
pub const GRANTEE: &str = "urn:cz:p:grantee";
/// `(grant, grantParent, id)`.
pub const GRANT_PARENT: &str = "urn:cz:p:grantParent";
/// `(grant, grantProofOk, bool)`: the issuer's composite proof verified at ingest (`proofOk`).
pub const GRANT_PROOF_OK: &str = "urn:cz:p:grantProofOk";
/// `(grant, revokedAt, ms)`: the node time of the revoking transaction (permanent).
pub const REVOKED_AT: &str = "urn:cz:p:revokedAt";
/// `(grant, revokedBy, vid)`: who revoked it (design D15).
pub const REVOKED_BY: &str = "urn:cz:p:revokedBy";
/// `(record, carriesGrant, grant)`: the record's data is that grant's credential.
pub const CARRIES_GRANT: &str = "urn:cz:p:carriesGrant";
/// `(grant record, presentedIn, record)`: a grant stored from the presentation of that message.
pub const PRESENTED_IN: &str = "urn:cz:p:presentedIn";

// --- receipts --------------------------------------------------------------------------------------

/// `(receipt, outcome, "receiptOnly")`: a relay kept only a receipt of an owner-custody message.
pub const OUTCOME: &str = "urn:cz:p:outcome";

/// `(receipt, innerReceiver, vid)`: the inner receiver VID of an owner-custody message a relay
/// holds opaque (m2-tsp-identity task 3.10).
pub const INNER_RECEIVER: &str = "urn:cz:p:innerReceiver";

/// The outcome of an owner-custody message a relay holds opaque for the owner's mailbox.
pub const HELD: &str = "held";

/// The record id of a record IRI (`urn:cz:record:<cid>` → `<cid>`).
pub fn record_id(iri: &str) -> Option<&str> {
    iri.strip_prefix("urn:cz:record:")
}
