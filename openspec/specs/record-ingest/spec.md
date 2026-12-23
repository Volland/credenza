# record-ingest Specification

## Purpose

How a record enters an owner store: one ingest pipeline with a fixed step order (decode, data binding, author signature, authorization, issuer proofs, shapes, write) that is the only write path, records its admission with the record, and leaves a receipt for every refusal.

## Requirements

### Requirement: Ingest is the only write path
Every record SHALL enter an owner store through the ingest pipeline, in this order: decode, bind data, verify the author signature, `decide` (or `route` on the relay), verify issuer proofs, validate shapes, write the blob, commit. This includes the owner's own writes and system records (protocols, grants, policy, DID documents). No other API SHALL create a record node. Milestone: M1.

#### Scenario: Owner write goes through the pipeline
- **WHEN** the owner writes a record through the facade
- **THEN** the committed record carries an author-signature layer and an `admittedUnder` layer with witness `owner`

#### Scenario: Pipeline order is observable in refusals
- **WHEN** a message has both a bad author signature and an unknown protocol
- **THEN** it is refused with rule `author-signature`, the earlier step, as `[[openspec:authorization-model#Refusals name stage and rule]]` requires

### Requirement: Messages are strict and bounded
The inner message SHALL be a JSON object with exactly the fields `op`, `author`, `recipient`, `protocol` (`uri`, `hash`), `path`, `parent`, `grant`, `dataCid`, `dataFormat` and `dateCreated` (absent optional fields omitted, not null), at most 16 KiB, with `path` of at most 8 segments. Unknown fields, duplicate keys or a violation SHALL be refused at stage `admission` with rule `malformed-message`. Milestone: M1.

#### Scenario: Unknown field
- **WHEN** a message carries an extra field `"priority": 1`
- **THEN** it is refused with rule `malformed-message` and a refusal receipt is written

#### Scenario: Duplicate key
- **WHEN** a message's JSON contains the key `path` twice
- **THEN** it is refused with rule `malformed-message`, whichever value the parser would keep

#### Scenario: Oversized message
- **WHEN** the inner message is 16 KiB + 1 byte
- **THEN** it is refused with rule `malformed-message` before any signature is verified

### Requirement: Data is bound by CID
The data bytes SHALL hash to the message's `dataCid` (CIDv1, sha2-256), and their size SHALL not exceed the protocol type's `maxSize` (default 1 MiB; at most 64 MiB, and install refuses a larger one with `InvalidProtocol`). A mismatch SHALL be refused with rule `data-cid-mismatch` and an oversize payload with rule `data-too-large`, both at stage `admission`. Milestone: M1.

#### Scenario: Data swapped in transit
- **WHEN** the signed message names CID `bafkA` and the attached data hashes to `bafkB`
- **THEN** it is refused with rule `data-cid-mismatch`

#### Scenario: Exactly at the limit
- **WHEN** a type declares `maxSize: 1024` and the data is exactly 1,024 bytes
- **THEN** the size check passes

### Requirement: Author signature is verified once
The core SHALL verify the detached composite signature by the message's `author` over `"credenza/message/v1\0" ‖ JCS(message)` against the author's verification method valid at the message's node time, as resolved from the owner store's DID document records, and SHALL set `Message.authorSigOk` from the result per `[[openspec:hybrid-signatures#Both halves must verify]]`. The result SHALL be stored as a layer and SHALL never be re-verified on read. Milestone: M1.

#### Scenario: Valid composite signature
- **WHEN** a message is signed by the author's current composite key
- **THEN** the record carries the layer `authorSignature: verified` with the verification method id

#### Scenario: Only the Ed25519 half verifies
- **WHEN** the ML-DSA-65 half of the signature is invalid
- **THEN** `authorSigOk` is false and the message is refused with rule `author-signature`

#### Scenario: Key rotated before receipt
- **WHEN** the author's DID log rotated away from key K at valid time T and a message signed with K arrives at node time after T
- **THEN** it is refused with rule `author-signature`

### Requirement: Record nodes are immutable
An admitted message SHALL become a record node identified by the CID of its signed message, with statements for media type, protocol URI and hash, path, author, recipient, parent, grant, data CID, data size and `receivedAt` (node time). The signed message bytes and author signature SHALL be kept, so the author stays verifiable after sync (adr:0013). These statements SHALL never be changed; later changes to the data SHALL be new records that supersede it. Milestone: M1.

#### Scenario: Record node content
- **WHEN** a message is admitted at node time 1700
- **THEN** its record node has `receivedAt 1700` and the protocol hash the message named

#### Scenario: Synced record re-verifies its author
- **WHEN** a record is exported to another store and that store checks its author signature
- **THEN** the stored message bytes and author signature alone verify against the author key valid at the record's `receivedAt`

#### Scenario: Update creates a new record
- **WHEN** the author updates the record's data
- **THEN** a new record node with a new CID exists, linked to the old one by `supersedes`, and the old node's statements are unchanged

### Requirement: Re-ingest is idempotent
Ingesting a message whose signed-message CID is already admitted in the store SHALL return `Existing { record }` and SHALL write no statement and no blob. A message whose earlier ingest was refused SHALL be evaluated again, because the state may have changed, and each refusal SHALL write its own receipt. Milestone: M1.

#### Scenario: Duplicate delivery
- **WHEN** the same admitted message is ingested three times
- **THEN** the second and third ingest return `Existing` and the store's last transaction number is unchanged

#### Scenario: Refused, then admitted
- **WHEN** a message is refused with `relationship-required`, the relationship is accepted, and the message is ingested again
- **THEN** the second ingest admits it, and both the refusal receipt and the record exist

### Requirement: Issuer proofs are verified once at ingest
When the data is a verifiable credential or presentation, the core SHALL verify every Data Integrity proof once at ingest, with contexts resolved only through `[[openspec:pinned-jsonld#Contexts are pinned by hash]]`, apply `[[openspec:hybrid-signatures#Failing proofs reject the set]]`, and store a `proofResult` layer per proof plus the set's `proofStrength`. Proofs SHALL never be re-verified on read. Milestone: M1.

#### Scenario: Hybrid-proven credential
- **WHEN** a credential carries a verified `eddsa-rdfc-2022` proof and a verified ML-DSA-65 proof
- **THEN** the record carries `proofStrength: hybrid` and one `proofResult: verified` per proof

#### Scenario: Unsupported suite only
- **WHEN** a credential carries only a `bbs-2023` proof
- **THEN** its `proofResult` is `unsupported` and the set has no verified proof

#### Scenario: Required strength not met
- **WHEN** the protocol type requires `postQuantum` and the credential's strength is `classical`
- **THEN** it is refused at stage `admission` with rule `proof-too-weak`

### Requirement: Only verified credentials are projected
A credential with a failed proof SHALL be refused with rule `credential-proof-failed`. A credential with no verified proof SHALL be refused with rule `credential-unverified`, unless its protocol type sets `allowUnverified: true`; then it SHALL be stored and projected with the layer `verification: unverified`, which record queries exclude unless asked. Milestone: M1.

#### Scenario: Tampered credential
- **WHEN** a credential's subject was edited after signing
- **THEN** it is refused with rule `credential-proof-failed` and nothing is projected

#### Scenario: Unverified allowed by protocol
- **WHEN** a type sets `allowUnverified: true` and a credential has only an unsupported proof
- **THEN** it is stored and projected with `verification: unverified`

### Requirement: Owners seed author DID documents
The owner VID, and only it, SHALL be able to import a `did:webvh` log or a `did:peer:2` identifier into its store. An imported log SHALL be verified, stored and extended exactly as a resolved one (identity-resolution), with transaction time the node time of import. A message whose author has no stored DID document SHALL be refused at stage `admission` with rule `author-unresolvable`. Milestone: M1.

#### Scenario: Seeded author's message verifies
- **WHEN** the owner imports Alice's two-entry `did:webvh` log and Alice then sends a message signed with her current key
- **THEN** its author signature is verified against the imported key and the record carries `authorSignature: verified`

#### Scenario: Unknown author
- **WHEN** a message arrives from an author whose DID document was never imported
- **THEN** it is refused with rule `author-unresolvable` and a refusal receipt is written

#### Scenario: Tampered log import
- **WHEN** the owner imports a log whose second entry's proof does not verify
- **THEN** the import fails with `LogInvalid { entry: 2 }` and nothing is stored

#### Scenario: Import by a non-owner
- **WHEN** a VID other than the owner submits a DID log for import
- **THEN** it is refused at stage `admission` with rule `import-not-owner`

### Requirement: Data matches its declared type
A message's `dataFormat` SHALL be one of the media types its protocol type declares in `dataFormats`, and JSON-LD data SHALL use only the contexts its type declares in `contexts` (adr:0004, adr:0005). A mismatched `dataFormat` SHALL be refused at stage `admission` with rule `data-format-mismatch` before any proof is verified or anything is projected; a context that is pinned but not declared by the type SHALL be refused with rule `projection-failed` and error `UnknownContext`. Milestone: M1.

#### Scenario: Credential labelled as an image
- **WHEN** a type declares `dataFormats: ["application/vc"]` and a message under it says `dataFormat: image/png`
- **THEN** it is refused with rule `data-format-mismatch` and no proof is verified

#### Scenario: Pinned context outside the type
- **WHEN** the data uses a context that is in the pin manifest but not in its type's `contexts`
- **THEN** it is refused with rule `projection-failed` and error `UnknownContext`

### Requirement: Projection into the record's named graph
JSON-LD data (`application/ld+json`, `application/vc`, `application/vp`) SHALL be expanded with the pinned contexts, under `[[openspec:pinned-jsonld#Inputs are bounded]]`, and its quads written into the named graph `urn:cz:record:<cid>`. Other media types SHALL be stored as blobs only. Expansion failure SHALL be refused with rule `projection-failed` and the error variant. Milestone: M1.

#### Scenario: Credential is projected
- **WHEN** a credential with three claims is admitted
- **THEN** the graph `urn:cz:record:<cid>` contains its expanded quads and no other graph is written

#### Scenario: Unknown context
- **WHEN** the data uses a context URL that is not pinned
- **THEN** it is refused with rule `projection-failed` and error `UnknownContext`

#### Scenario: Binary data
- **WHEN** a record with `dataFormat: image/png` is admitted
- **THEN** its blob is stored and no named graph is written for it

### Requirement: Valid time comes from content
A projected graph's valid-time interval SHALL be `[validFrom, validUntil)` taken from the credential, or `[receivedAt, ∞)` when the data has none. A credential whose `validUntil` is not after its `validFrom` SHALL be refused with rule `invalid-validity`. Valid time SHALL never be used for authorization, which uses node time only. Milestone: M1.

#### Scenario: Credential valid on a date
- **WHEN** a credential with `validFrom 2026-01-01` and `validUntil 2027-01-01` is admitted
- **THEN** a `valid_at 2026-06-01` view contains its quads and a `valid_at 2027-02-01` view does not

#### Scenario: Inverted interval
- **WHEN** a credential has `validUntil` earlier than `validFrom`
- **THEN** it is refused with rule `invalid-validity`

### Requirement: Supersede and retract cascade to the graph
An admitted `update` SHALL retract the superseded record's projected graph and assert the new record's graph in the same transaction; an admitted `delete` SHALL retract the record's projected graph. Both SHALL keep the old record node, receipt and layers, and SHALL not touch child records. Milestone: M1.

#### Scenario: Delete retracts the projection
- **WHEN** a record is deleted at transaction t
- **THEN** its graph has no current statements after t and its record node still exists

#### Scenario: Children are kept
- **WHEN** a parent record with two replies is deleted
- **THEN** both reply records and their graphs are unchanged

### Requirement: Admission is recorded with the record
Every admitted record SHALL carry, in the same transaction, the layer `admittedUnder` naming the `Witness` from `decide` (owner, protocol action path and index, or grant chain ids) and the protocol hash it was admitted under. Records admitted under a grant later revoked SHALL be kept and flagged `grantRevokedAt`, never retracted. Milestone: M1.

#### Scenario: Grant witness
- **WHEN** a grantee writes under grant chain `[g1, g2]`
- **THEN** the record's `admittedUnder` is `grantChain [g1, g2]`

#### Scenario: Revocation flags earlier writes
- **WHEN** grant `g2` is revoked after five records were admitted under it
- **THEN** all five remain current and each carries `grantRevokedAt` with the revocation's node time

### Requirement: Every refusal writes a receipt
Every refusal at any stage SHALL write a receipt with the sender VID, the hash of the envelope payload, its size, `receivedAt` (node time), stage and rule id, and SHALL keep no record node, no projection and no content. The receipt SHALL be written even when decoding failed. Milestone: M1.

#### Scenario: Refused message leaves only a receipt
- **WHEN** a message is refused with rule `no-authority`
- **THEN** a receipt with stage `admission` and rule `no-authority` exists and no blob or graph for the message exists

#### Scenario: Undecodable payload
- **WHEN** a payload is not valid JSON
- **THEN** a receipt with rule `malformed-message` and the payload hash is written

### Requirement: Ingest is atomic
All statements produced for one message (record node, layers, projection, receipt, cascade retractions) SHALL be committed in one tiramemsu transaction. After any failure or crash, the store SHALL contain either all of them or none of them, apart from an orphan blob. Milestone: M1.

#### Scenario: Failure during projection
- **WHEN** a store error is injected after the record node is staged and before the projection is staged
- **THEN** no statement of the message is committed and the ingest returns an error

#### Scenario: Crash injection
- **WHEN** ingest is killed at random points 1,000 times
- **THEN** after each reopen, every message is either fully present or absent
