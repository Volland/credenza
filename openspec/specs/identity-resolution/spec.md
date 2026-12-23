# identity-resolution Specification

## Purpose

How Credenza resolves and verifies the DIDs of owners, nodes, agents and senders: did:webvh logs verified in full in-repo, pre-rotation, the composite log extension for owner DIDs, and resolved versions kept in the owner's store with valid time so a key is checked as it was at a given moment.

## Requirements

### Requirement: did:webvh logs are verified in full
The resolver SHALL verify a `did:webvh` log from its first entry: the SCID, the hash chain of entry hashes, each entry's proof by an authorized update key, monotonic `versionTime`, and witness proofs when the log requires them. Any failure SHALL reject the whole log with `LogInvalid { entry, reason }`; a partially verified log SHALL never be used. Milestone: M1.

#### Scenario: Broken chain
- **WHEN** entry 3's `versionId` hash does not match the hash of entry 3 with its predecessor's id
- **THEN** resolution fails with `LogInvalid { entry: 3, reason: "hash-chain" }`

#### Scenario: Test vectors
- **WHEN** the resolver runs the pinned did:webvh specification test vectors
- **THEN** every valid log resolves to the expected document and every invalid log fails with `LogInvalid`

### Requirement: Pre-rotation is enforced
When a `did:webvh` log commits to `nextKeyHashes`, each later entry SHALL be authorized only by an update key whose multihash appears in the previous entry's `nextKeyHashes`; otherwise the log SHALL fail with `LogInvalid { reason: "pre-rotation" }`. Credenza-created owner DIDs SHALL always commit to next keys. Milestone: M1.

#### Scenario: Stolen current key
- **WHEN** an attacker with the current update key appends an entry signed by a new key not committed in `nextKeyHashes`
- **THEN** the log fails with `LogInvalid { reason: "pre-rotation" }`

#### Scenario: Owner DID creation
- **WHEN** an owner creates a DID through Credenza
- **THEN** its first entry has a non-empty `nextKeyHashes`, and the pre-rotation key is kept in the owner keystore only

### Requirement: Resolved documents are stored with valid time
Each verified DID document version SHALL be stored as a record under the built-in protocol `credenza:dids`, with valid time `[versionTime of the entry, versionTime of the next entry)` (open-ended for the last) and transaction time the node time of resolution. Re-resolution SHALL append only new entries. Milestone: M1.

#### Scenario: Three versions
- **WHEN** a log has entries at 2027-01-01, 2027-03-01 and 2027-06-01
- **THEN** three records exist with valid times [Jan 1, Mar 1), [Mar 1, Jun 1) and [Jun 1, ∞)

#### Scenario: Refresh appends
- **WHEN** the log gains a fourth entry and is resolved again
- **THEN** one record is added and the previous last record's valid time is closed at the new entry's `versionTime`

### Requirement: Logs never shrink or fork
A re-resolved `did:webvh` log SHALL extend the stored one; a log that is shorter or whose entries differ from stored entries SHALL fail with `LogForked { entry }`. The stored versions SHALL stay in force and the owner SHALL be notified with a receipt. Milestone: M1.

#### Scenario: Rewritten history
- **WHEN** the host serves a log whose entry 2 differs from the stored entry 2
- **THEN** resolution fails with `LogForked { entry: 2 }`, stored versions remain, and a receipt with reason `did-log-forked` is written

### Requirement: Owner DIDs use the composite log extension
Credenza-created owner DIDs SHALL be `did:webvh` logs of method version `did:webvh:1.0+credenza-composite-v1`, whose `updateKeys` and pre-rotation keys are composite Ed25519+ML-DSA-65 multikeys and whose entry and witness proofs use `credenza-composite-jcs-v1`, both halves verifying (adr:0023). The verifier SHALL accept standard did:webvh 1.0 logs and this extension. Milestone: M1.

#### Scenario: New owner log
- **WHEN** an owner DID is created
- **THEN** its first entry names method `did:webvh:1.0+credenza-composite-v1`, its `updateKeys` are composite multikeys and its proof uses `credenza-composite-jcs-v1`

#### Scenario: One half of an entry proof is invalid
- **WHEN** an extension log entry's ML-DSA-65 half does not verify
- **THEN** the log fails with `LogInvalid { entry, reason: "composite-proof" }`

#### Scenario: Standard third-party log
- **WHEN** a standard did:webvh 1.0 log signed with `eddsa-jcs-2022` is imported
- **THEN** it verifies as a standard log and its keys are used as classical keys
