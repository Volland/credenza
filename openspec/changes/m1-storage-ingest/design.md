# Design

## Context

This change implements the first slice of the product specification: per-owner storage, the ingest pipeline and offline `did:webvh` verification. Its requirements were carved unchanged from `product-spec`, and its decisions are the product-spec design decisions for `owner-storage`, `record-ingest` and the identity-resolution log rules (D1–D15), plus four decisions the carve itself needed (D16–D19). Owner decisions of 2026-12-22 settled the open questions of this slice: D5, D10, D11, and accepting adr:0023.

## Goals / Non-Goals

**Goals:**
- An owner store that never forgets structure and erases content only by deleting blobs and shredding keys, natively and on wasm32.
- One write path that admits exactly what the proven M0 `decide`/`route` admit, recording the witness or the refusal.
- Author and issuer keys taken from verified, stored DID history, never from a client-supplied time.

**Non-Goals:**
- No new Lean model. Storage holds no authorization logic, and ingest calls the proven M0 model and is checked against its oracle kinds.
- Everything in the proposal's Non-goals.

## Decisions

### D1. Store naming by VID hash

File and blob directory are named by the lowercase hex SHA-256 of the owner VID string, with the VID itself recorded inside the store. The relay's system file maps VIDs to stores.

- motivated_by:: [[decisions#File per owner VID]] {weight: primary}

<option id="vid-hash-names" outcome="chosen">

Fixed-length, separator-free names that work on every filesystem and in OPFS, and that reveal nothing about the VID in a directory listing.

</option>

<option id="escaped-vid-names" outcome="rejected">

Percent-escaped VIDs as file names. Readable, but `did:webvh` VIDs can exceed path-length limits on some platforms, and escaping rules differ between hosts.

</option>

### D2. Blobs encrypted under the record's content key

Blob bytes are encrypted at rest with ChaCha20-Poly1305 under the record's tiramemsu data-subject key, using the CID as associated data. The CID stays the CID of the plaintext, because ADR 0004 names records by their original bytes.

- motivated_by:: [[decisions#Receipts and blobs]] {weight: primary}
- motivated_by:: [[constraints#Right to erasure]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="encrypt-blobs" outcome="chosen">

One shred erases the content everywhere it was copied, including backups and the relay's partition. Erasure no longer depends on every copy of a blob being found and deleted.

</option>

<option id="plaintext-blobs" outcome="rejected">

Plain blobs, deleted on erasure. Copies in backups would survive erasure, which fails the right-to-erasure constraint for any backup kept past the erasure.

</option>

### D3. Write order: blob first, orphan collection on open

As ADR 0007 requires. Collection runs under the write lock before the first write, so it cannot race ingest.

- motivated_by:: [[decisions#Receipts and blobs]]
- motivated_by:: [[constraints#Tiramemsu single writer]]

<option id="collect-on-open" outcome="chosen">

Simple, and correct because only one writer exists.

</option>

<option id="refcount-journal" outcome="rejected">

A write-ahead journal of pending blobs. It adds a second log to keep consistent with tiramemsu, for no gain over a scan on open.

</option>

### D4. Erasure and expiry are key shredding plus blob deletion

The record node, CID and layers stay, and `erasedAt`/`expiredAt` are new statements.

- motivated_by:: [[constraints#Right to erasure]] {weight: primary}
- motivated_by:: [[constraints#Tiramemsu never forgets]]

### D5. Erasure log of signed requests, replayed on restore

Every admitted erasure request (an owner-signed message) is also appended to an erasure log beside the store, outside every backup. Restore re-applies the log before the store opens, so an old backup cannot bring back a shredded key. The log holds no content, only the signed requests, so keeping it is consistent with never forgetting provenance. Until `m3-sync` replicates the log to the relay, a restore on a new device has only the log it is given. Settled with the owner on 2026-12-22.

- motivated_by:: [[constraints#Right to erasure]] {weight: primary}
- motivated_by:: [[constraints#Tiramemsu never forgets]]
- motivated_by:: [[decisions#Receipts and blobs]]

<option id="erasure-log-replay" outcome="chosen">

Erasures become recorded, verifiable facts (each entry is the owner's signed request), and restore re-applies them idempotently.

</option>

<option id="keys-outside-backup" outcome="rejected">

Keep content keys in a separate key file wrapped by the owner keystore. That file needs its own durable copy, which reintroduces the same problem.

</option>

<option id="backup-epoch-keys" outcome="rejected">

Encrypt backups under an epoch key destroyed at each erasure. One erasure would make every older backup useless.

</option>

### D6. Host traits for native and wasm32

`StoreHost` (open, lock, snapshot) and `BlobStore` (put, get, delete, list). A native filesystem host, and a wasm32 host over the Origin Private File System.

- motivated_by:: [[constraints#WebAssembly host limits]] {weight: primary}
- motivated_by:: [[decisions#Rust engineering baseline]]

### D7. One pipeline with a fixed step order

decode → bind data → author signature → `decide`/`route` → issuer proofs → shapes → blob → commit. Signature and data checks come before `decide`, because `decide` takes `authorSigOk` as input. Proof verification and shapes come after `decide`, so that unauthorized senders cannot make the node spend CPU on RDFC.

- motivated_by:: [[decisions#Record plus projection]] {weight: primary}
- motivated_by:: [[decisions#Author-signed messages]]
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="proofs-after-decide" outcome="chosen">

Expensive canonicalization runs only for authorized messages.

</option>

<option id="proofs-before-decide" outcome="rejected">

Verify everything first. This is a denial-of-service lever: any related party could force RDFC work on the owner's store.

</option>

### D8. Record id = CID of the signed message

The data CID is a separate statement. Re-delivery of the same message is idempotent (`Existing`). Refused messages are re-evaluated on every delivery, because state changes (an accepted relationship, a new grant) can turn a refusal into an admission.

- motivated_by:: [[decisions#Mailbox delivery]]
- motivated_by:: [[decisions#Restrict-only policy]]

<option id="reevaluate-refusals" outcome="chosen">

Every refusal is recorded, and a later admission is still possible. Envelope-policy rate limits bound the cost.

</option>

<option id="cache-refusals" outcome="rejected">

Cache refusals by hash. A message refused before its sender's relationship was accepted would stay refused forever.

</option>

### D9. Author key resolved at node time

Ingest checks the author signature against the verification method valid at the message's node time, taken from the stored DID-document records. `dateCreated` is client-supplied and never trusted for key selection.

- motivated_by:: [[decisions#VID methods and TSP stack]]
- motivated_by:: [[decisions#Hybrid post-quantum crypto]]

### D10. Owner-seeded DID documents in M1

M1 has no network, so the owner imports authors' `did:webvh` logs (or `did:peer:2` identifiers) into the store. Imports go through the same log verifier and storage as M2 resolution, so the identity-resolution requirements for log verification, pre-rotation, stored versions and forks are carved into `m1-storage-ingest`; M2 adds fetching over HTTPS. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#VID methods and TSP stack]] {weight: primary}
- motivated_by:: [[decisions#Author-signed messages]]

<option id="owner-seeds-dids" outcome="chosen">

Real third parties can write in M1, and nothing verified in M1 is verified differently in M2.

</option>

<option id="peer-only-m1" outcome="rejected">

Accept only the owner and `did:peer:2` authors in M1. Authors on `did:web(vh)` could not write until M2.

</option>

<option id="fixture-resolver" outcome="rejected">

An injected in-memory resolver for tests only. M1 could not ingest from real third parties.

</option>

### D11. Size limits

The inner message stays at most 16 KiB (it holds only metadata and a CID). Blob `maxSize` defaults to 1 MiB, and a protocol type may declare its own up to a hard ceiling of 64 MiB. The numbers are revisited after M1 profiling. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Receipts and blobs]]

### D12. Unverified credentials only when opted in

A failed proof always refuses. A credential with no verified proof is refused, unless its type sets `allowUnverified`. In that case it is projected and flagged, and default queries exclude it.

- motivated_by:: [[decisions#Record plus projection]]
- motivated_by:: [[constraints#W3C Verifiable Credentials and Data Integrity]]

<option id="flagged-projection" outcome="chosen">

ADR 0004 allows storing unverified credentials under a flag. Projecting them keeps queries uniform, and the flag keeps them out of default views.

</option>

<option id="store-unprojected" outcome="rejected">

Store unverified credentials as blobs only. Protocols that opt in could not then query them at all.

</option>

### D13. Graph name `urn:cz:record:<cid>`

One named graph per record, and the cascade retracts exactly that graph. Child records are never cascaded.

- motivated_by:: [[decisions#Record plus projection]]

<option id="no-child-cascade" outcome="chosen">

Replies belong to their authors. Deleting a thread does not delete other parties' records. A protocol that wants a cascade can express it later as a post-admission effect.

</option>

<option id="child-cascade" outcome="rejected">

DWN-style pruning. This lets one author retract other authors' records.

</option>

### D14. Resolved versions are records with valid time

Each verified `did:webvh` entry becomes a record under `credenza:dids` with valid time from `versionTime`; key lookup is a `valid_at` view.

- motivated_by:: [[decisions#Record plus projection]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="dids-as-records" outcome="chosen">

Bitemporal key resolution is a plain query, and history survives the DID host going away.

</option>

<option id="cache-only" outcome="rejected">

An expiring cache. Past signatures could not be explained after the host disappears.

</option>

### D15. Logs only grow

A shorter or divergent log is a fork: fail, keep stored versions, notify.

- motivated_by:: [[constraints#did:webvh]]

<option id="append-only-check" outcome="chosen">

Compare the stored prefix entry by entry before accepting new entries.

</option>

<option id="latest-wins" outcome="rejected">

Replace with whatever the host serves. A compromised host could rewrite history.

</option>

### D16. Pin tiramemsu for M1 before the contract lands

M1 pins tiramemsu at an exact revision that contains the archived `add-crypto-shredding` (commit `dc6914b`, or a later one on its main line). `m0-tiramemsu-contract` raises the pin when filtered export and signed bundles v2 land. M1 uses only what is already archived there: files, named graphs, valid time, never-forget triggers, the volatile-free write path and per-subject shredding.

- motivated_by:: [[constraints#Tiramemsu never forgets]]
- motivated_by:: [[constraints#Right to erasure]] {weight: primary}

<option id="pin-shredding-revision" outcome="chosen">

M1 starts now. The contract's prerequisites matter only to M3 sync, and raising a pin later is a one-line change checked by the contract tests.

</option>

<option id="wait-for-contract" outcome="rejected">

Start M1 only after `m0-tiramemsu-contract` archives. That blocks all of M1 on two tiramemsu changes that M1 does not use.

</option>

### D17. did:webvh verification in-repo (`cz-identity`)

P12 is met by an in-repo, pure crate, `cz-identity`: `WebvhLog::verify` checks SCID, the entry-hash chain, entry and witness proofs, `versionTime` order and pre-rotation, for both standard did:webvh 1.0 (`eddsa-jcs-2022`) and the adr:0023 extension (`credenza-composite-jcs-v1`). It has no I/O, so the same verifier serves owner-seeded imports now and HTTPS resolution in M2.

- motivated_by:: [[decisions#Composite did:webvh extension]] {weight: primary}
- motivated_by:: [[constraints#did:webvh]]
- motivated_by:: [[constraints#WebAssembly host limits]]

<option id="in-repo-verifier" outcome="chosen">

The composite extension exists only in Credenza, so an upstream resolver could not verify owner logs anyway. A pure crate builds for wasm32 and is fuzzable.

</option>

<option id="upstream-resolver" outcome="rejected">

An upstream did:webvh resolver crate. It would verify only standard logs and bring an HTTP client into the core. It may still serve as a cross-check in tests for standard logs.

</option>

### D18. Compiled protocol, grant and policy inputs until M1's second change

`ingest` takes the M0 model's compiled values (`Protocol`, `Grant`, `Policy`) plus a per-type `TypeRules { dataFormats, contexts, maxSize, retention, custody, allowUnverified, requiredStrength }` from a `CompiledInputs` provider. In this change, tests build them directly. `m1-protocols-grants-policy` adds the documents and credentials that compile into them, and the shapes step is a no-op until it adds shapes.

- motivated_by:: [[decisions#Lean-guided specification]]
- motivated_by:: [[decisions#Layered protocols]]

<option id="compiled-inputs" outcome="chosen">

`decide` already takes compiled values, and the M0 oracle corpora use them, so the replay test runs from day one.

</option>

<option id="protocols-first" outcome="rejected">

Carve protocols before ingest. Protocol install itself writes records, which needs ingest.

</option>

### D19. Local entry in M1, same signed form as TSP

Before M2 there is no TSP. `ingest` receives the signed form `{"type":"credenza/message/v1","message":M,"authorSig":S,"data"?}` through the local API, with the TSP sender equal to the author. M2 wraps that same form in TSP envelopes, so nothing stored in M1 changes meaning in M2.

- motivated_by:: [[decisions#Author-signed messages]] {weight: primary}
- motivated_by:: [[decisions#TSP only]]

## Rust shape

- **`cz-store`** (`forbid(unsafe_code)`, no I/O of its own):
  - `OwnerStore::open(host, vid, OpenMode::{Read, Write, Create}) -> Result<OwnerStore, StoreError>`
  - `BlobStore` trait; `Retention { Forever, Ttl(Duration), UntilAck }`
  - `erase(record_cid, request_cid)`; `sweep_expired(now: NodeTime)`
  - `backup(&self, sink)`; `restore(source, erasure_log) -> Result<OwnerStore, StoreError>`; the erasure log is appended on every admitted erasure
  - `StoreError`: `OwnerNotFound`, `UnsupportedLayout { found, supported }`, `StoreLocked`, `BlobCorrupt { cid }`, `ContentErased`, `BackupIncomplete { missing }`, `ErasureLogInvalid { entry }`, `StorageFull`
- **`cz-store-native`:** filesystem host with `flock`.
- **`cz-store-opfs`:** wasm32 host over the Origin Private File System.
- **`cz-identity`** (pure):
  - `WebvhLog::verify(&[u8]) -> Result<VerifiedLog, IdentityError>`, `key_at(&VerifiedLog, Time) -> Option<VerificationMethod>`
  - `OwnerLog::create(&Keystore) -> (VerifiedLog, NextKeys)` (extension method version, composite keys)
  - `IdentityError` (M1 subset): `LogInvalid { entry, reason }`, `LogForked { entry }`, `DocumentTooLarge`, `KeyNotValidAtTime`
- **`cz-ingest`:**
  - `ingest(store, signed: SignedMessage, inputs: &dyn CompiledInputs, now: NodeTime) -> Result<IngestOutcome, IngestError>`
  - `IngestOutcome { Admitted { record, witness }, Existing { record }, Refused { stage, rule, receipt } }`
  - `import_did(store, owner_sig, log_or_peer) -> Result<(), IngestError>`
  - Steps are private functions, one per pipeline step (D7), each returning `Result<_, Refusal { stage, rule }>`.
  - Dependencies: `cz-authz` (`decide`, `route`), `cz-crypto` (composite signature, `accept_inbound`), `cz-jsonld` (`expand`, `canonicalize`), `cz-store` and `cz-identity`.
- **`credenza` facade:** `Store`, `ingest` and `import_did` exposed. `scripts/api-manifest` and the bindings follow.

## Evidence

| Requirement | Evidence |
|---|---|
| One store per owner VID | Isolation integration test with two owners; property test that names have no separators |
| Store layout is versioned | Fixture stores with layouts 1 and 2 |
| Single writer per owner store | Two-process lock test; concurrent-ingest test checking that transaction numbers are monotonic |
| Blobs are content addressed | CID vectors from the multiformats test suite; bit-flip test |
| Blob content is encrypted under the record key | Plaintext scan test; swap test |
| Blob before graph | Crash-injection harness (failpoints at every write point, 1,000 iterations) |
| Orphan blobs are collected on open | Orphan fixture test |
| Retention expiry erases content only | Sweep tests with an injected node clock |
| Owner-requested erasure | Erasure test, plus the refusal-receipt test for non-owners |
| Structure is never deleted | Direct-SQLite DELETE test, relying on the tiramemsu triggers; as-of read test |
| Backups are consistent units | Backup under concurrent load; missing-blob restore test |
| Erasures survive restore | Restore of a pre-erasure backup with the log; tampered-log test |
| Same storage behaviour on native and wasm32 | The same suite under `wasm-bindgen-test` in headless Chromium |
| Ingest is the only write path | Public-API test (`cargo public-api` shows no record constructor outside `cz-ingest`); owner-write test |
| Messages are strict and bounded | Golden fixtures `malformed/*.json`; fuzz target `fuzz_message_decode` registered in `fuzz/parsers.toml` |
| Data is bound by CID | CID mismatch and boundary-size tests (1 MiB default, 64 MiB ceiling) |
| Data matches its declared type | Mismatched `dataFormat` and undeclared-context fixtures |
| Author signature is verified once | Composite vectors from `m0-hybrid-crypto`; rotation fixture with a two-entry did:webvh log |
| Owners seed author DID documents | Import fixtures (valid, tampered, non-owner); a seeded author's message through ingest |
| Record nodes are immutable | Statement-level snapshot test before and after update; re-verification of the kept signed message |
| Re-ingest is idempotent | Triple-delivery test; refusal-then-admit test |
| Issuer proofs are verified once at ingest | W3C VC Data Integrity test vectors; `accept` oracle cases (M0 kind `accept`) through ingest |
| Only verified credentials are projected | Tamper fixture; `allowUnverified` fixture |
| Projection into the record's named graph | Quad-set equality against `cz-jsonld` expected output |
| Valid time comes from content | `valid_at` view tests |
| Supersede and retract cascade to the graph | As-of reads around the cascade transaction |
| Admission is recorded with the record | `admittedUnder` equals the `decide` witness on the M0 `decide` corpus replayed through ingest |
| Every refusal writes a receipt | One test per rule id; undecodable payload test |
| Ingest is atomic | Failpoint and crash-injection harness shared with `owner-storage` |
| did:webvh logs are verified in full | did:webvh test vectors at the pinned commit, valid and invalid; fuzz target `webvh_log` |
| Pre-rotation is enforced | Hand-made stolen-key fixture; owner-creation test |
| Resolved documents are stored with valid time | Three-version log fixture; `key_at` before, at and after each `versionTime` |
| Logs never shrink or fork | Shrink and fork fixtures; receipt check |
| Owner DIDs use the composite log extension | Creation test; one-half-invalid fixture; standard-log vector through the same verifier |

A replay test runs the M0 corpora of the oracle kinds `decide`, `route` and `accept` through `ingest`. For each case it checks that the outcome (admit with witness, or refusal with stage and rule) equals the oracle's expected result.

## Pins

- **tiramemsu:** exact revision containing `2026-12-11-add-crypto-shredding` (`dc6914b914c5d00cc3ba921093bdafd96e55e24b` or a later main-line commit), recorded in `Cargo.toml` (task 1.1).
- **did:webvh v1.0:** `https://identity.foundation/didwebvh/v1.0/`, repository `decentralized-identity/didwebvh` at commit `b471e09b` (2026-12-17); its test vectors are vendored by that commit. When the draft changes, the vectors are re-pinned in a change of their own. Earlier-pinned suites stay verifiable (adr:0016).
- **adr:0023 extension:** `did:webvh:1.0+credenza-composite-v1` with cryptosuite `credenza-composite-jcs-v1`; the composite encoding is that of `hybrid-signatures`.
- **Crates:** `chacha20poly1305`, `cid` and `multihash`, each pinned exactly in `Cargo.toml` when added, and admitted by `cargo deny`.

## Risks / Trade-offs

- **An old backup restored without its erasure log** brings erased content back. Restore always takes the log, but on a new device the log is lost with the old one until `m3-sync` replicates it (D5).
- **Owner DIDs are unreadable to standard did:webvh resolvers** (adr:0023). Parties that are not Credenza endpoints need Credenza's verifier.
- **Compiled inputs built by tests** (D18) could drift from what protocol documents compile to. `m1-protocols-grants-policy` replaces them, and the M0 corpora keep both honest.
- **OPFS limits** (quota, no `flock`): the wasm32 host takes an exclusive `FileSystemSyncAccessHandle` per file, as the single-writer lock.

## Migration Plan

Greenfield: no stores exist yet. The layout starts at version 1 (`Store layout is versioned`).

## Open Questions

None for this change: its questions were settled on 2026-12-22 (D5, D10, D11 and adr:0023). Questions owned by later changes stay in `product-spec`.
