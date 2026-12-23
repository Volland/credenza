# Proposal

## Why

M0 left Credenza with a verified authorization model, hybrid crypto, pinned JSON-LD and bindings, but no place to keep anything. Nothing can be written, read back, erased or backed up, and no message can be checked against its author's keys. This change gives each owner a store and one ingest pipeline that turns a signed message into an immutable record with a projected graph, using the M0 `decide` and `route` decisions. It is the first M1 change; every later change writes through it.

## What Changes

- **owner-storage:** one tiramemsu file and one encrypted, content-addressed blob directory per owner VID. Writes go blob first, then graph, and orphan blobs are collected on open. Retention and erasure shred keys and delete blobs, and never delete structure. Backups are consistent units, and an erasure log of the owner's signed erasure requests is replayed on restore. The same behaviour holds on native targets and on wasm32 (OPFS).
- **record-ingest:** one pipeline, in a fixed step order, for every write:
  - decode the strict message and bind its data by CID;
  - verify the author signature, then run `decide`/`route`;
  - verify issuer proofs once, project JSON-LD data into the record's named graph, and commit atomically.
  - Every refusal writes a receipt.
  - In M1 the owner seeds authors' DID documents by importing them.
- **identity-resolution (part):** offline `did:webvh` log verification, which covers pre-rotation, stored versions with valid time and fork detection. Owner DIDs use the composite log extension of adr:0023. Fetching over HTTPS, method roles, routes and the remaining identity requirements stay in `m2-tsp-identity`.

The requirements were carved from `product-spec` unchanged (`scripts/carve-check m1-storage-ingest`).

## M1 sequence

First of three M1 changes: **`m1-storage-ingest`** → `m1-protocols-grants-policy` → `m1-records-api`. It depends on the archived M0 changes `m0-toolchain`, `m0-authz-model`, `m0-hybrid-crypto`, `m0-pinned-jsonld` and `m0-bindings`. It does not depend on `m0-tiramemsu-contract`, whose filtered export and signed bundles serve M3 sync (design D16).

## Capabilities

### New Capabilities

- `owner-storage`: per-owner store, blobs, retention, erasure, backup. Ordinary capability: it holds no authorization logic. Evidence comes from crash-injection, isolation and erasure tests.
- `record-ingest`: the single write path. Ordinary capability: its authorization step *is* the M0 critical path (`Credenza.Authz.decide` and `route`, already proven). It feeds the M0 oracle kinds `decide`, `route` and `accept`, and a replay test runs their corpora through `ingest`.
- `identity-resolution` (5 of its 18 requirements): `did:webvh` log verification. Ordinary capability: evidence is the did:webvh test vectors at a pinned commit, plus hand-made fixtures.

### Modified Capabilities

None. M0 capabilities (`authorization-model`, `hybrid-signatures`, `pinned-jsonld`, `differential-oracle`, `language-bindings`) are used, not changed.

## Impact

**ADRs realized:**
- adr:0002 (file per owner);
- adr:0004 (record plus projection);
- adr:0007 (receipts and blobs);
- adr:0011, as amended by adr:0023 (did:webvh owners with composite root keys; adr:0023 was accepted on 2026-12-22 for this change);
- adr:0013 (author-signed messages);
- adr:0016 (hybrid crypto).

No ADR is contradicted.

**Docs (tg.md):**
- `[[decisions#File per owner VID]]`, `[[decisions#Receipts and blobs]]`, `[[decisions#Record plus projection]]`, `[[decisions#Author-signed messages]]`, `[[decisions#VID methods and TSP stack]]` and `[[decisions#Composite did:webvh extension]]`.
- New sections for `owner-storage`, `record-ingest` and `identity-resolution` in `tg.md/architecture.md`.
- The design decisions are recorded as `type: Decision` sections.

**Binding constraints:**
- `[[constraints#Right to erasure]]`
- `[[constraints#Tiramemsu never forgets]]`
- `[[constraints#Tiramemsu single writer]]`
- `[[constraints#did:webvh]]`
- `[[constraints#W3C Verifiable Credentials and Data Integrity]]`
- `[[constraints#WebAssembly host limits]]`
- `[[constraints#Post-quantum primitives]]`

**Requirements added:**
- `owner-storage`:
  - `[[openspec:owner-storage#One store per owner VID]]`, `[[openspec:owner-storage#Store layout is versioned]]`, `[[openspec:owner-storage#Single writer per owner store]]`
  - `[[openspec:owner-storage#Blobs are content addressed]]`, `[[openspec:owner-storage#Blob content is encrypted under the record key]]`, `[[openspec:owner-storage#Blob before graph]]`, `[[openspec:owner-storage#Orphan blobs are collected on open]]`
  - `[[openspec:owner-storage#Retention expiry erases content only]]`, `[[openspec:owner-storage#Owner-requested erasure]]`, `[[openspec:owner-storage#Structure is never deleted]]`
  - `[[openspec:owner-storage#Backups are consistent units]]`, `[[openspec:owner-storage#Erasures survive restore]]`
  - `[[openspec:owner-storage#Same storage behaviour on native and wasm32]]`
- `record-ingest`:
  - `[[openspec:record-ingest#Ingest is the only write path]]`, `[[openspec:record-ingest#Messages are strict and bounded]]`, `[[openspec:record-ingest#Data is bound by CID]]`, `[[openspec:record-ingest#Data matches its declared type]]`
  - `[[openspec:record-ingest#Author signature is verified once]]`, `[[openspec:record-ingest#Owners seed author DID documents]]`
  - `[[openspec:record-ingest#Record nodes are immutable]]`, `[[openspec:record-ingest#Re-ingest is idempotent]]`
  - `[[openspec:record-ingest#Issuer proofs are verified once at ingest]]`, `[[openspec:record-ingest#Only verified credentials are projected]]`, `[[openspec:record-ingest#Projection into the record's named graph]]`, `[[openspec:record-ingest#Valid time comes from content]]`, `[[openspec:record-ingest#Supersede and retract cascade to the graph]]`
  - `[[openspec:record-ingest#Admission is recorded with the record]]`, `[[openspec:record-ingest#Every refusal writes a receipt]]`, `[[openspec:record-ingest#Ingest is atomic]]`
- `identity-resolution`:
  - `[[openspec:identity-resolution#did:webvh logs are verified in full]]`, `[[openspec:identity-resolution#Pre-rotation is enforced]]`
  - `[[openspec:identity-resolution#Resolved documents are stored with valid time]]`, `[[openspec:identity-resolution#Logs never shrink or fork]]`
  - `[[openspec:identity-resolution#Owner DIDs use the composite log extension]]`

**Code:** new crates:
- `cz-store` (store, blobs, retention, erasure, backup);
- `cz-store-native` (filesystem host);
- `cz-store-opfs` (wasm32 OPFS host);
- `cz-identity` (pure DID and log verification);
- `cz-ingest` (the pipeline).

The `credenza` facade gains store and ingest entry points. The bindings follow through the API manifest.

**Prerequisites outside this repository:**

| # | What | Owner | Proof of landing |
|---|---|---|---|
| P11 (shredding half) | tiramemsu per-subject crypto-shredding | tiramemsu maintainers | archived `2026-12-11-add-crypto-shredding` at tiramemsu commit `dc6914b914c5d00cc3ba921093bdafd96e55e24b`; the exact revision pinned in `Cargo.toml` (task 1.1) |
| P12 | `did:webvh` log verification returning the verified log with entry times | Credenza (in-repo `cz-identity`, design D17) | did:webvh test vectors at `decentralized-identity/didwebvh` commit `b471e09b` pass |

**Dependencies:**
- tiramemsu, by exact git revision;
- `chacha20poly1305`, `cid` and `multihash`, pinned exactly;
- the M0 crates `cz-model`, `cz-authz`, `cz-crypto` and `cz-jsonld`.

**Rollback:** greenfield; revert the change.

## Non-goals

- Protocol documents, grant credentials and policy records. `ingest` takes their compiled forms as inputs (design D18); `m1-protocols-grants-policy` produces them.
- Queries and reads beyond what the tests need: `m1-records-api`.
- DID resolution over HTTPS, method roles, routes, resolution caching and pairwise `did:peer:2` creation: `m2-tsp-identity`.
- TSP envelopes, sealing and transport: M2. In M1 a message reaches `ingest` through the local API, with the same signed form it will have inside TSP.
- Replicating the erasure log to the relay: `m3-sync`.
- Leases and the volatile table (P11's second half): `m2-mailbox`.
