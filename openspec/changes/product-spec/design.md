# Design

## Context

This change specifies Credenza v1 behaviour beyond M0 (see proposal). M0 fixed the foundation: the Lean authorization model (`Credenza.Authz`: `decide`, `route`, `visible`), the differential oracle, hybrid crypto, pinned JSON-LD, the tiramemsu contract and the bindings. Every capability here either feeds that model (protocol compilation, grant ingest, policy compilation produce its inputs) or extends the verified core with a new model (`Credenza.Relationship`, `Credenza.Mailbox`, `Credenza.Query`, `Credenza.Sync`).

## Goals / Non-Goals

**Goals:**
- One stable requirement name for every v1 behaviour, so milestone changes, code annotations and tests cite the same names from M1 to M3.
- Lean models and theorem statements for the four critical-path capabilities before any of their Rust exists.
- Every ordinary capability says what evidence shows each requirement: tests, fixtures, vectors, or an M0 oracle kind.

**Non-Goals:**
- Code. Carving changes implement.
- Anything ADR 0015 defers past v1 (proposal, Non-goals).

## Conventions used in every capability

- **Clocks.** "Node time" is the owner file's transaction time (`Credenza.Authz.Time`); authorization, revocation, leases, timeouts, rate windows and caches use it. "Valid time" comes from content (`validFrom`/`validUntil`, `did:webvh` log entries). No requirement trusts a client timestamp.
- **Refusals** name a stage (`envelope`, `admission`, `post`) and a kebab-case rule id, and write a receipt. **Errors** returned to a caller are typed variants named in the requirement.
- **Milestone** is the last sentence of each requirement body; the carving map below is authoritative where they differ.
- **Open questions** each name the carving change that must settle them before carving its requirements, and an owner: `**→ <change>** (owner: …)`.
- **Critical path** requirements carry `Machine-checked` (theorems named below with Lean signatures) and `Differential` (oracle case kinds named below) scenarios.

## Cross-cutting invariants

Each invariant is carried by the requirements listed; a carving change that drops one of them must keep the invariant by another requirement.

| Invariant | ADRs | Carried by |
|---|---|---|
| Never forget structure and provenance; erase content only by blob deletion and crypto-shredding | 0007 | `owner-storage#Structure is never deleted`, `owner-storage#Retention expiry erases content only`, `owner-storage#Owner-requested erasure`, `owner-sync#Erasure propagates through sync`, `mailbox#Ack keeps the receipt and applies retention` |
| TSP is the only protocol between parties | 0020 | `tsp-messaging#TSP is the only party-to-party protocol`, `tsp-messaging#Only two exceptions use other transports`, `agent-access#Store access goes over TSP`, `owner-sync#Change sets travel only between owner and node VIDs over TSP`, `identity-resolution#Resolution is the only HTTPS exchange` |
| Owner keys never reach the relay or agents | 0003, 0014, 0021 | `relay-host#The relay never holds owner keys`, `agent-access#Owner signing stays in the owner keystore`, `owner-sync#Owner-custody content never reaches the relay`, `mailbox#Owner-custody entries stay opaque on the relay` |
| No write before a relationship | 0009 | `relationships#Accepted peers are exactly the admission relationships`, `protocol-definitions#Open inboxes still need a relationship`, `[[openspec:authorization-model#Relationship required before admission]]` |
| Policy only restricts; every refusal is recorded | 0009 | `policy-records#Policy has no allow rules`, `policy-records#Every refusal is recorded`, `record-ingest#Every refusal writes a receipt`, `mailbox#Refused arrivals get a receipt but no entry` |
| Authorization uses node time | 0006 | `policy-records#Policy versions supersede and are judged at node time`, `grant-lifecycle#Revocation is a recorded retraction`, `mailbox#Leases are exclusive and expire at node time`, `record-queries#Revocation ends query access` |
| Revocation cuts access going forward, never rewrites history | 0006 | `grant-lifecycle#Writes under a revoked grant are kept and flagged`, `grant-lifecycle#Revocation removes read access immediately`, `record-queries#Transaction-time travel never revives access`, `mailbox#Subscriptions end when their grant is revoked`, `agent-access#Revoking the agent's grant cuts it off`, `owner-sync#Revoked node delegation stops sync` |
| Reads leak nothing outside the grantee view | 0008 | `record-queries#Read hides existence`, `record-queries#Responses depend only on the grantee view`, `record-queries#Named queries see only the grantee view` |
| Inputs are bounded before work | 0004, 0016 | `record-ingest#Messages are strict and bounded`, `tsp-messaging#Envelopes are bounded`, `identity-resolution#Resolution failures are typed and bounded`, `record-queries#Query budgets are deterministic` |
| Post-quantum by default | 0016 | `tsp-messaging#Messages carry a detached composite author signature`, `identity-resolution#Verification methods are hybrid`, `grant-lifecycle#Grants are CredenzaGrant credentials` |

## Capability designs

Each subsection was written per capability: decisions (with rejected options and `motivated_by::` edges), then for critical path the Lean model, Rust shape and oracle, and for ordinary capabilities the Rust shape and evidence; then the carving rows and open questions.

### owner-storage

#### Decisions

**Store naming by VID hash.** File and blob directory are named by the lowercase hex SHA-256 of the owner VID string, with the VID itself recorded inside the store. The relay's system file maps VIDs to stores.

- motivated_by:: [[decisions#File per owner VID]] {weight: primary}

<option id="vid-hash-names" outcome="chosen">

Fixed-length, separator-free names that work on every filesystem and in OPFS, and that reveal nothing about the VID in a directory listing.

</option>

<option id="escaped-vid-names" outcome="rejected">

Percent-escaped VIDs as file names. Readable, but `did:webvh` VIDs can exceed path-length limits on some platforms, and escaping rules differ between hosts.

</option>

**Blobs encrypted under the record's content key.** Blob bytes are encrypted at rest with ChaCha20-Poly1305 under the record's tiramemsu data-subject key, using the CID as associated data. The CID stays the CID of the plaintext, because ADR 0004 names records by their original bytes.

- motivated_by:: [[decisions#Receipts and blobs]] {weight: primary}
- motivated_by:: [[constraints#Right to erasure]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="encrypt-blobs" outcome="chosen">

One shred erases the content everywhere it was copied, including backups and the relay's partition. Erasure no longer depends on every copy of a blob being found and deleted.

</option>

<option id="plaintext-blobs" outcome="rejected">

Plain blobs, deleted on erasure. Copies in backups would survive erasure, which fails the right-to-erasure constraint for any backup kept past the erasure.

</option>

**Write order: blob first, orphan collection on open.** As ADR 0007 requires. Collection runs under the write lock before the first write, so it cannot race ingest.

- motivated_by:: [[decisions#Receipts and blobs]]
- motivated_by:: [[constraints#Tiramemsu single writer]]

<option id="collect-on-open" outcome="chosen">

Simple, and correct because only one writer exists.

</option>

<option id="refcount-journal" outcome="rejected">

A write-ahead journal of pending blobs. It adds a second log to keep consistent with tiramemsu, for no gain over a scan on open.

</option>

**Erasure and expiry are key shredding plus blob deletion.** The record node, CID and layers stay, and `erasedAt`/`expiredAt` are new statements.

- motivated_by:: [[constraints#Right to erasure]] {weight: primary}
- motivated_by:: [[constraints#Tiramemsu never forgets]]

**Erasure log of signed requests, replayed on restore.** Every admitted erasure request (an owner-signed message) is also appended to an erasure log beside the store, outside every backup. Restore re-applies the log before the store opens, so an old backup cannot bring back a shredded key. The log holds no content, only the signed requests, so keeping it is consistent with never forgetting provenance. Until `m3-sync` replicates the log to the relay, a restore on a new device has only the log it is given. Settled with the owner on 2026-12-22.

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

**Host traits for native and wasm32.** `StoreHost` (open, lock, snapshot) and `BlobStore` (put, get, delete, list). A native filesystem host, and a wasm32 host over the Origin Private File System.

- motivated_by:: [[constraints#WebAssembly host limits]] {weight: primary}
- motivated_by:: [[decisions#Rust engineering baseline]]

#### Rust shape

- Crate `cz-store`:
  - `OwnerStore::open(host, vid, OpenMode::{Read, Write, Create}) -> Result<OwnerStore, StoreError>`
  - `BlobStore` trait; `Retention { Forever, Ttl(Duration), UntilAck }`
  - `erase(record_cid, request_cid)`
  - `sweep_expired(now: NodeTime)`
  - `backup(&self, sink)`, `restore(source, erasure_log) -> Result<OwnerStore, StoreError>`; the erasure log is appended on every admitted erasure
- `StoreError` variants: `OwnerNotFound`, `UnsupportedLayout { found, supported }`, `StoreLocked`, `BlobCorrupt { cid }`, `ContentErased`, `BackupIncomplete { missing }`, `ErasureLogInvalid { entry }`, `StorageFull`.
- Crate `cz-store-native`: filesystem host with `flock`.
- Crate `cz-store-opfs`: wasm32 OPFS host.
- Every crate is `forbid(unsafe_code)`.

#### Evidence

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

No M0 oracle kind is fed: storage holds no authorization logic.

#### Carving

| Requirement | Carving change |
|---|---|
| One store per owner VID | m1-storage-ingest |
| Store layout is versioned | m1-storage-ingest |
| Single writer per owner store | m1-storage-ingest |
| Blobs are content addressed | m1-storage-ingest |
| Blob content is encrypted under the record key | m1-storage-ingest |
| Blob before graph | m1-storage-ingest |
| Orphan blobs are collected on open | m1-storage-ingest |
| Retention expiry erases content only | m1-storage-ingest |
| Owner-requested erasure | m1-storage-ingest |
| Structure is never deleted | m1-storage-ingest |
| Backups are consistent units | m1-storage-ingest |
| Erasures survive restore | m1-storage-ingest |
| Same storage behaviour on native and wasm32 | m1-storage-ingest |

#### Open questions

- **→ m3-sync** (owner: Volodymyr Pavlyshyn). Whether erasure of `custody: owner` content must also propagate to the relay's receipts. Receipts hold no content, so it probably does not.

### record-ingest

#### Decisions

**One pipeline with a fixed step order.** decode → bind data → author signature → `decide`/`route` → issuer proofs → shapes → blob → commit. Signature and data checks come before `decide`, because `decide` takes `authorSigOk` as input. Proof verification and shapes come after `decide`, so that unauthorized senders cannot make the node spend CPU on RDFC.

- motivated_by:: [[decisions#Record plus projection]] {weight: primary}
- motivated_by:: [[decisions#Author-signed messages]]
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="proofs-after-decide" outcome="chosen">

Expensive canonicalization runs only for authorized messages.

</option>

<option id="proofs-before-decide" outcome="rejected">

Verify everything first. This is a denial-of-service lever: any related party could force RDFC work on the owner's store.

</option>

**Record id = CID of the signed message.** The data CID is a separate statement. Re-delivery of the same message is idempotent (`Existing`). Refused messages are re-evaluated on every delivery, because state changes (an accepted relationship, a new grant) can turn a refusal into an admission.

- motivated_by:: [[decisions#Mailbox delivery]]
- motivated_by:: [[decisions#Restrict-only policy]]

<option id="reevaluate-refusals" outcome="chosen">

Every refusal is recorded, and a later admission is still possible. Envelope-policy rate limits bound the cost.

</option>

<option id="cache-refusals" outcome="rejected">

Cache refusals by hash. A message refused before its sender's relationship was accepted would stay refused forever.

</option>

**Author key resolved at node time.** Ingest checks the author signature against the verification method valid at the message's node time, taken from the stored DID-document records. `dateCreated` is client-supplied and never trusted for key selection.

- motivated_by:: [[decisions#VID methods and TSP stack]]
- motivated_by:: [[decisions#Hybrid post-quantum crypto]]

**Owner-seeded DID documents in M1.** M1 has no network, so the owner imports authors' `did:webvh` logs (or `did:peer:2` identifiers) into the store. Imports go through the same log verifier and storage as M2 resolution, so the identity-resolution requirements for log verification, pre-rotation, stored versions and forks are carved into `m1-storage-ingest`; M2 adds fetching over HTTPS. Settled with the owner on 2026-12-22.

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

**Size limits.** The inner message stays at most 16 KiB (it holds only metadata and a CID). Blob `maxSize` defaults to 1 MiB, and a protocol type may declare its own up to a hard ceiling of 64 MiB. The numbers are revisited after M1 profiling. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Receipts and blobs]]

**Unverified credentials only when opted in.** A failed proof always refuses. A credential with no verified proof is refused, unless its type sets `allowUnverified`. In that case it is projected and flagged, and default queries exclude it.

- motivated_by:: [[decisions#Record plus projection]]
- motivated_by:: [[constraints#W3C Verifiable Credentials and Data Integrity]]

<option id="flagged-projection" outcome="chosen">

ADR 0004 allows storing unverified credentials under a flag. Projecting them keeps queries uniform, and the flag keeps them out of default views.

</option>

<option id="store-unprojected" outcome="rejected">

Store unverified credentials as blobs only. Protocols that opt in could not then query them at all.

</option>

**Graph name `urn:cz:record:<cid>`.** One named graph per record, and the cascade retracts exactly that graph. Child records are never cascaded.

- motivated_by:: [[decisions#Record plus projection]]

<option id="no-child-cascade" outcome="chosen">

Replies belong to their authors. Deleting a thread does not delete other parties' records. A protocol that wants a cascade can express it later as a post-admission effect.

</option>

<option id="child-cascade" outcome="rejected">

DWN-style pruning. This lets one author retract other authors' records.

</option>

#### Rust shape

- Crate `cz-ingest`:
  - `ingest(store, envelope: Envelope, now: NodeTime) -> Result<IngestOutcome, IngestError>`, where `IngestOutcome { Admitted { record, witness }, Existing { record }, Refused { stage, rule, receipt } }`.
  - Steps are private functions, one per pipeline step; each returns `Result<_, Refusal { stage, rule }>`.
- Dependencies:
  - `cz-authz` for `decide` and `route`;
  - `cz-crypto` for the composite signature and `accept_inbound`;
  - `cz-jsonld` for `expand` and `canonicalize`;
  - `cz-store`;
  - `cz-protocol` for compiled protocols and shapes;
  - `cz-identity` for `WebvhLog::verify` and `key_at` (owner-seeded DID documents).

#### Evidence

| Requirement | Evidence |
|---|---|
| Ingest is the only write path | Public-API review test (`cargo public-api` shows no record constructor outside `cz-ingest`); owner-write test |
| Messages are strict and bounded | Golden fixtures `malformed/*.json`; fuzz target `fuzz_message_decode` registered in `fuzz/parsers.toml` |
| Data is bound by CID | CID mismatch and boundary-size tests |
| Author signature is verified once | Composite vectors from `m0-hybrid-crypto`; rotation fixture with a two-entry did:webvh log |
| Record nodes are immutable | Statement-level snapshot test before and after update |
| Re-ingest is idempotent | Triple-delivery test; refusal-then-admit test |
| Issuer proofs are verified once at ingest | W3C VC Data Integrity test vectors; `accept` oracle cases (M0 kind `accept`) through ingest |
| Only verified credentials are projected | Tamper fixture; `allowUnverified` fixture |
| Projection into the record's named graph | Quad-set equality against `cz-jsonld` expected output |
| Valid time comes from content | `valid_at` view tests |
| Supersede and retract cascade to the graph | As-of reads around the cascade transaction |
| Admission is recorded with the record | `admittedUnder` equals the `decide` witness on the M0 `decide` corpus replayed through ingest |
| Every refusal writes a receipt | One test per rule id; undecodable payload test |
| Ingest is atomic | Failpoint and crash-injection harness shared with `owner-storage` |
| Owners seed author DID documents | Import fixtures (valid, tampered, non-owner); a seeded author's message through ingest |
| Data matches its declared type | Mismatched `dataFormat` and undeclared-context fixtures |

Feeds the M0 oracle kinds `decide`, `route` and `accept`. A replay test runs their corpora through `ingest` and checks that each outcome (admit/witness or refusal stage/rule) equals the oracle's expected result.

#### Carving

| Requirement | Carving change |
|---|---|
| Ingest is the only write path | m1-storage-ingest |
| Messages are strict and bounded | m1-storage-ingest |
| Data is bound by CID | m1-storage-ingest |
| Author signature is verified once | m1-storage-ingest |
| Record nodes are immutable | m1-storage-ingest |
| Re-ingest is idempotent | m1-storage-ingest |
| Issuer proofs are verified once at ingest | m1-storage-ingest |
| Only verified credentials are projected | m1-storage-ingest |
| Projection into the record's named graph | m1-storage-ingest |
| Valid time comes from content | m1-storage-ingest |
| Supersede and retract cascade to the graph | m1-storage-ingest |
| Admission is recorded with the record | m1-storage-ingest |
| Every refusal writes a receipt | m1-storage-ingest |
| Ingest is atomic | m1-storage-ingest |
| Owners seed author DID documents | m1-storage-ingest |
| Data matches its declared type | m1-storage-ingest |

#### Open questions


### protocol-definitions

#### Decisions

**Identity = URI + hash of JCS(document − proof).** Re-signing does not change identity, and neither does re-serialization. A protocol is never resolved by URI alone.

- motivated_by:: [[decisions#Layered protocols]] {weight: primary}
- motivated_by:: [[constraints#JSON canonicalization]]

<option id="jcs-hash-sans-proof" outcome="chosen">

The hash stays stable across signatures and serializations, and matches how messages are signed (JCS).

</option>

<option id="rdfc-hash" outcome="rejected">

Hash the RDFC-canonical form. The protocol document is configuration, not a credential, and RDFC is expensive with a large attack surface.

</option>

**Layers, each compiled separately.** The layers are:
1. `structure`/`$actions`, compiled to the Lean `Protocol`;
2. the SHACL subset, for data shape;
3. named predicates, as bounded unions of conjunctive patterns that fill `State.facts`;
4. named queries with budgets (M3).

Only layer 1 enters `decide` directly. Layer 3 enters it as facts.

- motivated_by:: [[decisions#Layered protocols]]
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="closed-shacl-subset" outcome="chosen">

Eleven SHACL features, with no `sh:pattern` (regular expressions are a denial-of-service and portability risk), no SPARQL constraints and no complex paths. This keeps validation linear and modellable.

</option>

<option id="full-shacl" outcome="rejected">

Full SHACL Core or SHACL-SPARQL. Unbounded cost, and impossible to keep small enough for a Lean model (ADR 0005's risk).

</option>

<option id="nonrecursive-predicates" outcome="chosen">

Named predicates are non-recursive unions of at most 8 conjunctive patterns, with no negation. They are evaluated before `decide` into `State.facts`, which the M0 model already takes as input.

</option>

<option id="datalog-recursive" outcome="rejected">

Stratified recursive Datalog. Not needed for any known v1 policy (trusted issuers, required VCs), and it multiplies evaluation cost and proof effort.

</option>

**Custody defaults to `owner`.** A type that forgets to declare custody never exposes content to the relay. `node` takes effect only when the node delegation grant covers the type.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}

**Versions retire forward.** `supersedes: <hash>` retires the old hash for new writes (`protocol-retired`). Old records keep `admittedUnder` the old hash and are never re-validated.

- motivated_by:: [[decisions#Layered protocols]]

<option id="retire-on-supersede" outcome="chosen">

Exactly one version accepts writes at a time, so senders cannot pick the weaker of two versions.

</option>

<option id="all-versions-live" outcome="rejected">

Accept any installed hash. A sender could keep writing under a version the owner replaced, for example to bypass a tighter rule.

</option>

**System protocols are built in.** `credenza:protocols`, `credenza:grants`, `credenza:policy`, `credenza:relationships` and `credenza:did`. They have release-fixed hashes, `custody: node` (the relay holds system protocols, per ADR 0010) and are owner-only.

- motivated_by:: [[decisions#Partial replication]]
- motivated_by:: [[decisions#Grants as VCs]]
- motivated_by:: [[decisions#Restrict-only policy]]

**Install is an owner-signed record.** Agents use admin tools only through `agent-access`, which obtains an owner signature after human confirmation. The installing record's author is therefore still the owner.

- motivated_by:: [[decisions#Agents as delegated VIDs]]

**Ingest is the single enforcement path (adr:0024).** Compiled types, `$actions`, shapes and predicates are enforced only in the ingest pipeline, where `decide` and `route` run; they are not also installed as tiramemsu commit-time constraints. Merged change sets, the only writes that bypass ingest, are re-checked by `m3-sync`. Settled with the owner on 2026-12-22; adr:0024 amends adr:0005.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}
- motivated_by:: [[decisions#Layered protocols]]

**Custody downgrade needs an owner override.** A version that moves a type from `owner` to `node` custody fails install with `custody-downgrade` unless the owner-signed install names the type in `allowCustodyChange`. Moving from `node` to `owner` needs nothing. This is the mitigation adr:0003 asks for. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}

<option id="owner-override" outcome="chosen">

The guard is on by default, and an intended change stays one explicit word in the signed install.

</option>

<option id="policy-pin" outcome="rejected">

A policy field pinning custody per protocol URI. The guard would be off until the owner writes such a policy.

</option>

<option id="custody-immutable" outcome="rejected">

Custody never changes across versions. A deliberate move would need a new protocol URI and would orphan the old records' history.

</option>

**`credenza:relationships` is a system protocol.** Relationship state and its receipts live under the built-in system protocol `credenza:relationships`, like the other system protocols ("System protocols are built in", carved into `m1-protocols-grants-policy`), not in a separate system graph. Settled on 2026-12-23 by that accepted requirement.

- motivated_by:: [[decisions#Record plus projection]]

#### Rust shape

- Crate `cz-protocol`:
  - `ProtocolDoc` (serde, `deny_unknown_fields`)
  - `validate(&ProtocolDoc) -> Result<(), InvalidProtocol { pointer, reason }>`
  - `compile(&ProtocolDoc) -> cz_model::Protocol`, the oracle JSON type
  - `Shapes::validate(&Dataset, budget) -> Result<(), ShapeViolation { shape }>`
  - `Predicates::eval(&Store) -> Vec<(String, Vid)>`
  - `NamedQuery { id, params, template, budget }`
- Hashing uses `cz-crypto::jcs` plus SHA-256 multihash.

#### Evidence

| Requirement | Evidence |
|---|---|
| Protocol identity is URI plus hash | Hash vectors (with and without proof, reordered keys) |
| Protocols are owner-signed records | Install tests for owner, agent and node VID |
| Protocol documents are validated at install | Invalid-document fixtures, one per reason; fuzz target `fuzz_protocol_doc` |
| Structure and actions follow DWN semantics | Fixture protocols (chat, credential wallet, social graph) compiled and run through the M0 `decide` corpus |
| Compilation to the Lean protocol model | **Differential:** a generator of protocol documents (proptest) is compiled in Rust and fed as `decide` cases to `cz-oracle`, checking agreement with Lean. Determinism test native vs wasm32 |
| Custody is declared per type | Compile tests; relay routing test (uses M0 kind `route`) |
| Retention is declared per type | Boundary tests `PT1M`, `PT59S`, `P100Y` |
| Open inboxes still need a relationship | `decide` cases with and without relationship |
| Request and response pairs | Node-clock-injected timeout tests |
| Shapes use a closed SHACL subset | W3C SHACL test-suite cases restricted to the subset; unsupported-feature tests; budget test |
| Named predicates are bounded queries | Predicate evaluation tests; recursion rejection |
| Named queries are declared with budgets | Install validation tests |
| New versions apply to new messages only | Supersede fixture with 40 records |
| System protocols are built in | New-store test; override test |

Feeds M0 oracle kinds `decide` and `route`. The compiler is checked differentially because every compiled protocol is an input to the proven model.

#### Carving

| Requirement | Carving change |
|---|---|
| Protocol identity is URI plus hash | m1-protocols-grants-policy |
| Protocols are owner-signed records | m1-protocols-grants-policy |
| Protocol documents are validated at install | m1-protocols-grants-policy |
| Structure and actions follow DWN semantics | m1-protocols-grants-policy |
| Compilation to the Lean protocol model | m1-protocols-grants-policy |
| Custody is declared per type | m1-protocols-grants-policy |
| Retention is declared per type | m1-protocols-grants-policy |
| Open inboxes still need a relationship | m1-protocols-grants-policy |
| Request and response pairs | m1-protocols-grants-policy |
| Shapes use a closed SHACL subset | m1-protocols-grants-policy |
| Named predicates are bounded queries | m1-protocols-grants-policy |
| Named queries are declared with budgets | m3-named-queries |
| New versions apply to new messages only | m1-protocols-grants-policy |
| System protocols are built in | m1-protocols-grants-policy |

#### Open questions

- **→ m3-named-queries** (owner: Volodymyr Pavlyshyn). The exact template language for named queries: a SPARQL basic-graph-pattern subset or a JSON pattern language. To be decided in `m3-named-queries`.

### grant-lifecycle

#### Decisions

**G1. The grant credential is the source; the model `Grant` is derived.**
The stored record keeps the original credential bytes (record plus projection); the M0 `Grant` value is a pure function of the stored record and the issuer-key verification result. Nothing else feeds `State.grants`.

- motivated_by:: [[decisions#Grants as VCs]] {weight: primary}
- motivated_by:: [[decisions#Record plus projection]]
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="derive-from-record" outcome="chosen">

`cz-grants::to_model(&GrantRecord, proof_ok) -> cz_model::Grant`, total, with a mapping table (below). The oracle sees exactly what `decide` sees.

</option>

<option id="separate-grant-table" outcome="rejected">

A side table of parsed grants updated on write. A second source of truth that can drift from the records under revocation and sync.

</option>

Mapping table (credential → `Grant`):

| Credential | Model |
|---|---|
| multihash(sha2-256, JCS(credential)) | `id` |
| `kind` | `kind` (`delegation` \| `relay`) |
| `issuer` | `issuer` |
| `credentialSubject.id` | `grantee` |
| `scope.protocol` (hash form of the protocol URI+hash) | `scope.protocol` |
| `scope.protocolPath` | `scope.path` |
| `scope.actions` | `scope.actions` |
| `scope.validFrom`, `scope.validUntil` (RFC 3339 → ms since epoch, UTC) | `scope.window.start`, `scope.window.stop` |
| `scope.mayDelegate` (default 0) | `scope.depth` |
| `scope.history` (default false) | `scope.history` |
| `scope.conditions` (compiled with the policy predicate compiler, default `always`) | `scope.condition` |
| `scope.filter` (default `any`) | `scope.filter` |
| `parent` | `parent` |
| composite proof verified under the issuer key valid at node time of receipt | `proofOk` |

**G2. Attenuation is checked twice: at write time and at decision time.**
Write-time checks give a clear refusal (`grant-not-attenuated`) and keep bad chains out of the store; `ChainValid` in `decide` stays the authority, so a chain arriving through sync or an older store is still judged by the proven model.

- motivated_by:: [[decisions#Grants as VCs]]
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="write-and-decide" outcome="chosen">

Write-time check reuses `cz-authz::within` (the Rust refinement of the Lean `within`), so the two cannot disagree.

</option>

<option id="decide-only" outcome="rejected">

Store any grant and refuse only when used. Invalid grants would pile up and the owner would learn of a bad sub-grant only when an agent fails.

</option>

**G3. Inline chain presentation by VP, cached as records.**
The author presents the chain once in a VP it signs; grants are then stored records and later messages name only the leaf id.

- motivated_by:: [[decisions#Grants as VCs]]
- motivated_by:: [[constraints#W3C Verifiable Credentials and Data Integrity]]

<option id="vp-first-contact" outcome="chosen">

VP on first contact; the core ingests grants before calling `decide`, in the same transaction as the message, so a refused message leaves no grants behind.

</option>

<option id="fetch-chain" outcome="rejected">

Fetch missing chain links from the issuer. That is a network exchange outside TSP (adr:0020) and leaks who is using which grant.

</option>

**G4. Revocation writes `(id, tr)` for the whole subtree in one transaction.**
Derived-belief support in tiramemsu retracts sub-grants; the core additionally appends `(id, tr)` per descendant so `State.revoked` is explicit for the model.

- motivated_by:: [[decisions#Grants as VCs]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="explicit-revoked-list" outcome="chosen">

Explicit list, same `tr` for the subtree; matches the M0 `revoked : List (Hash × Time)`.

</option>

<option id="implicit-by-support" outcome="rejected">

Rely on derived-belief retraction only. The model would have to replay support to know when a sub-grant stopped, and the timestamp would not be in the case format.

</option>

**G5. Relay grants and grant requests share `credenza:grants`.**
Paths `grant`, `revocation`, `request`, `request/decline`; relay grants are `grant` records with `kind: relay`. Requests are records with no authority, answered by child records, so the request/response and timeout machinery of the mailbox applies.

- motivated_by:: [[decisions#Relay grants]]
- motivated_by:: [[decisions#Agents as delegated VIDs]]

<option id="one-builtin-protocol" outcome="chosen">

One built-in protocol, compiled like any other.

</option>

<option id="separate-relay-protocol" outcome="rejected">

A separate `credenza:relay-grants`. Two places to search for authority, with no gain.

</option>

**Grant context `urn:credenza:context:grants:v1`.** The grant credential's context is a URN, built into the pin manifest by hash and never fetched; a new version gets a new URN. Settled with the owner on 2026-12-22.

- motivated_by:: [[constraints#JSON-LD context resolution]] {weight: primary}

**Revocations name the revoker.** A revocation records `revokedBy` with the revoking VID beside `(id, tr)`, so the owner sees in its own store which issuer revoked a sub-grant; no separate message is sent. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Grants as VCs]]

**Relay grants arrive as holder-signed evidence.** The sender signs the inline VP as holder of the author's relay grant. Ingest stores it as `kind: relay` evidence under its own rule (proof by the author, subject equal to the holder and the TSP sender), exempt from the delegation write rule, because it authorizes nothing by itself. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Relay grants]] {weight: primary}

<option id="holder-signed" outcome="chosen">

Standard VC holder binding, and nothing is needed from the author beyond issuing the grant once.

</option>

<option id="author-preregisters" outcome="rejected">

The author writes the grant into the owner's store first. Most authors hold no write grant on `credenza:grants`.

</option>

<option id="author-signs-vp" outcome="rejected">

The author signs each VP. The author would have to be online whenever a new relay starts.

</option>

**Unresolvable issuers are refused, not held.** In M1 issuer keys come only from the owner store (owner, `did:peer:2`, owner-imported `did:webvh` logs). An unknown issuer is refused with `issuer-unresolvable`, and since refusals are re-evaluated on redelivery, the grant is admitted once the owner imports the issuer's DID. M2 resolves issuers over HTTPS. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#VID methods and TSP stack]]

<option id="refuse-and-reevaluate" outcome="chosen">

No pending state for later checks to exclude.

</option>

<option id="hold-pending" outcome="rejected">

Store unverified grants until the key arrives. Every later check would have to exclude them.

</option>

#### Rust shape

- Crate `cz-grants` (pure, `forbid(unsafe_code)`): `GrantCredential` (serde, closed fields, `deny_unknown_fields`), `to_model`, `check_write(&State, &GrantCredential, max_depth) -> Result<(), GrantRefusal>`, `revoke(&State, id, tr) -> Vec<(Hash, Time)>`, `Presentation::verify`.
- `GrantRefusal` rule ids: `grant-malformed`, `grant-issuer-mismatch`, `grant-not-attenuated`, `grant-depth-exceeded`, `grant-presentation-invalid`.
- Built-in protocol document `credenza:grants` in `cz-protocols/builtin/grants.jsonld`.
- Uses `cz-authz::within`, `cz-crypto::verify_composite`, identity resolution for issuer keys.

#### Evidence

- **Model mapping:** every grant in the M0 `decide` corpus is regenerated as a credential, run through `to_model`, and must equal the corpus `Grant` (JCS); property test round-trips generated grants.
- **Attenuation:** proptest over the M0 generators: `check_write` accepts ⇒ `ChainValid` accepts at a time inside all windows; mutators (widened actions, dropped conjunct, broken issuer link, depth+1) are refused with the named rule.
- **Revocation:** fixture subtree of depth 3; one transaction; `State.revoked` equals the expected list; oracle `decide` and `visible` cases at `tr - 1`, `tr`, `tr + 1`.
- **Flagged writes, read loss, traceability, requests:** integration tests in `cz-core` over a tiramemsu test file.
- **Feeds M0 oracle kinds:** `decide`, `visible`.

#### Carving

| Requirement | Carving change |
|---|---|
| Grants are CredenzaGrant credentials | m1-protocols-grants-policy |
| Grants are stored under credenza:grants | m1-protocols-grants-policy |
| Grant ingest yields the model grant | m1-protocols-grants-policy |
| Attenuation is checked when a grant is written | m1-protocols-grants-policy |
| Messages reference grants by hash | m1-protocols-grants-policy |
| First contact presents the chain inline | m1-protocols-grants-policy |
| Revocation is a recorded retraction | m1-protocols-grants-policy |
| Writes under a revoked grant are kept and flagged | m1-protocols-grants-policy |
| Revocation removes read access immediately | m1-protocols-grants-policy |
| Node delegation is a grant | m1-protocols-grants-policy |
| Relay grants are issued by authors | m1-protocols-grants-policy |
| Grant requests need owner approval | m1-protocols-grants-policy |
| Grant use is traceable | m1-protocols-grants-policy |
| Relay grants are admitted as evidence | m1-protocols-grants-policy |
| Unresolvable issuers are refused | m1-protocols-grants-policy |

#### Open questions

None left for this capability's carving changes: the subscription-end part of "Revocation removes read access immediately" is mailbox "Subscriptions end when their grant is revoked" (settled 2026-12-27).

### policy-records

#### Decisions

**P1. One compiler, deny-only language, closed predicate catalogue.**
Policy records compile with the protocol predicate engine into the M0 `Policy`. The surface language has only deny rules, so restrict-only holds by construction and by the M0 theorem.

- motivated_by:: [[decisions#Restrict-only policy]] {weight: primary}
- motivated_by:: [[decisions#Lean-guided specification]]
- motivated_by:: [[decisions#Layered protocols]]

<option id="deny-only-compiled" outcome="chosen">

Rules `{id, stage, deny: <Cond>}`; `Cond` mirrors the Lean `Cond` constructors; predicates come from a versioned catalogue (`cz-policy/catalogue.toml`) that says each predicate's stage and subject.

</option>

<option id="allow-and-deny" outcome="rejected">

Allow rules with precedence. Breaks restrict-only and needs a priority semantics the Lean model would have to carry.

</option>

<option id="embedded-datalog" outcome="rejected">

Arbitrary Datalog in policy. Not expressible in the Lean model within M1 (adr:0005 risk).

</option>

**P2. Facts are computed before `decide` and passed in `State.facts`.**
The model stays pure; the core evaluates each predicate the compiled policy uses, for the subject it names, from the envelope (stage 1) or the verified payload (stage 2).

- motivated_by:: [[decisions#Restrict-only policy]]
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="precomputed-facts" outcome="chosen">

Predicates are Rust functions with a fixed signature; failure refuses with `predicate-error` (fail closed).

</option>

<option id="lazy-in-model" outcome="rejected">

Let the model call back into predicates. Not first-order, not serializable to the oracle case format.

</option>

**P3. Policy version in force is the one current at `m.at`.**
Versioning by supersede in tiramemsu gives transaction-time history; the version for a message is an `as_of(m.at)` lookup, never wall-clock.

- motivated_by:: [[decisions#Restrict-only policy]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="as-of-node-time" outcome="chosen">

`as_of(m.at)`; no re-evaluation of admitted records.

</option>

<option id="re-evaluate-on-change" outcome="rejected">

Re-run admitted records under a new policy. Would retract history, violating never-forget, and make policy edits retroactive.

</option>

**P4. Stage 1 runs on the relay before decryption (M2); stages 2–3 in the core (M1).**
Rate, size, quota and block list need only the envelope and node time; they run in the relay host for `custody: owner` traffic and in the core for direct traffic.

- motivated_by:: [[decisions#Node VID and custody]]
- motivated_by:: [[constraints#TSP wire protocol]]

<option id="split-by-stage" outcome="chosen">

Same compiled policy; the relay evaluates only `envelope` rules (`Policy.wf` guarantees they are envelope-observable).

</option>

<option id="relay-separate-policy" outcome="rejected">

A relay-only policy format. Two languages and two compilers for one owner's intent.

</option>

**P5. Rate windows are sliding, per sender, in node time.**
Counts come from receipts in the owner file (relay system file for relay-evaluated rules), so they survive restarts.

- motivated_by:: [[decisions#Receipts and blobs]]

<option id="sliding-receipt-count" outcome="chosen">

Count receipts with `m.at - w < at ≤ m.at`.

</option>

<option id="token-bucket-in-memory" outcome="rejected">

In-memory token buckets. Lost on restart and not reproducible in the oracle.

</option>

**Policy documents are JSON-LD.** A policy is a JSON-LD document under the pinned context `urn:credenza:context:policy:v1`, JCS-canonical and owner-signed like protocols and grants, so it is projected and queryable as a graph. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Record plus projection]]

**Relationship and delegation settings default closed.** The empty policy compiles to `mode ownerApproved`, `nodeMayAccept false`, `cooldown` 24 h of node time and `maxDepth 3`; the owner relaxes them explicitly. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Restrict-only policy]] {weight: primary}
- motivated_by:: [[decisions#Grants as VCs]]

<option id="closed-defaults" outcome="chosen">

A stranger waits for the owner, and chains stop at owner → agent → sub-agent → one more.

</option>

<option id="open-defaults" outcome="rejected">

`auto` acceptance and depth 5. That suits a public inbox, not a personal store.

</option>

#### Rust shape

- Crate `cz-policy` (pure): `PolicyDocument` (serde, closed), `compile(&PolicyDocument, &Catalogue) -> Result<cz_model::Policy, PolicyCompileError>`, `wf(&Policy) -> bool` (refinement of `Policy.wf`), `Catalogue` with `PredicateSpec { name, stage, subject, version }`.
- Crate `cz-core` module `facts`: `compute_facts(&Envelope, Option<&VerifiedPayload>, &Policy, &Store) -> Result<Vec<(String, Vid)>, PredicateError>`.
- Built-in protocol `credenza:policy` (owner-only create/update).
- Post effects in `cz-core::post`: `RetentionOverride`, `Notify` (content-free wake token through the push exemption of adr:0020).
- Compile errors: `duplicate-id`, `unknown-predicate`, `unknown-stage`, `not-envelope-observable`, `allow-not-supported`, `unsupported-effect`, `retention-lengthened`.

#### Evidence

- **Compiler ↔ model:** a corpus of policy documents (`cz-policy/tests/corpus/*.json`) with expected `Policy` JSON; each compiled policy is run under the M0 oracle kind `decide` against the generated message corpus.
- **`Policy.wf`:** property test `wf(compile(doc)) == true` for every accepted doc; seeded non-wf docs fail with `not-envelope-observable`; Rust `wf` agrees with Lean `Policy.wf` via an oracle kind `policy-wf` added to `lean/oracle/kinds.toml`.
- **Restrict-only:** the M0 monotonicity theorem plus a property test adding one compiled rule never turns refuse into admit.
- **Rate, size, quota, block:** integration tests with a node-time clock fixture at boundaries (`w-1`, `w`, `w+1` ms).
- **Receipts:** replay of the M0 corpus with receipts; stage and rule equal the oracle `Decision`.
- **Feeds M0 oracle kinds:** `decide`, `route`, new `policy-wf`.

#### Carving

| Requirement | Carving change |
|---|---|
| Policy is an owner-signed record | m1-protocols-grants-policy |
| Policy versions supersede and are judged at node time | m1-protocols-grants-policy |
| Policy compiles to the model policy | m1-protocols-grants-policy |
| Envelope rules must be envelope-observable | m1-protocols-grants-policy |
| Policy has no allow rules | m1-protocols-grants-policy |
| Named predicates are computed by the core | m1-protocols-grants-policy |
| Rate limits use node-time windows | m2-relay-relationships |
| Size, quota and block list at the envelope | m2-relay-relationships |
| Admission rules see the verified payload | m1-protocols-grants-policy |
| Every refusal is recorded | m1-protocols-grants-policy |
| Post-admission effects never refuse | m1-protocols-grants-policy |
| Retention overrides only shorten | m1-protocols-grants-policy |
| Absent policy is the empty policy | m1-protocols-grants-policy |
| Policy sets relationship and delegation settings | m1-protocols-grants-policy |

#### Open questions

- **→ m3-sync** (owner: Volodymyr Pavlyshyn). Whether stage-1 receipts for refused `custody: owner` traffic live only in the relay system file or are also synced to the owner file (depends on owner-sync).

### identity-resolution

#### Decisions

**I1. Per-role DID methods, enforced.**
Owner `did:webvh`, node `did:web`/`did:webvh`, agents and pairwise `did:peer:2`; anything else fails with `UnsupportedDidMethod`.

- motivated_by:: [[decisions#VID methods and TSP stack]] {weight: primary}
- motivated_by:: [[constraints#did:webvh]]

<option id="per-role-enforced" outcome="chosen">

A role table in `cz-identity`; checked at onboarding, at relationship formation and at grant ingest.

</option>

<option id="any-resolvable" outcome="rejected">

Accept any DID a universal resolver handles. Many methods lack verifiable history, so bitemporal key resolution would not hold.

</option>

**I2. HTTPS resolution is the single network exception.**
One resolver crate holds the only HTTP client; GET only, no credentials, bounded size and time.

- motivated_by:: [[decisions#TSP only]] {weight: primary}

<option id="single-resolver-crate" outcome="chosen">

`cz-resolve` behind a trait `Fetch` so tests and wasm hosts inject their own fetcher; the dependency check allows an HTTP client only there and in the transport crate.

</option>

<option id="resolve-over-tsp" outcome="rejected">

Resolve DIDs through TSP peers. Circular: TSP needs keys before it can talk.

</option>

**I3. Two verification clocks: receipt time for messages, proof creation time for credentials.**
Messages and bundles are verified against the key valid at node time of receipt, so a stolen rotated-out key cannot backdate them. Grants and third-party credentials are long-lived and often outlive the issuer key, so their proofs are checked at the proof's `created` time within the issuer's verified history, bounded by receipt time, and flagged with `issuer-key-rotated` for policy. Grants moved to the credential clock on 2026-12-22, settled with the owner: a sub-grant signed before its issuer rotated stays valid, and adr:0011 holds as written. A thief of a rotated-out key can backdate a grant only to before that key's rotation; pre-rotation and revoking that key's grants close the gap.

- motivated_by:: [[decisions#VID methods and TSP stack]]
- motivated_by:: [[decisions#Author-signed messages]]
- motivated_by:: [[constraints#W3C Verifiable Credentials and Data Integrity]]

<option id="receipt-time-and-created-time" outcome="chosen">

As above; both results stored as layers with the time used.

</option>

<option id="created-time-everywhere" outcome="rejected">

Use the signer's claimed time for everything. A thief of a rotated-out key could backdate messages and grants.

</option>

<option id="receipt-time-everywhere" outcome="rejected">

Use receipt time for credentials too. Every credential would fail after a routine issuer rotation.

</option>

**I4. Resolved versions are records with valid time.**
Each verified `did:webvh` entry becomes a record under `credenza:dids` with valid time from `versionTime`; key lookup is a `valid_at` view.

- motivated_by:: [[decisions#Record plus projection]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="dids-as-records" outcome="chosen">

Bitemporal key resolution is a plain query, and history survives the DID host going away.

</option>

<option id="cache-only" outcome="rejected">

An expiring cache. Past signatures could not be explained after the host disappears.

</option>

**I5. Logs only grow.**
A shorter or divergent log is a fork: fail, keep stored versions, notify.

- motivated_by:: [[constraints#did:webvh]]

<option id="append-only-check" outcome="chosen">

Compare the stored prefix entry by entry before accepting new entries.

</option>

<option id="latest-wins" outcome="rejected">

Replace with whatever the host serves. A compromised host could rewrite history.

</option>

**Witnesses are optional and off by default.** An owner may declare did:webvh witnesses and a threshold in its log parameters, and the resolver enforces whatever a log declares; a new owner DID has pre-rotation (required) and no witnesses. No Credenza-aware witness network exists for composite proofs (adr:0023), so requiring one would block M2. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Composite did:webvh extension]] {weight: primary}
- motivated_by:: [[constraints#did:webvh]]

<option id="optional-witnesses" outcome="chosen">

Enforce what the log declares; default to none.

</option>

<option id="relay-witness" outcome="rejected">

The relay's node VID witnesses every entry. It makes the relay operator a party to identity updates, against adr:0010.

</option>

<option id="two-of-three" outcome="rejected">

Require three witnesses with threshold two. No witness network exists, so M2 would be blocked.

</option>

**Route entries use a Credenza-defined service type.** The owner's DID document publishes its route as a `CredenzaTSPRoute` service, which `cz-tsp` maps to `tsp_sdk` routes. This keeps the published shape independent of `tsp_sdk` releases; other TSP implementations do not find the route by themselves. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#VID methods and TSP stack]]

<option id="credenza-type" outcome="chosen">

`CredenzaTSPRoute`, mapped inside `cz-tsp`.

</option>

<option id="sdk-type" outcome="rejected">

Whatever service type the pinned `tsp_sdk` resolves. Interoperable by construction, but the published shape would change whenever the SDK does.

</option>

#### Rust shape

- Crate `cz-identity` (pure): `Vid`, `Role`, `DidMethod`, `DidDocument`, `WebvhLog::verify(&[u8]) -> Result<VerifiedLog, IdentityError>`, `key_at(&VerifiedLog, Time) -> Option<VerificationMethod>`, `PeerDid::generate(&Keystore)`.
- Crate `cz-resolve` (effects): `trait Fetch { fn get(&self, url: &Url, limit: usize, timeout: Duration) -> Result<Vec<u8>, FetchError>; }`, `Resolver` with TTL and stale limit in node time.
- Built-in protocol `credenza:dids`.
- `IdentityError`: `UnsupportedDidMethod`, `NotFound`, `ResolutionFailed`, `LogInvalid`, `LogForked`, `DocumentTooLarge`, `Timeout`, `KeyNotValidAtTime`, `ProofCreatedInFuture`, `NoHybridKeys`.

#### Evidence

- **did:webvh conformance:** the did:webvh specification test vectors at a pinned commit (prerequisite P12), valid and invalid logs; plus hand-made fixtures for pre-rotation, fork, shrink.
- **Bitemporal keys:** fixture log with three versions and messages at node times before, at and after rotation; credentials with `created` before rotation and after receipt.
- **Network surface:** `cargo metadata` dependency check (HTTP client only in `cz-resolve` and the transport crate); a `Fetch` mock records every request and asserts GET, no body, no auth headers.
- **Bounds:** fuzz target `webvh_log` registered in `fuzz/parsers.toml`; size and timeout tests with a throttled mock.
- **Feeds M0 oracle kinds:** none directly; `proofOk` and `authorSigOk` inputs of `decide` come from these results.

#### Carving

| Requirement | Carving change |
|---|---|
| DID methods follow the role | m2-tsp-identity |
| Resolution is the only HTTPS exchange | m2-tsp-identity |
| did:webvh logs are verified in full | m1-storage-ingest |
| Pre-rotation is enforced | m1-storage-ingest |
| Resolved documents are stored with valid time | m1-storage-ingest |
| Logs never shrink or fork | m1-storage-ingest |
| Owner DIDs use the composite log extension | m1-storage-ingest |
| Messages verify against the key valid at receipt | m2-tsp-identity |
| Credential proofs verify against the key valid at creation | m2-tsp-identity |
| Verification methods are hybrid | m2-tsp-identity |
| Routes are published in the owner document | m2-tsp-identity |
| Resolution results expire by node time | m2-tsp-identity |
| Resolution failures are typed and bounded | m2-tsp-identity |
| Pairwise identifiers come from the handshake | m2-tsp-identity |

#### Open questions

None: the `m2-tsp-identity` questions were settled on 2026-12-22.

### tsp-messaging

#### Decisions

**Payload is JCS JSON with a type tag.** The TSP payload is the JCS form of `{"type":"credenza/message/v1","message":M,"authorSig":S,"data"?}`. Strict decoding refuses non-canonical bytes and unknown fields, so a payload has exactly one byte form and `messageHash` is stable.

- motivated_by:: [[decisions#Author-signed messages]] {weight: primary}
- motivated_by:: [[constraints#JSON canonicalization]]

<option id="jcs-typed-payload" outcome="chosen">

JCS JSON, the same encoding as tiramemsu signed bundles and the oracle case format. One canonicalizer serves the whole product.

</option>

<option id="cbor-payload" outcome="rejected">

Deterministic CBOR. Smaller, but adds a second canonical encoding next to JCS, and ADR 0013 already chose JSON.

</option>

<option id="lenient-decoding" outcome="rejected">

Ignore unknown fields for forward compatibility. A field the receiver ignores but a signer relied on is a classic confusion bug; versioning goes through `type` instead.

</option>

**Custody decides sealing; the envelope decides `sealedTo`.** Senders seal node-custody messages to the node VID and owner-custody messages end-to-end to the owner VID, nested inside an outer message to the node. Hosts derive `sealedTo` from the innermost receiver VID they can see, never from the payload.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}
- motivated_by:: [[constraints#TSP wire protocol]]

<option id="nested-owner-custody" outcome="chosen">

TSP nested mode. The relay sees the inner receiver VID (enough to route and to apply envelope policy) and nothing else.

</option>

<option id="payload-custody-flag" outcome="rejected">

A custody field in the payload. The relay could not read it for owner-custody messages, and a sender could lie about it.

</option>

**Data by CID, chunked above the inline limit.** Data travels inline up to 1 MiB by default (4 MiB maximum), otherwise as `credenza/chunk/v1` TSP messages assembled per (sender, CID) within 10 minutes of node time.

- motivated_by:: [[decisions#Receipts and blobs]]
- motivated_by:: [[decisions#TSP only]]

<option id="tsp-chunks" outcome="chosen">

Chunks are ordinary TSP messages, so envelope policy, quotas and relationship checks apply to every byte.

</option>

<option id="side-channel-upload" outcome="rejected">

Upload large blobs over HTTPS to a pre-signed URL. That is a second store API, forbidden by ADR 0020.

</option>

**Envelopes use `tsp_sdk`'s post-quantum suites.** `tsp_sdk =0.16.0` with its `pq` feature seals with X-Wing and signs with ML-DSA-65, so no custom suite is needed (M0 spike S2, adr:0022); the composite author signature stays on the inner message.

**Replay protection is idempotency by message hash.** `messageHash = sha2-256(JCS(M))`; the signature is excluded because ML-DSA signing is randomized. A duplicate returns the original outcome and is never re-evaluated.

- motivated_by:: [[decisions#Mailbox delivery]] {weight: primary}

<option id="hash-idempotency" outcome="chosen">

tiramemsu's idempotent assert gives this for free, and it makes at-least-once delivery safe.

</option>

<option id="nonce-window" outcome="rejected">

Nonces with a time window. Needs synchronized clocks, which Credenza does not trust.

</option>

**Transport is a byte carrier the host can supply.** `cz-tsp` seals, opens, routes and admits; a `Transport` only moves CESR bytes to and from an endpoint. Native hosts use the `tsp_sdk` transports; a wasm32 host injects its own carrier (in a browser, `fetch` and `EventSource` in the `tsp_sdk` HTTP intermediary shape), because the SDK's `async` transports do not build for `wasm32-unknown-unknown`. Browser packages stay deferred past v1; M2 fixes only the trait shape. Every relay lists an `https` TSP endpoint in its node DID document.

- motivated_by:: [[decisions-transport#Browser TSP carrier]] {weight: primary}
- motivated_by:: [[decisions-transport#Relays publish an HTTPS TSP endpoint]]

**Two non-TSP exceptions, each confined to one crate.** HTTPS for DID resolution lives only in `cz-resolve`; APNs/FCM push lives only in `cz-push`, used only by `credenza-relay`, and carries a 16-byte random wake token.

- motivated_by:: [[decisions#TSP only]] {weight: primary}

**Browser carriers resume with a streaming `fetch`.** The wasm32 host carrier receives with a streaming `fetch` and always sends `Last-Event-ID` as a request header, from a cursor persisted with the store, so a reload resumes where it stopped. Relays take the cursor only from that header, which keeps cursors (and with them, message counts) out of URLs and access logs. Settled with the owner on 2026-12-22.

- motivated_by:: [[constraints#WebAssembly host limits]] {weight: primary}

<option id="streaming-fetch" outcome="chosen">

One mechanism on every host; the cursor never appears in a URL.

</option>

<option id="query-parameter" outcome="rejected">

Keep `EventSource` and pass `?cursor=` on a fresh connect. Cursors would land in proxy and access logs.

</option>

**Push lives in `cz-push`.** The APNs/FCM sender is its own crate, `cz-push`, used only by `credenza-relay` and allowlisted beside `cz-tsp` and `cz-resolve` in the dependency check. Its API takes only an opaque wake token and a device token, so no message content can reach it by type. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#TSP only]] {weight: primary}

<option id="cz-push" outcome="chosen">

A third allowlisted crate with a content-free API.

</option>

<option id="in-cz-tsp" outcome="rejected">

Push as one more transport in `cz-tsp`. It mixes a non-TSP protocol into the TSP crate.

</option>

<option id="in-relay" outcome="rejected">

Let `credenza-relay` depend on HTTP clients. It opens the whole relay binary to non-TSP egress.

</option>

**Chunk assembly window is set per relay.** The window is a relay setting (default 10 minutes, from 1 to 60), like the inline size limit, because partial assemblies are relay resources. Protocols do not declare it. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#TSP only]]

#### Rust shape

- `cz-tsp`: wraps the pinned `tsp_sdk`.
  - `Transport` trait, a byte carrier: `send(endpoint, bytes)`, `receive(endpoint, cursor)` yielding `(cursor, bytes)`, `ack(endpoint, cursor)`. Native implementations wrap the SDK's `tcp`, `tls`, `quic` and `http(s)` transports; wasm32 hosts inject theirs.
  - `Envelope { sender, receiver, inner_receiver: Option<Vid>, size, suite }`: the only type stage-1 policy receives (`EnvelopeView`).
  - `seal_for(custody, owner, node, payload)` and `open(envelope, keystore)`.
  - `Chunker` and `Assembler` (keyed by sender and CID, with a node-time deadline).
- `cz-model::wire`:
  - `Payload` and `MessageBody` with `#[serde(deny_unknown_fields)]`, decoded strictly and re-encoded with JCS for comparison.
  - `message_hash`.
- `RefusalRule` constants: `envelope-too-large`, `envelope-malformed`, `seal-suite`, `signature-suite`, `route-mismatch`, `payload-malformed`, `payload-too-large`, `data-cid-mismatch`, `data-incomplete`, `custody-mismatch`, `author-unresolvable`.

#### Evidence

- **Payload and signature tests:** golden payload vectors (`tests/vectors/payload/*.json`) for round trip, non-canonical, unknown-field and stripped-half cases. The signature cases reuse the hybrid-signatures known-answer vectors.
- **Envelope parser:** a fuzz target `fuzz_envelope`, registered in `fuzz/parsers.toml`.
- **Integration tests on two in-process cores and a relay:**
  - direct, nested and routed delivery;
  - a stale route;
  - chunk assembly, timeout and mixing;
  - replay before and after revocation.
- **Transport isolation:** the dependency-feature deny list, plus a socket-enumeration test of `credenza-relay`.
- **wasm32 carrier:** `cz-tsp` builds for `wasm32-unknown-unknown` without the SDK's `async` feature, and a direct and a nested round trip pass under `wasm-bindgen-test` over an in-memory carrier.
- **Push:** a test that records an APNs payload against a mock provider and asserts its exact JSON.
- **Oracle:** the authorization-model oracle receives `sealedTo` and `authorSigOk` from this layer. A differential test runs corpus messages through `cz-tsp` decode and then `decide`, and compares the result with the Lean model.

#### Carving

| Requirement | Carving change |
|---|---|
| TSP is the only party-to-party protocol | m2-tsp-identity |
| Only two exceptions use other transports | m2-tsp-identity |
| Push wake tokens carry no content | m2-tsp-identity |
| Payload is a canonical Credenza message | m2-tsp-identity |
| Messages carry a detached composite author signature | m2-tsp-identity |
| Payload data is referenced by CID | m2-tsp-identity |
| Large data travels in CID-addressed chunks | m2-tsp-identity |
| Sealing follows custody | m2-tsp-identity |
| sealedTo comes from the envelope | m2-tsp-identity |
| Owner-custody messages travel nested through the relay | m2-tsp-identity |
| Routes come from the owner's DID document | m2-tsp-identity |
| Browser carriers resume from a stored cursor | m2-tsp-identity |
| Envelopes are bounded | m2-tsp-identity |
| Replays are idempotent | m2-tsp-identity |
| Stage-one policy sees only envelope fields | m2-tsp-identity |

#### Open questions

None: the `m2-tsp-identity` questions were settled on 2026-12-22.

### relay-host

#### Decisions

**One core instance per owner, plus a system file.** The relay embeds the same core as the device. Each owner's data lives in its own tiramemsu file and blob directory. The relay's own state (registry, quotas, routing) lives in a separate system file that holds no owner content.

- motivated_by:: [[decisions#File per owner VID]] {weight: primary}
- motivated_by:: [[constraints#Tiramemsu single writer]]

<option id="core-per-owner" outcome="chosen">

Physical isolation. Backup, export and erasure work per file, and owner files are not read across tenants.

</option>

<option id="shared-database" outcome="rejected">

One database with an owner column. Cross-tenant leaks become one missing `WHERE` away, and per-owner erasure gets harder.

</option>

**Open on demand with an LRU of handles.** At most `maxOpenOwners` files (default 1024) are open. Busy files, those with an open transaction or a live subscription, are never evicted.

- motivated_by:: [[decisions#File per owner VID]]

<option id="lru-handles" outcome="chosen">

Bounded file descriptors and memory for thousands of owners.

</option>

<option id="all-open" outcome="rejected">

Keep every file open. Runs out of file descriptors past a few thousand owners.

</option>

**Onboarding is a TSP message carrying the node delegation grant.** The owner grants the node VID `process` and `read` on chosen node-custody protocols. Revoking that grant turns off node processing from that node time on.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}
- motivated_by:: [[decisions#Grants as VCs]]
- motivated_by:: [[decisions#TSP only]]

<option id="grant-onboarding" outcome="chosen">

The node delegation is "just a grant" (ADR 0006), so the authorization model already covers it.

</option>

<option id="web-signup" outcome="rejected">

A web sign-up form. It is a second, non-TSP API, and it would leave no signed evidence of what the owner delegated.

</option>

**Quotas at the envelope stage.** Bytes, messages per rolling 24 hours of node time, and per-sender rate are all checked before decryption, so they apply equally to owner-custody messages. The owner is exempt from the rate limit but not from the byte quota.

- motivated_by:: [[decisions#Restrict-only policy]] {weight: primary}

**Indistinguishable unknown owners.** A VID that was never hosted and one that has offboarded get byte-identical refusals and no receipt, so the relay is not an oracle for who it hosts.

- motivated_by:: [[decisions#File per owner VID]]

**Consistent per-owner backups.** Each backup is a file snapshot at transaction `t` plus the blob set referenced up to `t`. Because blobs are written before the commit, any extra blobs are orphans, collected on restore.

- motivated_by:: [[decisions#Receipts and blobs]] {weight: primary}
- motivated_by:: [[constraints#Right to erasure]]

**Offboarded owners leave a keyed tombstone.** After the grace period the system file keeps `HMAC-SHA-256(relay tombstone key, owner VID)` with the offboarding and deletion times, so the operator can confirm when an owner left (disputes, abuse reports). No routing or refusal reads it, so unknown-owner refusals stay identical. The tombstone is pseudonymous, not erased: it remains personal data while the relay holds the key. Settled with the owner on 2026-12-23.

- motivated_by:: [[decisions#Node VID and custody]]
- -contradicts:: [[constraints#Right to erasure]] {reason: "a keyed tombstone of the owner VID outlives deletion; accepted for operator accountability"}

<option id="hmac-tombstone" outcome="chosen">

Keep a keyed hash and the times, indefinitely.

</option>

<option id="no-tombstone" outcome="rejected">

Delete everything and log an anonymous deletion event. Full erasure, but the operator cannot show when an owner left.

</option>

<option id="tombstone-ttl" outcome="rejected">

Keep the tombstone for a fixed period, then delete it. Needs a second deletion job.

</option>

**Refused messages count toward the message quota.** Every message that passes the envelope stage counts, admitted or not: decryption and checks cost the relay the same, and refusal must not be a free way to spend relay CPU. The counter lives in the system file, outside the owner transaction. Settled with the owner on 2026-12-23.

- motivated_by:: [[decisions#File per owner VID]]

**Node acceptance forms a node-VID relationship.** Under `nodeMayAccept`, the relay forms the TSP relationship between the peer and the node VID and records `accepted` in the owner's book; the owner's core nests the owner-to-peer relationship over it when next online. It works with standard TSP and never needs an owner key on the relay (adr:0010). Until the nested relationship exists, the peer can send node-custody types only. Settled with the owner on 2026-12-23.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}

<option id="node-vid-then-nest" outcome="chosen">

Standard TSP, no owner key on the relay.

</option>

<option id="intermediary-accept" outcome="rejected">

The relay sends the accept for the owner VID as its intermediary. Needs an SDK feature that may not exist.

</option>

#### Rust shape

- **`credenza-relay`** (binary):
  - `system` (system file: registry, quotas, routing);
  - `tenants` (`TenantPool` with LRU, `TenantHandle`);
  - `ingress` (TSP receive, routing lookup, envelope checks, `route`);
  - `onboard`, `backup`, `offboard`, `push`.
- **`cz-relay-core`**, a library so the logic is testable without a binary:
  - `RelayRouter::route(envelope, tenant) -> Outcome` refines the Lean `route .relay`;
  - `QuotaLedger`.
- The keystore is node keys only. There is no `OwnerKey` type in the relay crates; a compile-time check asserts that `cz-relay-core` does not depend on `cz-keystore-owner`.

#### Evidence

- **Differential:** the authorization-model `route` corpus replayed through `RelayRouter` with in-memory tenants, comparing outcomes in JCS.
- **Integration tests:**
  - two-owner isolation;
  - LRU eviction and reopen;
  - quota refusals;
  - delegation revoked;
  - system-protocol refusal.
- **Crash injection:** kill the process between blob write and commit, and after commit; then reopen and assert orphan deletion and duplicate handling.
- **Backup:** restore under concurrent writes, checking that every referenced blob is present.
- **Offboarding:** a time-travel test with a node-time-controlled clock for the 30-day grace period.
- **Audits:** a keystore audit test (only node keys) and a system-file content scan (no CIDs or paths of owner messages).

#### Carving

| Requirement | Carving change |
|---|---|
| One core instance per owner file | m2-relay-relationships |
| The system file holds only routing, quotas and registry | m2-relay-relationships |
| Owners onboard over TSP with a node delegation | m2-relay-relationships |
| Node-custody processing is bounded by the delegation grant | m2-relay-relationships |
| Owner files open on demand | m2-relay-relationships |
| Quotas are enforced at the envelope stage | m2-relay-relationships |
| Custody routing implements route | m2-relay-relationships |
| The relay never holds owner keys | m2-relay-relationships |
| Tenants are isolated | m2-relay-relationships |
| System protocols are owner-authored only | m2-relay-relationships |
| Per-owner backups are consistent | m2-relay-relationships |
| Crash recovery keeps write order | m2-relay-relationships |
| Owners can export and leave | m2-relay-relationships |
| Node acceptance forms a node-VID relationship | m2-relay-relationships |
| Refused messages count toward the message quota | m2-relay-relationships |
| Offboarded owners leave only a tombstone | m2-relay-relationships |

#### Open questions

None left for this capability's carving changes.

### relationships

#### Decisions

**Relationship book in the owner file, stepped by a verified machine.** Relationship state lives in the owner's tiramemsu file under the system protocol `credenza:relationships`, as receipts written by `Credenza.Relationship.step`. The accepted set is what `decide` reads as `State.relationships`.

- motivated_by:: [[decisions#Restrict-only policy]] {weight: primary, note: "first contact needs a TSP relationship"}
- motivated_by:: [[constraints#TSP wire protocol]]
- motivated_by:: [[decisions#Lean-guided specification]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="book-in-owner-file" outcome="chosen">

One book per owner file, a closed state machine with one receipt per event. History is a transaction-time query, and the refinement into admission is a single definitional equation (`withRelationships`).

</option>

<option id="tsp-sdk-store-only" outcome="rejected">

Rely on `tsp_sdk`'s own relationship store. It has no acceptance modes, no block list and no history, and its state would have to be mirrored into the Lean model anyway.

</option>

**Who accepts while the owner is offline.** Inbound requests usually reach the relay first. The relay's core may approve under `auto` or `vpGated` only if the owner delegated relationship acceptance to the node (`nodeMayAccept`, set by policy and backed by the node's delegation grant including `process` on `credenza:relationships`). Otherwise the request waits as `pending` for an owner device. Under `ownerApproved` the node never accepts.

- motivated_by:: [[decisions#Node VID and custody]]
- motivated_by:: [[decisions#Agents as delegated VIDs]]

<option id="node-accepts-under-delegation" outcome="chosen">

Strangers get a timely answer when the owner opts in, and owner keys stay off the relay: the accept is sent by the relay as the owner's TSP intermediary under the node delegation.

</option>

<option id="owner-only-accept" outcome="rejected">

Only an owner device accepts. Simple, but `auto` mode would mean "auto when the phone is online".

</option>

<option id="relay-accepts-always" outcome="rejected">

The relay accepts on any `auto` policy without a delegation. That gives the node authority the owner never granted.

</option>

**Declines are rate limited by a cooldown in node time; blocks are absolute.** A declined peer may retry after `cooldown` (policy, default 24 h of node time). A blocked VID can never be accepted, and unblocking does not restore a relationship.

- motivated_by:: [[decisions#Restrict-only policy]]

<option id="cooldown-and-block" outcome="chosen">

Cheap, observable, and provable as two theorems.

</option>

<option id="permanent-decline" outcome="rejected">

A decline that lasts forever turns a mistaken click into a permanent block; the block list already serves that purpose.

</option>

**Nested (pairwise) relationships hang off an accepted outer relationship.** A `did:peer:2` pairwise VID formed in TSP nested mode is accepted only under an accepted outer VID and is cancelled with it.

- motivated_by:: [[decisions#VID methods and TSP stack]]

**Failed VP-gated requests write a receipt only.** A request refused under `vpGated` leaves an `ignored` receipt in `credenza:relationships` and does not notify the owner, so strangers cannot make the owner's device buzz. An owner who wants a notification adds a post-stage effect in policy. Settled with the owner on 2026-12-23.

- motivated_by:: [[decisions#Restrict-only policy]]

#### Lean model

```lean
namespace Credenza.Relationship
open Credenza.Authz

inductive RState | none | requested | pending | accepted | declined | cancelled
inductive Mode | auto | vpGated (pred : String) | ownerApproved
inductive Actor | owner | node

inductive Event
  | request     (peer : Vid)                                   -- outbound, by the owner
  | recvRequest (peer : Vid) (authOk : Bool) (vpOk : Option Bool) (outer : Option Vid)
  | recvAccept  (peer : Vid) (authOk : Bool)
  | approve     (peer : Vid) (by_ : Actor)
  | decline     (peer : Vid)                                   -- owner only
  | recvCancel  (peer : Vid) (authOk : Bool)
  | cancel      (peer : Vid)                                   -- owner
  | block       (peer : Vid)
  | unblock     (peer : Vid)

structure Entry where
  state : RState; since : Time; declinedAt : Option Time; outer : Option Vid
structure Book where
  owner : Vid; entries : List (Vid × Entry); blocked : List Vid
  mode : Mode; nodeMayAccept : Bool; cooldown : Time

inductive Result | applied (s : RState) | ignored (rule : String)
structure Receipt where peer : Vid; at : Time; result : Result

def peerOf : Event → Vid
def authOf : Event → Option Bool               -- `some authOk` for recv* events, `none` for local ones
def stateOf (b : Book) (v : Vid) : RState      -- `none` when absent
def nestedUnder (b : Book) (v : Vid) : List Vid
def accepted (b : Book) : List Vid             -- peers whose state is `accepted`
def step (b : Book) (h : Actor) (t : Time) (e : Event) : Book × Receipt
def run (b : Book) (h : Actor) : List (Time × Event) → Book × List Receipt
def withRelationships (s : Authz.State) (b : Book) : Authz.State := { s with relationships := accepted b }

/-- `Allowed a b e`: the transition table below, as a decidable predicate. -/
def Allowed : RState → RState → Event → Prop
/-- Invariant: blocked peers are not accepted; an accepted nested peer has an accepted outer peer;
    the owner has no entry. -/
def Inv (b : Book) : Prop
/-- The ways a peer may enter `accepted`. -/
def AcceptCause (b : Book) (h : Actor) (e : Event) (v : Vid) : Prop
def ModeAdmits (b : Book) (h : Actor) (vp : Option Bool) : Bool
```

Transition table (`stateOf` before → after; anything else is `ignored` with the rule shown):

| Event | From | To | Otherwise |
|---|---|---|---|
| `request v` | none, cancelled, declined (past cooldown) | requested | `relationship-duplicate` from requested; `relationship-blocked` |
| `recvRequest v true vp none` | none, cancelled, declined (past cooldown) | accepted if `ModeAdmits`, else pending | `relationship-cooldown`, `relationship-vp-required`, `relationship-vp-invalid`, `relationship-blocked`, `relationship-duplicate` (pending, accepted) |
| `recvRequest v true vp none` | requested (crossed) | accepted | — |
| `recvRequest v true vp (some o)` | none, cancelled | accepted with `outer := o` if `o` accepted | `relationship-outer-required` |
| `recvAccept v true` | requested | accepted | `relationship-no-request`; `relationship-duplicate` from accepted |
| `approve v owner` | pending | accepted | `relationship-not-pending` |
| `approve v node` | pending, if `nodeMayAccept ∧ mode ≠ ownerApproved` | accepted | `relationship-node-not-delegated` |
| `decline v` | pending | declined (`declinedAt := t`) | `relationship-not-pending` |
| `recvCancel v true`, `cancel v` | requested, pending, accepted | cancelled (with `nestedUnder v`) | `relationship-duplicate` |
| `block v` | any | cancelled if live, else unchanged; `v ∈ blocked` | — |
| `unblock v` | any | unchanged; `v ∉ blocked` | — |
| any `recv*` with `authOk = false` | any | unchanged | `relationship-unauthenticated` |
| any event with `peer = owner` | — | unchanged | `relationship-self` |

`ModeAdmits b h vp`: `(mode = auto ∨ (mode = vpGated _ ∧ vp = some true)) ∧ (h = owner ∨ nodeMayAccept)`; under `vpGated` a missing or failing VP is ignored with its rule, not queued. Under `ownerApproved`, or when the host is the node without delegation, the result is `pending`.

Theorems (in `CredenzaProofs.Relationship`):

```lean
-- Relationship state is a closed machine per peer
theorem transition_allowed : stateOf (step b h t e).1 v ≠ stateOf b v →
  Allowed (stateOf b v) (stateOf (step b h t e).1 v) e
theorem self_ignored : peerOf e = b.owner → step b h t e = (b, ⟨b.owner, t, .ignored "relationship-self"⟩)
-- Control messages must be authenticated
theorem unauthenticated_ignored : authOf e = some false → (step b h t e).1 = b
-- An event moves only its own peer
theorem step_local : v ≠ peerOf e → v ∉ nestedUnder b (peerOf e) →
  stateOf (step b h t e).1 v = stateOf b v
-- Outbound requests complete only on the peer's accept
theorem accept_justified : stateOf b v ≠ .accepted → stateOf (step b h t e).1 v = .accepted →
  AcceptCause b h e v
-- Inbound requests follow the acceptance mode
theorem auto_accepts : b.mode = .auto → (h = .owner ∨ b.nodeMayAccept = true) → v ≠ b.owner →
  v ∉ b.blocked → stateOf b v ∈ [.none, .cancelled] →
  stateOf (step b h t (.recvRequest v true vp none)).1 v = .accepted
theorem owner_approved_waits : b.mode = .ownerApproved → v ≠ b.owner → v ∉ b.blocked →
  stateOf b v ∈ [.none, .cancelled] →
  stateOf (step b h t (.recvRequest v true vp none)).1 v = .pending
-- VP-gated acceptance requires a verified presentation
theorem vp_gated_needs_vp : b.mode = .vpGated p → stateOf b v ≠ .requested → stateOf b v ≠ .accepted →
  stateOf (step b h t (.recvRequest v true vp none)).1 v = .accepted → vp = some true
-- Pending requests are approved or declined
theorem node_approve_needs_delegation : stateOf b v ≠ .accepted →
  stateOf (step b h t (.approve v .node)).1 v = .accepted →
  b.nodeMayAccept = true ∧ b.mode ≠ .ownerApproved
theorem decline_only_pending : stateOf b v ≠ .pending → (step b h t (.decline v)).1 = b
-- Cancel ends a relationship immediately
theorem cancel_removes : (e = .recvCancel v true ∨ e = .cancel v) → v ≠ b.owner →
  v ∉ accepted (step b h t e).1
theorem outer_cancel_cascades : (e = .recvCancel v true ∨ e = .cancel v ∨ e = .block v) →
  w ∈ nestedUnder b v → w ∉ accepted (step b h t e).1
-- Declined peers wait out a cooldown
theorem decline_cooldown : stateOf b v = .declined → (entryOf b v).declinedAt = some d →
  t < d + b.cooldown → (step b h t (.recvRequest v a vp o)).1 = b
-- Blocked VIDs never reach accepted
theorem inv_preserved : Inv b → Inv (step b h t e).1
theorem inv_blocked : Inv b → v ∈ b.blocked → stateOf b v ≠ .accepted
-- Duplicate control messages are idempotent
theorem step_idempotent : (step (step b h t e).1 h t e).1 = (step b h t e).1
-- Nested relationships require an accepted outer relationship
theorem nested_requires_outer : Inv b → v ∈ accepted b → (entryOf b v).outer = some o → o ∈ accepted b
-- Accepted peers are exactly the admission relationships
theorem accepted_is_authz_relationships : (withRelationships s b).relationships = accepted b
theorem no_write_before_accept : v ∉ accepted b → v ≠ s.owner → m.sender = v →
  decide (withRelationships s b) p m = .refuse .envelope "relationship-required"
-- Every relationship event is recorded at node time
theorem step_receipt_at : (step b h t e).2.at = t ∧ (step b h t e).2.peer = peerOf e
theorem run_receipts_length : (run b h es).2.length = es.length
```

`no_write_before_accept` is a corollary of M0's `stranger_refused` with `accepted_is_authz_relationships`; it is stated separately so the theorem index records the refinement link.

#### Rust shape

- Crate `cz-relationship` (`forbid(unsafe_code)`), module `machine`: `Book`, `Entry`, `RState`, `Mode`, `Actor`, `Event`, `Receipt`, `Result`, and `fn step(&Book, Actor, NodeTime, &Event) -> (Book, Receipt)`; `Book::accepted() -> BTreeSet<Vid>` feeds `cz_authz::State::relationships`.
- Module `tsp`: maps `tsp_sdk` relationship control messages to `Event`: request → `recvRequest` (VP from the request's attachment, verified by `cz-crypto` at ingest, predicate evaluated by the protocol predicate engine → `vpOk`), accept → `recvAccept`, cancel → `recvCancel`, nested request/accept → `recvRequest … (some outer)`; `authOk` is `tsp_sdk`'s envelope verification against the peer's key resolved at node time (identity-resolution capability). Outbound effects (send accept, send request, send cancel) are derived from `applied` receipts, never from the event alone.
- Module `store`: persists receipts and entries in the owner file under `credenza:relationships`; `Mode`, `nodeMayAccept` and `cooldown` come from the compiled policy record (policy-records capability).
- Lean ↔ Rust mapping is one-to-one on names; `Time` is node time (`u64` ms).

#### Oracle

Kinds registered in `lean/oracle/kinds.toml`:
- `relationship-step`: `{book, host, now, event}` → `{book, receipt}`.
- `relationship-trace`: `{book, host, events: [[now, event]…]}` → `{book, receipts, accepted}`.
- `relationship-admission`: `{book, state, policy, message}` → `{decision}` (runs `decide (withRelationships state book)`).

Generators: proptest over four peers plus two pairwise VIDs, all modes, both hosts, `authOk` and `vpOk` both ways, node times non-decreasing with steps chosen around `declinedAt + cooldown`; every generated trace is also replayed with each event duplicated. Lean fixed corpus `lean/oracle/cases/relationships/*.jsonl` covers each table row and each ignore rule at least once.

#### Carving

| Requirement | Carving change |
|---|---|
| Relationship state is a closed machine per peer | m2-relay-relationships |
| Control messages must be authenticated | m2-relay-relationships |
| An event moves only its own peer | m2-relay-relationships |
| Outbound requests complete only on the peer's accept | m2-relay-relationships |
| Inbound requests follow the acceptance mode | m2-relay-relationships |
| VP-gated acceptance requires a verified presentation | m2-relay-relationships |
| Pending requests are approved or declined | m2-relay-relationships |
| Cancel ends a relationship immediately | m2-relay-relationships |
| Declined peers wait out a cooldown | m2-relay-relationships |
| Blocked VIDs never reach accepted | m2-relay-relationships |
| Duplicate control messages are idempotent | m2-relay-relationships |
| Nested relationships require an accepted outer relationship | m2-relay-relationships |
| Accepted peers are exactly the admission relationships | m2-relay-relationships |
| Every relationship event is recorded at node time | m2-relay-relationships |

#### Open questions

None left for this capability's carving changes.

### mailbox

#### Decisions

**The mailbox is a verified operation log over receipts.** Entries are receipt statements in the owner file; the sequence is the tiramemsu transaction number; leases live in the volatile table. `Credenza.Mailbox.apply` defines every operation, and Rust refines it.

- motivated_by:: [[decisions#Mailbox delivery]] {weight: primary}
- motivated_by:: [[decisions#Receipts and blobs]]
- motivated_by:: [[decisions#Lean-guided specification]]
- motivated_by:: [[constraints#Tiramemsu single writer]] {note: "one writer per owner file makes the transaction number a total order"}
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="seq-is-tx" outcome="chosen">

Sequence = transaction number, one entry per transaction. Monotonic for free under the single writer, and gaps (grant, policy, relationship writes) are harmless to cursors.

</option>

<option id="dense-counter" outcome="rejected">

A separate dense counter. A second source of truth that must be kept in step with transactions across crashes.

</option>

**Ack and claim need `process`; pull needs `read`.** A grantee pulls what `visible` allows (M0's grantee view). Acking deletes `until-ack` payloads for everyone, and claiming withholds an entry from other consumers, so both need `process` in the grant's leaf scope as well.

- motivated_by:: [[decisions#Grants as VCs]]
- motivated_by:: [[decisions#Agents as delegated VIDs]]

<option id="process-for-ack" outcome="chosen">

Reuses the existing `Action.process`, so the M0 model is unchanged.

</option>

<option id="new-ack-action" outcome="rejected">

A new `Action.ack`. It changes the M0 vocabulary, the grant VC schema and every oracle case for one bit of meaning.

</option>

<option id="read-implies-ack" outcome="rejected">

Anyone who may read may ack. A read-only auditor agent could erase the owner's mail.

</option>

**Pull returns every visible entry; claims arbitrate.** Pull does not hide entries leased by others. Competing consumers pull, then `claim`; the loser gets `lease-held`. This keeps pull a pure function of the box and keeps at-least-once trivial.

<option id="pull-all-claim-arbitrates" outcome="chosen">

Pure pull, exclusive claims.

</option>

<option id="pull-hides-leased" outcome="rejected">

Hiding leased entries makes pull depend on the volatile table and node time, and an expired lease could make an entry flicker in and out of pages.

</option>

**Timeouts are entries, refusals are not.** A `timedOut` entry is something consumers must see, so it gets a sequence number. Refusal receipts are audit data for the owner, kept outside the sequence so a flood of refused messages cannot push real mail out of agents' pages.

- motivated_by:: [[decisions#Restrict-only policy]] {note: "every refusal is recorded"}

**Replies are judged by deadline, not by tick.** A reply at node time `t ≥ d` is refused whether or not the tick wrote `timedOut` yet, so the outcome does not depend on scheduling.

**Pull takes a filter, applied after `mayPull`.** adr:0012 names `pull(after, filter, limit)`. The filter names at most one protocol and at most one sender. It runs after `mayPull`, so it can only narrow what the grant allows, and `pull_no_gap` covers filtered pulls: a consumer that pages with the same filter misses nothing it may see. Paths are narrowed through the grant's scope. Settled with the owner on 2026-12-27.

- motivated_by:: [[decisions#Mailbox delivery]] {weight: primary}

<option id="filter-after-maypull" outcome="chosen">

Protocol and sender filters after `mayPull`; one more conjunct in `pull_spec` and `pull_no_gap`.

</option>

<option id="grant-is-the-filter" outcome="rejected">

The grant's scope as the only filter. An agent with a broad grant would have to page through everything to find one sender's mail.

</option>

**Leases end when their grant is revoked.** A lease remembers the grant it was claimed under, and stops being live at the node time that grant or any link of its chain is revoked. agent-access ("Revoking the agent's grant cuts it off") requires the release; waiting for expiry would let a revoked agent withhold an entry for up to `maxLease`. Settled with the owner on 2026-12-27.

- motivated_by:: [[decisions#Grants as VCs]] {note: "revocation is local and immediate"}

<option id="release-on-revocation" outcome="chosen">

Liveness checks the holder's grant, so no sweep is needed in the model; Rust also releases the volatile entries when it ingests the revocation.

</option>

<option id="expire-only" outcome="rejected">

Leases end only at expiry, and agent-access is relaxed. A revoked agent keeps blocking competing consumers.

</option>

**Subscriptions use `read`.** `subscribe` delivers what `pull` would return, so it is gated by `mayPull`, that is `visible`, which needs `read`. Grants do not list `subscribe` separately, although the M0 `Action` type has it. Settled with the owner on 2026-12-27.

- motivated_by:: [[decisions#Grants as VCs]]

**Timeouts stay in the owner's mailbox.** A `timedOut` entry is not sent to the original requester over TSP in M2; the requester keeps its own deadline. The tick writes the entry in the same transaction as the `urn:cz:p:timedOut` statement on the request, at the deadline the type's `response.ttl` gives (protocol-definitions), so there is one deadline and one transaction. Settled with the owner on 2026-12-27.

- motivated_by:: [[decisions#Mailbox delivery]]

**An `until-ack` entry counts as acked at the first permitted ack.** The first `ack`, of the entry or `upTo` a sequence that covers it, by the owner or a grantee who may ack it, sets `acked` and starts storage's blob deletion; later acks are no-ops. Settled with the owner on 2026-12-27.

- motivated_by:: [[decisions#Receipts and blobs]]

**Unfetched owner-custody payloads expire after a relay setting.** The relay cannot read an opaque entry's protocol, so only the owner's ack would free its blob. A relay setting `unfetchedTtl` (default 30 days, 1 to 365 days) bounds that: the tick deletes the blob and keeps the entry and receipt. No envelope field carries a lifetime, because a retention hint on the outer envelope is metadata the relay should not see. Settled with the owner on 2026-12-27.

- motivated_by:: [[decisions#Receipts and blobs]] {weight: primary}

<option id="relay-default-ttl" outcome="chosen">

One operator setting, applied by the tick.

</option>

<option id="envelope-hint" outcome="rejected">

A retention hint on the outer envelope. It leaks the protocol's retention to the relay and lets a sender pin relay storage.

</option>

<option id="ack-only" outcome="rejected">

Blobs wait for the owner's ack forever. An owner who never comes back fills the relay.

</option>

#### Lean model

```lean
namespace Credenza.Mailbox
open Credenza.Authz

inductive Kind | message | timedOut (request : Hash)
inductive Retention | forever | ttl (until : Time) | untilAck

structure Entry where
  seq : Nat; hash : Hash; kind : Kind; sender : Vid
  record : Record                      -- protocol, path, author, recipient, parent, addedAt (= arrival node time)
  custody : Custody; opaque : Bool; retention : Retention
  deadline : Option Time               -- reply deadline of a request (node time)
  acked : Bool; blob : Bool

structure Lease where hash : Hash; holder : Vid; expires : Time; grant : Option Hash  -- grant id; none for the owner
structure PullFilter where protocol : Option Hash; sender : Option Vid  -- {} matches every entry (Authz.Filter is the grant filter)
structure Refusal where hash : Hash; stage : Stage; rule : String; at : Time

structure Box where
  owner : Vid; host : Host; last : Nat; lastAt : Time; maxLease : Time
  unfetchedTtl : Time                  -- relay setting; deletes unacked opaque blobs
  entries : List Entry                 -- in sequence order
  leases : List Lease                  -- volatile: never part of history
  refused : List Refusal               -- refusal receipts, outside the sequence

structure Arrival where
  hash : Hash; sender : Vid; record : Record; custody : Custody; retention : Retention
  deadline : Option Time; replyTo : Option Hash; outcome : Outcome   -- from `route`

inductive AckTarget | one (h : Hash) | upTo (seq : Nat)
inductive Op
  | arrive  (tx : Nat) (t : Time) (a : Arrival)
  | pull    (who : Vid) (g : Option Grant) (cursor : Nat) (f : PullFilter) (limit : Nat) (t : Time)
  | ack     (who : Vid) (g : Option Grant) (target : AckTarget) (t : Time)
  | claim   (who : Vid) (g : Option Grant) (h : Hash) (dur : Time) (t : Time)
  | release (who : Vid) (h : Hash) (t : Time)
  | tick    (tx : Nat) (t : Time)      -- times out the earliest expired, unanswered request, if any;
                                       -- expires ttl and unfetched opaque blobs
inductive Reply
  | appended (seq : Nat) | existing (seq : Nat) | refused (stage : Stage) (rule : String)
  | entries (es : List Entry) | acked (n : Nat) | leased (expires : Time) | released | idle
  | error (rule : String)

def mayPull (s : State) (b : Box) (who : Vid) (g : Option Grant) (e : Entry) (t : Time) : Bool :=
  who = b.owner ∨ (match g with
    | some g => g.grantee = who ∧ !e.opaque ∧ visible s g e.record t
    | none => false)
def mayAck (s : State) (b : Box) (who : Vid) (g : Option Grant) (e : Entry) (t : Time) : Bool :=
  who = b.owner ∨ (mayPull s b who g e t ∧ g.any (fun g => .process ∈ g.scope.actions))
def matches (f : PullFilter) (e : Entry) : Bool :=
  f.protocol.all (· = e.record.protocol) ∧ f.sender.all (· = e.sender)
/-- some link of `gid`'s chain was revoked at or before `t` -/
def chainRevoked (s : State) (gid : Hash) (t : Time) : Bool :=
  (resolve s gid).any (·.any (fun g => revokedB s g.id t))
def leaseLive (s : State) (l : Lease) (t : Time) : Bool :=
  l.expires > t ∧ !(l.grant.any (fun id => chainRevoked s id t))
def leasedByOther (s : State) (b : Box) (who : Vid) (h : Hash) (t : Time) : Bool :=
  b.leases.any (fun l => l.hash = h ∧ leaseLive s l t ∧ l.holder ≠ who)
def hasReply (b : Box) (r : Entry) : Bool      -- some message entry with record.parent = some r.hash
def hasTimeout (b : Box) (r : Entry) : Bool    -- some entry with kind = timedOut r.hash
def apply (s : State) (b : Box) : Op → Box × Reply
/-- strictly increasing seq ≤ last; unique hashes; addedAt non-decreasing with seq and ≤ lastAt;
    at most one timedOut per request; at most one lease per hash;
    host = relay ∧ custody = owner → opaque -/
def Wf (b : Box) : Prop
```

`apply` on `arrive tx t a`, in order: an existing hash → `existing seq` (box unchanged); `tx ≤ last ∨ t < lastAt` → `error "sequence-regression"`; outcome `refused st r` → append a `Refusal`, reply `refused st r`; `replyTo = some h` with no entry `h` → refusal `reply-unknown-request`; the request's `deadline = some d ∧ d ≤ t` → refusal `reply-after-timeout`; otherwise append an entry with `seq := tx`, `opaque := host = relay ∧ custody = owner`, `blob := true`, and reply `appended tx`. Ack sets `acked := true` and `blob := false` when the retention is `untilAck` or the entry is opaque; a tick sets `blob := false` on a ttl entry once `until ≤ t`, and on an unacked opaque entry once `addedAt + unfetchedTtl ≤ t`. A claim records the claimer's grant id in the lease (none for the owner).

Theorems (in `CredenzaProofs.Mailbox`):

```lean
-- The mailbox sequence is the transaction number
theorem seq_is_tx : (apply s b (.arrive tx t a)).2 = .appended n → n = tx
theorem wf_preserved : Wf b → Wf (apply s b op).1
-- Every accepted arrival has exactly one entry
theorem arrive_exactly_once : Wf b → tx > b.last → t ≥ b.lastAt → a.outcome ≠ .refused st r →
  (apply s b (.arrive tx t a)).2 ≠ .refused .admission "reply-after-timeout" →
  (apply s b (.arrive tx t a)).2 ≠ .refused .admission "reply-unknown-request" →
  ((apply s b (.arrive tx t a)).1.entries.filter (·.hash = a.hash)).length = 1
theorem entries_never_removed : e ∈ b.entries →
  ∃ e' ∈ (apply s b op).1.entries, e'.seq = e.seq ∧ e'.hash = e.hash ∧ e'.sender = e.sender ∧ e'.kind = e.kind
-- Duplicate arrivals are idempotent
theorem duplicate_existing : e ∈ b.entries → e.hash = a.hash → apply s b (.arrive tx t a) = (b, .existing e.seq)
-- Order is FIFO per sender only
theorem fifo_per_sender : Wf b → e₁ ∈ b.entries → e₂ ∈ b.entries → e₁.sender = e₂.sender →
  e₁.record.addedAt < e₂.record.addedAt → e₁.seq < e₂.seq
-- Pull returns visible entries after the cursor
theorem pull_spec : (apply s b (.pull who g c f n t)).2 =
  .entries ((b.entries.filter (fun e => e.seq > c ∧ mayPull s b who g e t ∧ matches f e)).take n)
theorem pull_no_mutation : (apply s b (.pull who g c f n t)).1 = b
-- Paging from the last sequence loses nothing
theorem pull_no_gap : Wf b → (apply s b (.pull who g c f n t)).2 = .entries es → (h : es ≠ []) →
  e ∈ b.entries → mayPull s b who g e t = true → matches f e = true → c < e.seq → e.seq ≤ (es.getLast h).seq → e ∈ es
-- Ack keeps the receipt and applies retention
theorem ack_until_ack_releases_blob : (apply s b (.ack who g (.one h) t)).2 = .acked 1 →
  e ∈ (apply s b (.ack who g (.one h) t)).1.entries → e.hash = h →
  (e.retention = .untilAck ∨ e.opaque = true) → e.acked = true ∧ e.blob = false
theorem ack_requires_permission : e ∈ b.entries → e.hash = h → mayAck s b who g e t = false →
  apply s b (.ack who g (.one h) t) = (b, .error "ack-not-permitted")
theorem ack_idempotent : (apply s (apply s b (.ack who g x t)).1 (.ack who g x t)).1 = (apply s b (.ack who g x t)).1
-- Ack up to a cursor covers only what the acker may ack
theorem ack_upto_exact : e ∈ b.entries → e' ∈ (apply s b (.ack who g (.upTo n) t)).1.entries → e'.seq = e.seq →
  (e'.acked ≠ e.acked ↔ (e.seq ≤ n ∧ mayAck s b who g e t ∧ !leasedByOther s b who e.hash t ∧ !e.acked))
-- Leases are exclusive and expire at node time
theorem claim_exclusive : (apply s b (.claim w g h d t)).2 = .leased x →
  ∀ l ∈ b.leases, l.hash = h → leaseLive s l t = true → l.holder = w
theorem claim_after_expiry : e ∈ b.entries → e.hash = h → mayAck s b w g e t = true →
  (∀ l ∈ b.leases, l.hash = h → leaseLive s l t = false ∨ l.holder = w) →
  (apply s b (.claim w g h d t)).2 = .leased (t + min d b.maxLease)
theorem lease_bounded : (apply s b (.claim w g h d t)).2 = .leased x → x ≤ t + b.maxLease
theorem lease_no_history : (op = .claim w g h d t ∨ op = .release w h t) →
  (apply s b op).1.entries = b.entries ∧ (apply s b op).1.refused = b.refused
-- Leases end when their grant is revoked
theorem revoked_lease_not_live : l.grant = some id → chainRevoked s id t = true → leaseLive s l t = false
theorem claim_after_revocation : e ∈ b.entries → e.hash = h → mayAck s b w g e t = true →
  (∀ l ∈ b.leases, l.hash = h → l.holder ≠ w → l.expires ≤ t ∨ ∃ id, l.grant = some id ∧ chainRevoked s id t = true) →
  (apply s b (.claim w g h d t)).2 = .leased (t + min d b.maxLease)
-- Requests time out at their deadline
theorem tick_times_out : Wf b → tx > b.last → t ≥ b.lastAt → r ∈ b.entries → r.deadline = some d → d ≤ t →
  hasReply b r = false → hasTimeout b r = false → EarliestExpired s b t r →
  ∃ e ∈ (apply s b (.tick tx t)).1.entries, e.kind = .timedOut r.hash ∧ e.seq = tx
theorem timeout_once : Wf b → r ∈ b.entries →
  ((apply s b op).1.entries.filter (·.kind = .timedOut r.hash)).length ≤ 1
-- Late and unmatched replies are refused
theorem late_reply_refused : (∀ e ∈ b.entries, e.hash ≠ a.hash) → tx > b.last → t ≥ b.lastAt →
  a.outcome ≠ .refused st r' → a.replyTo = some h → r ∈ b.entries → r.hash = h → r.deadline = some d → d ≤ t →
  (apply s b (.arrive tx t a)).2 = .refused .admission "reply-after-timeout"
theorem reply_unknown_refused : (∀ e ∈ b.entries, e.hash ≠ a.hash) → tx > b.last → t ≥ b.lastAt →
  a.outcome ≠ .refused st r' → a.replyTo = some h → (∀ e ∈ b.entries, e.hash ≠ h) →
  (apply s b (.arrive tx t a)).2 = .refused .admission "reply-unknown-request"
-- Refused arrivals get a receipt but no entry
theorem refused_no_entry : (∀ e ∈ b.entries, e.hash ≠ a.hash) → tx > b.last → t ≥ b.lastAt →
  a.outcome = .refused st r → (apply s b (.arrive tx t a)).1.entries = b.entries ∧
  (apply s b (.arrive tx t a)).1.refused = b.refused ++ [⟨a.hash, st, r, t⟩]
-- Subscriptions end when their grant is revoked
theorem revoked_pull_empty : who ≠ b.owner → g = some g' → revokedBy s g'.id t →
  (apply s b (.pull who g c f n t)).2 = .entries []
theorem subscription_sound : e ∈ subscriptionDeliveries s b who g → mayPull s b who g e e.record.addedAt = true
-- Owner-custody entries stay opaque on the relay
theorem relay_owner_custody_opaque : Wf b → b.host = .relay → e ∈ b.entries → e.custody = .owner → e.opaque = true
theorem opaque_only_owner : e.opaque = true → mayPull s b who g e t = true → who = b.owner
-- Unfetched owner-custody payloads expire on the relay
theorem unfetched_blob_expires : Wf b → b.host = .relay → e ∈ b.entries → e.opaque = true → e.acked = false →
  e.record.addedAt + b.unfetchedTtl ≤ t → e' ∈ (apply s b (.tick tx t)).1.entries → e'.seq = e.seq → e'.blob = false
theorem unfetched_blob_kept : e ∈ b.entries → e.opaque = true → e.retention = .untilAck →
  t < e.record.addedAt + b.unfetchedTtl → e' ∈ (apply s b (.tick tx t)).1.entries → e'.seq = e.seq → e'.blob = e.blob
```

`subscriptionDeliveries s b who g` is the list of entries a subscription opened on `b` pushes: each entry `e` appended after it opened, checked with `mayPull` at `e.record.addedAt`; the stream stops at the first entry for which the grant's chain is revoked at or before that time. `EarliestExpired s b t r`: `r` is the least-sequence request with an expired deadline, no reply and no timeout.

#### Rust shape

- Crate `cz-mailbox` (`forbid(unsafe_code)`): `Mailbox` over a tiramemsu owner-file handle; `Entry`, `Kind`, `Retention`, `Lease`, `Refusal`, `Arrival`, `Op`, `Reply` mirror the Lean names; `Mailbox::apply(&State, Op) -> Reply` runs each op in its own write transaction (one entry per transaction; `seq = TxId`).
- Leases use the tiramemsu volatile table with expiring entries (P11); `maxLease` comes from policy (default 300 000 ms). A lease's value records the claimer's grant id; ingesting a revocation releases the leases held under that grant (or a grant below it in a chain) in the same transaction.
- The relay setting `unfetchedTtl` (default 30 days, 1 to 365) lives in the relay configuration beside the inline size limit and the chunk window.
- Blob deletion follows ADR 0007's order: graph commit (ack) first, then blob delete; orphans are collected on startup (owner-storage capability).
- `subscribe` takes the same filter as `pull`. It is a stream that re-runs `pull` from its last sequence on each commit notification and closes with `grant-revoked` when `visible` fails because of a revocation.
- TSP mapping: `pull`, `ack`, `claim`, `release` and `subscribe` arrive as Credenza TSP payload operations from the owner or agent VIDs (tsp-messaging capability); arrivals come from `route` (`m0-authz-model`).

#### Oracle

Kind `mailbox-trace`, registered in `lean/oracle/kinds.toml`: `{state, box, ops: [Op…]}` → `{replies: [Reply…], box}`; `pull` replies compare entry lists in order; the volatile lease table is part of the compared box.

Generators: proptest with three senders, two agents with generated grants (with and without `process`, `history` both ways, revocations at generated node times), both hosts and both custodies, transaction numbers that skip, node times non-decreasing, deadlines, lease expiries and `addedAt + unfetchedTtl` chosen near the op times, revocations of lease holders' grants, empty and generated filters, and every arrival replayed once. Lean fixed corpus `lean/oracle/cases/mailbox/*.jsonl` covers every reply constructor and every error rule.

#### Carving

| Requirement | Carving change |
|---|---|
| The mailbox sequence is the transaction number | m2-mailbox |
| Every accepted arrival has exactly one entry | m2-mailbox |
| Duplicate arrivals are idempotent | m2-mailbox |
| Order is FIFO per sender only | m2-mailbox |
| Pull returns visible entries after the cursor | m2-mailbox |
| Paging from the last sequence loses nothing | m2-mailbox |
| Ack keeps the receipt and applies retention | m2-mailbox |
| Ack up to a cursor covers only what the acker may ack | m2-mailbox |
| Leases are exclusive and expire at node time | m2-mailbox |
| Requests time out at their deadline | m2-mailbox |
| Late and unmatched replies are refused | m2-mailbox |
| Refused arrivals get a receipt but no entry | m2-mailbox |
| Subscriptions end when their grant is revoked | m2-mailbox |
| Owner-custody entries stay opaque on the relay | m2-mailbox |
| Leases end when their grant is revoked | m2-mailbox |
| Unfetched owner-custody payloads expire on the relay | m2-mailbox |

#### Open questions

None left: the six `m2-mailbox` questions were settled on 2026-12-27.

### record-queries

#### Decisions

**The view is computed first, and evaluation only ever sees it.** `respond` builds the grantee view (`viewSet`), then evaluates the request over that view alone. In Rust, query evaluation takes a `GranteeView` handle that has no path back to the owner file, so evaluation code cannot read an invisible record.

- motivated_by:: [[decisions#Tiered queries]] {weight: primary}
- motivated_by:: [[decisions#Grants as VCs]]

<option id="view-first" outcome="chosen">

Factor `respond = eval ∘ viewSet`. Noninterference (counts, order, cursors, errors) then follows from the factoring, both in Lean (`respond_factors`) and in Rust, by construction of the type.

</option>

<option id="filter-after" outcome="rejected">

Evaluate over the whole owner file and filter the rows afterwards. Counts, budgets, joins and timing would all depend on invisible records.

</option>

**Uniform not-found.** Reading an invisible record and reading a nonexistent one give the same `NotFound`.

- motivated_by:: [[decisions#Tiered queries]]

<option id="uniform-notfound" outcome="chosen">

One error for missing, invisible, retracted and out-of-window records.

</option>

<option id="forbidden-vs-notfound" outcome="rejected">

Return `Forbidden` for invisible records. That leaks existence, which is the very leak ADR 0008 decides away at design time.

</option>

**Order key `(addedAt, id)` and key cursors.** Node time increases within an owner file, so records admitted later always sort after every existing row. A cursor is the order key of the last row, encoded as unpadded base64url of JCS `{"a":addedAt,"i":id}`. It reveals only a row the caller has already seen.

- motivated_by:: [[decisions#File per owner VID]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="key-cursor" outcome="chosen">

Stable under appends (`cursor_append_stable`), and the server keeps no state.

</option>

<option id="offset-cursor" outcome="rejected">

Offset cursors. They shift when records are added and depend on the size of the whole set.

</option>

<option id="sealed-cursor" outcome="rejected">

Server-sealed opaque cursors. They need a node secret, and they protect nothing: the key a cursor would hide belongs to a row the caller already holds.

</option>

**Deterministic budgets.** Budgets count rows, evaluation steps and intermediate bindings. All three are counted by the model, so `BudgetExceeded` depends only on the view and the request. A wall-clock watchdog stays outside the model as an operator safety net. It is set to 10× the worst case the step budget allows. When it fires, the caller gets `InternalError { incident }` with an opaque incident id and the operator gets an incident: a fired watchdog means the step budget is wrong, so it is not dressed up as a modelled `BudgetExceeded`. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Tiered queries]]
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="step-budget" outcome="chosen">

Budgets in steps, rows and bindings: deterministic and provable.

</option>

<option id="time-budget" outcome="rejected">

Wall-clock budgets. Whether they trip depends on load, and that is a timing channel.

</option>

**A small named-query language.** Named queries are basic graph patterns with variables and parameters, equality filters, projection, `ORDER BY` over projected variables with `(addedAt, id)` as the tiebreak, and `LIMIT`. This is a SPARQL subset that is small enough to model in Lean (ADR 0005 risk). The protocol compiler rejects anything outside it.

- motivated_by:: [[decisions#Layered protocols]]
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="bgp-subset" outcome="chosen">

BGP plus equality filters, projection, order and limit.

</option>

<option id="full-sparql" outcome="rejected">

Full SPARQL 1.1. Property paths, `SERVICE` and aggregates cannot be modelled in Lean in v1, and they make budgets hard to bound.

</option>

**Subscriptions.** Local subscriptions (in-process, through the bindings) are carved into `m1-records-api`. Remote subscribers get the same event list, delivered as mailbox messages over TSP and carved with `m2-mailbox`. The model is the same for both.

- motivated_by:: [[decisions#Mailbox delivery]]
- motivated_by:: [[decisions#TSP only]]

**Timing is out of scope for v1.** Responses are value-equal across states with the same grantee view, and that is what is proven. Response time may still vary with the size of the owner file through tiramemsu index lookups; a constant-shape read path is not built in v1. An owner file is single-tenant, so index timing reveals at most roughly how large the file is. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Tiered queries]]

<option id="timing-out-of-scope" outcome="chosen">

State it as a non-goal and revisit it if a threat model needs it.

</option>

<option id="constant-shape" outcome="rejected">

Every read touches the index and decrypts a dummy blob when hidden. Costs a lookup and a decryption per hidden read and is hard to test reliably.

</option>

<option id="latency-floor" outcome="rejected">

Pad responses to a fixed minimum latency. Slows every read and still leaks above the floor.

</option>

**No `includeRetracted` flag.** Owners reach retracted records through transaction-time travel (`asAt` before the retraction) and provenance queries, which already return the retraction statements. A flag can be added later without breaking anything. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Record plus projection]]

#### Lean model

```lean
namespace Credenza.Query
open Credenza.Authz

abbrev ValidTime := Nat                      -- valid time (content), seconds since epoch
structure Entry where                        -- a record as seen by queries
  rec : Record                               -- Authz.Record (id, protocol, path, author, recipient, parent, addedAt)
  retractedAt : Option Time                  -- node time of retraction
  validFrom : Option ValidTime
  validUntil : Option ValidTime              -- [validFrom, validUntil)
  attrs : List (String × String)             -- filterable projected attributes
  graph : List (String × String × String)    -- the record's named graph (projected triples)

structure QState where authz : State; entries : List Entry; approved : List Hash
                       namedQueries : List (Hash × NamedQuery)   -- declared, by protocol hash

inductive Principal | owner | grantee (g : Grant)

inductive QFilter | any | protocolIs (h : Hash) | pathUnder (p : List String)
  | authorIn (vs : List Vid) | recipientIn (vs : List Vid) | attrEq (k v : String)
  | not (f : QFilter) | and (a b : QFilter) | or (a b : QFilter)

structure Key where addedAt : Time; id : Hash  deriving Ord, DecidableEq   -- lexicographic
structure Request where
  filter : QFilter; asOf : Option ValidTime; asAt : Option Time
  limit : Nat; cursor : Option Key
inductive Req | query (q : Request) | read (id : Hash) | named (proto qid : Hash) (args : List (String × String))

inductive Limit | rows | steps | bindings
inductive Err | notFound | invalidQuery (field : String) | budgetExceeded (l : Limit)
              | unknownQuery | noAuthority
structure Page where rows : List Entry; total : Nat; next : Option Key
inductive Response | page (p : Page) | row (e : Entry) | bindings (bs : List (List (String × String))) | error (e : Err)

def presentAt (e : Entry) (t : Time) : Bool :=
  e.rec.addedAt ≤ t && (match e.retractedAt with | none => true | some tr => t < tr)
def canSee (s : QState) : Principal → Entry → Time → Bool
  | .owner, _, _ => true
  | .grantee g, e, t => visible s.authz g e.rec t
-- the grantee view: entries present at `asAt`, visibility judged at evaluation time `t`
def viewSet (s : QState) (p : Principal) (t : Time) (asAt : Time) : List Entry :=
  (s.entries.filter (fun e => presentAt e asAt && canSee s p e t)).mergeSort (fun a b => keyOf a ≤ keyOf b)

def validate : Req → Time → Except Err Unit                     -- syntax only: limit 1..1000, asAt ≤ t, cursor, params
def eval (view : List Entry) (named : Option (NamedQuery × List (String × String))) : Req → Response
def respond (s : QState) (p : Principal) (r : Req) (t : Time) : Response  -- validate; gate named; eval (viewSet …)

-- subscriptions: a trace of admissions (record, node time) and revocations
inductive Ev | admit (e : Entry) | revoke (gid : Hash) (tr : Time)
inductive Out | deliver (id : Hash) | ended (reason : String)
def subscribe (s : QState) (g : Grant) (t0 : Time) (f : QFilter) : List Ev → List Out

-- named queries
inductive Term | var (x : String) | param (x : String) | iri (v : String) | lit (v : String)
structure NamedQuery where
  hash : Hash; protocol : Hash; params : List String
  pattern : List (Term × Term × Term); filters : List (Term × Term)   -- equality filters
  project : List String; orderBy : List String; limit : Nat
  budget : (rows : Nat) × (steps : Nat) × Nat                          -- rows, steps, bindings
def datasetOf (view : List Entry) : List (String × String × String) := view.flatMap (·.graph)
def evalNamed (ds : List (String × String × String)) (q : NamedQuery) (args : List (String × String))
  : Except Limit (List (List (String × String)))                       -- fuel = q.budget.steps

-- Theorems (CredenzaProofs.Query)
theorem query_sound : respond s (.grantee g) (.query q) t = .page pg → e ∈ pg.rows →
  visible s.authz g e.rec t = true
theorem read_sound : respond s (.grantee g) (.read id) t = .row e → visible s.authz g e.rec t = true
theorem query_complete : validate (.query q) t = .ok () → e ∈ viewSet s p t (q.asAt.getD t) → matchesQ q e →
  e ∈ allPages s p q t
theorem pages_partition : validate (.query q) t = .ok () → (allPages s p q t).Nodup ∧
  allPages s p q t = (viewSet s p t (q.asAt.getD t)).filter (matchesQ q)
theorem owner_view_all : viewSet s .owner t a = (s.entries.filter (presentAt · a)).mergeSort (keyOf · ≤ keyOf ·)
theorem read_notfound_indistinguishable : validate (.read id) t = .ok () →
  id ∉ (viewSet s (.grantee g) t t).map (·.rec.id) → respond s (.grantee g) (.read id) t = .error .notFound
theorem respond_factors : validate r t = .ok () → gateNamed s p r = .ok nq →
  respond s p r t = eval (viewSet s p t (asAtOf r t)) nq r
theorem query_noninterference : viewSet s p t a = viewSet s' p t a → gateNamed s p r = gateNamed s' p r →
  asAtOf r t = a → respond s p r t = respond s' p r t
theorem order_total : ∀ a b : Entry, a.rec.id ≠ b.rec.id → keyOf a ≠ keyOf b
theorem cursor_append_stable : Extends s s' → (∀ e ∈ newEntries s s', ∀ e' ∈ s.entries, e'.rec.addedAt < e.rec.addedAt) →
  resume s' p q c t' = resume s p q c t ++ (newVisible s s' p q t')
theorem asof_filter : respond s p (.query q) t = .page pg → q.asOf = some v →
  (∀ e ∈ pg.rows, validAt e v = true) ∧ (∀ e ∈ viewSet s p t (q.asAt.getD t), matchesQ q e → validAt e v → e ∈ allPages s p q t)
theorem asat_no_revival : respond s (.grantee g) (.query q) t = .page pg → q.asAt = some t' → e ∈ pg.rows →
  visible s.authz g e.rec t = true
theorem query_clipped : ¬ g.scope.history → e.rec.addedAt < g.scope.window.start →
  e ∉ viewSet s (.grantee g) t a
theorem query_after_revoke_empty : (∃ l ∈ chainOfGrant s.authz g, revokedBy s.authz l.id t) →
  viewSet s (.grantee g) t a = []
theorem query_before_revoke_stable : t < tr → respond (s.revoke gid tr) p r t = respond s p r t
theorem subscribe_sound : .deliver id ∈ subscribe s g t0 f evs →
  ∃ e tA, .admit e ∈ evs ∧ e.rec.id = id ∧ t0 < e.rec.addedAt ∧ visibleAfter s g evs e = true ∧ matches f e
theorem subscribe_complete : NoRevokeBefore evs e → .admit e ∈ evs → t0 < e.rec.addedAt →
  visibleAfter s g evs e = true → matches f e → (subscribe s g t0 f evs).count (.deliver e.rec.id) = 1
theorem subscribe_ends_on_revoke : .revoke gid tr ∈ evs → gid ∈ (chainOfGrant s.authz g).map (·.id) →
  (subscribe s g t0 f evs).getLast? = some (.ended "grant-revoked") ∧ noDeliverAfter (subscribe s g t0 f evs) tr
theorem named_needs_approval : respond s p (.named pr qid args) t ≠ .error .unknownQuery →
  qid ∈ s.approved ∧ (pr, qid) ∈ declaredIds s
theorem named_needs_query_action : respond s (.grantee g) (.named pr qid args) t = .bindings bs →
  .query ∈ (leafScope s.authz g).actions ∧ (leafScope s.authz g).protocol = pr
theorem named_dataset_restricted : respond s p (.named pr qid args) t = .bindings bs → b ∈ bs →
  ∀ v ∈ b.map (·.2), v ∈ termsOf (datasetOf (viewSet s p t t)) ∨ v ∈ args.map (·.2)
theorem named_noninterference : datasetOf (viewSet s p t t) = datasetOf (viewSet s' p t t) →
  gateNamed s p r = gateNamed s' p r → respond s p r t = respond s' p r t
theorem budget_deterministic : datasetOf (viewSet s p t t) = datasetOf (viewSet s' p t t) →
  gateNamed s p r = gateNamed s' p r →
  respond s p r t = .error (.budgetExceeded l) → respond s' p r t = .error (.budgetExceeded l)
theorem budget_respected : evalNamed ds q args = .ok bs → bs.length ≤ q.budget.1 ∧ stepsUsed ds q args ≤ q.budget.2.1
theorem invalid_independent : validate r t = .error e → respond s p r t = .error e
end Credenza.Query
```

`budget_deterministic` is stated at the `respond` level, restricted to the `budgetExceeded` outcome. It is a corollary of `named_noninterference` plus `evalNamed` being a total function of the dataset, query and arguments. Since `evalNamed` takes no clock, wall-clock time cannot enter.

#### Rust shape

- **Crate.** `cz-query` (depends on `cz-model`, `cz-authz`). The crate has four modules:
  - `view`: `GranteeView`, built by `GranteeView::build(&OwnerFile, &Principal, NodeTime, as_at)`. It holds only visible entries and their graphs.
  - `records`: `query`, `read`.
  - `subscribe`: `Subscription`, which consumes the admission stream.
  - `named`: the compiled `NamedQuery`, plus `eval` with a step counter.
- **Public API.** `pub fn respond(file: &OwnerFile, p: &Principal, req: &Req, now: NodeTime) -> Response`. This is the only entry point. Every evaluation function takes `&GranteeView`, never `&OwnerFile`; a `deny(clippy::disallowed_types)` rule forbids `OwnerFile` in `records`, `named` and `subscribe`.
- **Mapping to the Lean model.** `Entry` ↔ `cz_model::RecordView`. `QFilter` ↔ `cz_query::Filter`. `Key` ↔ `(NodeTime, RecordId)`. The JSON encoding is the oracle case format.
- **Storage.** `GranteeView::build` runs over tiramemsu with a named-graph allowlist, so the default graph and system graphs are never in the allowlist. Its result must equal the model's `viewSet`, and the differential suite checks that.

#### Oracle

Kinds are registered in `lean/oracle/kinds.toml`:

| Kind | Input | Output compared |
|---|---|---|
| `query-view` | `{state, principal, request, at}` | JCS `Response` |
| `query-noninterference` | `{stateA, stateB, principal, request, at}`, where `viewSet` is equal by construction | both responses, and that they are equal |
| `query-named` | `{state, principal, protocol, queryId, args, at}` | JCS `Response`, including the `budgetExceeded` limit |
| `query-subscribe` | `{state, grant, t0, filter, events}` | the `Out` list |

**Generators.**
- `query-view` uses proptest strategies mirrored by Lean fixed corpora. They generate:
  - states of 0–40 entries over 1–3 protocols;
  - chains of depth 0–3, with revocations and windows;
  - filters of depth up to 4;
  - `asOf`/`asAt` values drawn on, and one either side of, every interval bound.
- `query-noninterference` takes a base state and adds 1–20 entries outside the view: other protocols, owner-only paths, records before the grant start, invisible graphs that reuse IRIs from visible ones, and extra grants for other grantees.
- `query-named` uses 30 hand-written queries and generated parameter bindings, with budgets set to exact cost − 1, cost and cost + 1.
- The corpus lives in `lean/oracle/cases/query/*.jsonl`. Counterexamples go to `lean/oracle/cases/regressions/`.

#### Carving

| Requirement | Carving change |
|---|---|
| Query results are visible to the caller | m1-records-api |
| Every visible match is returned | m1-records-api |
| Owner queries see every present record | m1-records-api |
| Read hides existence | m1-records-api |
| Responses depend only on the grantee view | m1-records-api |
| Pagination is stable under appends | m1-records-api |
| Valid time selects with asOf | m1-records-api |
| Transaction-time travel never revives access | m1-records-api |
| Grant start clips query results | m1-records-api |
| Revocation ends query access | m1-records-api |
| Subscriptions deliver exactly the visible admissions | m1-records-api (local); remote delivery with m2-mailbox |
| Named queries require approval and the query action | m3-named-queries |
| Named queries see only the grantee view | m3-named-queries |
| Query budgets are deterministic | m3-named-queries |
| Invalid requests are rejected before evaluation | m1-records-api |

#### Open questions

None: the three `m1-records-api` questions were settled on 2026-12-22 (timing, watchdog, retracted records).

### owner-sync

#### Decisions

**Partition by part, enforced on both ends.** Every statement belongs to one part:
- `system`: owner-authored system protocol records (protocols, grants, policy, the node delegation);
- `nodeRecord`: `custody: node` record graphs;
- `receipt`;
- `ownerRecord`: `custody: owner` record graphs.

The relay partition is every part except `ownerRecord`. The exporter filters by part. The importer checks the part again and refuses the whole change set if any statement violates it. A bug or a compromised key on one side therefore cannot move owner-custody content to the relay.

- motivated_by:: [[decisions#Partial replication]] {weight: primary}
- motivated_by:: [[decisions#Node VID and custody]]
- motivated_by:: [[constraints#Peer sync is file-wide]]

<option id="filter-both-ends" outcome="chosen">

Filter on export, and check again on import (`relay_import_rejects_owner_custody`).

</option>

<option id="filter-export-only" outcome="rejected">

Trust the exporter. A single exporter bug would leak owner content to the relay.

</option>

**Origin precedence, not last-writer-wins.** Conflicts resolve to the owner's value. Conflicts are recorded and listed by `View::conflicts`, never dropped.

- motivated_by:: [[decisions#Partial replication]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="owner-precedence" outcome="chosen">

Owner over node, by origin (ADR 0010). It is deterministic and needs no clock comparison between machines.

</option>

<option id="lww" outcome="rejected">

Last-writer-wins by timestamp. It compares two machines' clocks, and a relay with a skewed clock would win.

</option>

<option id="crdt" outcome="rejected">

Per-field CRDTs. Too much machinery for one owner and one relay, and tiramemsu statements are not CRDT values.

</option>

**Gap-free cursors.** Each side keeps one inbound cursor per peer, in the peer's transaction time. A change set must start at or before the cursor (`since ≤ cursor`), so it either overlaps what was already merged or continues from it, and a gap is refused. Overlap is safe because merge is idempotent.

- motivated_by:: [[decisions#Partial replication]]
- motivated_by:: [[constraints#Tiramemsu single writer]]

<option id="gapless" outcome="chosen">

Refuse gaps (`sync/cursor-gap`) and accept overlap. Lost change sets are re-requested from the cursor.

</option>

<option id="vector-clock" outcome="rejected">

Version vectors. One peer per owner in v1 makes them unnecessary, and the per-node-VID origin leaves room to add them later.

</option>

**The delegation is the sync gate.** Sync is allowed only while the owner's node delegation grant is valid at the side's own node time, judged with the M0 chain rules. Each side applies a revocation from the node time at which it recorded it, so the owner stops first and the relay stops once it has merged the revocation.

- motivated_by:: [[decisions#Node VID and custody]]
- motivated_by:: [[decisions#Grants as VCs]]

**Transport.** A change set is a Credenza payload of type `credenza/sync/changeset/v1` inside a TSP message, sent direct between the owner VID and the node VID. The bundle is the composite-signed `tiramemsu-signed-bundle/2`. Requests for re-sending use `credenza/sync/pull/v1 {since}`.

- motivated_by:: [[decisions#TSP only]]
- motivated_by:: [[decisions#Hybrid post-quantum crypto]]

#### Lean model

The model depends on prerequisite P14: an abstract Lean model of tiramemsu change sets (export range and filter, merge at receiver transaction time, `tm:mergedFrom`). `Credenza.Sync` uses its `Stmt`/`ChangeSet` shape, restated here as the interface the theorems use.

```lean
namespace Credenza.Sync
open Credenza.Authz

inductive Origin | owner | node                 deriving DecidableEq
inductive Part | system | nodeRecord | receipt | ownerRecord   deriving DecidableEq
inductive Op | assert (key val : String) | retract (key : String) | shred
structure Stmt where
  sid : Hash                       -- content id of (graph, op, origin, originTx); idempotence key
  graph : Hash; part : Part; op : Op
  origin : Origin; originTx : Time -- origin side's transaction time
  valid : Option Nat × Option Nat  -- valid-time interval, preserved by merge
structure Merged where stmt : Stmt; localTx : Time; bundle : Hash   -- tm:mergedFrom evidence
structure Side where
  role : Origin; me : Vid; peer : Vid; peerKey : String
  authz : State                    -- for the delegation gate (node grant id below)
  delegation : Hash
  stmts : List Merged; last : Time; cursorIn : Time
structure ChangeSet where
  sender : Vid; signer : Vid; sigOk : Bool; keyAt : String   -- key that verified, valid at signing (valid time)
  since : Time; upto : Time; bundle : Hash; stmts : List Stmt

def inRelayPartition (st : Stmt) : Bool := st.part ≠ .ownerRecord
def allowedFrom : Origin → Part → Bool
  | .owner, p => p ≠ .ownerRecord
  | .node,  p => p = .nodeRecord ∨ p = .receipt
def exportOwner (o : Side) (c : Time) : ChangeSet       -- stmts with c < localTx ≤ o.last ∧ inRelayPartition
def exportRelay (r : Side) (c : Time) : ChangeSet       -- stmts with c < localTx ≤ r.last ∧ origin = node ∧ allowedFrom .node
def gateOpen (sd : Side) (t : Time) : Bool              -- delegation chain valid at t (Authz chain rules)
inductive ImportResult | ok (sd : Side) | refused (rule : String)
def importCS (sd : Side) (cs : ChangeSet) (t : Time) : ImportResult
  -- order: delegation-revoked, unknown-peer, untrusted-signer, bundle-signature, cursor-gap,
  --        owner-custody (relay side), forbidden-part (owner side); then merge in one transaction
def merge (sd : Side) (cs : ChangeSet) (t : Time) : Side   -- add stmts whose sid is new, localTx := t
def resolve (ms : List Merged) : List (Hash × String × Option String)   -- per (graph,key): owner-origin value wins, else node
def conflicts (ms : List Merged) : List Conflict
def partition (sd : Side) : List Merged := sd.stmts.filter (inRelayPartition ·.stmt)
def contentReadable (sd : Side) (g : Hash) : Bool := ¬ ∃ m ∈ sd.stmts, m.stmt.graph = g ∧ m.stmt.op = .shred

-- Theorems (CredenzaProofs.Sync)
theorem export_excludes_owner_custody : st ∈ (exportOwner o c).stmts → st.part ≠ .ownerRecord
theorem relay_import_rejects_owner_custody : sd.role = .node → (∃ st ∈ cs.stmts, st.part = .ownerRecord) →
  PassesAuth sd cs t → importCS sd cs t = .refused "sync/owner-custody"
theorem relay_never_holds_owner_custody : sd.role = .node → NoOwnerCustody sd →
  importCS sd cs t = .ok sd' → NoOwnerCustody sd'
theorem export_exact : st ∈ (exportOwner o c).stmts ↔
  ∃ m ∈ o.stmts, m.stmt = st ∧ c < m.localTx ∧ m.localTx ≤ o.last ∧ inRelayPartition st
theorem relay_export_parts : st ∈ (exportRelay r c).stmts → st.origin = .node ∧ (st.part = .nodeRecord ∨ st.part = .receipt)
theorem owner_rejects_node_system : sd.role = .owner → (∃ st ∈ cs.stmts, ¬ allowedFrom .node st.part) →
  PassesAuth sd cs t → importCS sd cs t = .refused "sync/forbidden-part"
theorem import_requires_peer : gateOpen sd t → cs.sender ≠ sd.peer → importCS sd cs t = .refused "sync/unknown-peer"
theorem import_requires_peer_key : gateOpen sd t → cs.sender = sd.peer → (cs.signer ≠ sd.peer ∨ cs.keyAt ≠ sd.peerKey) →
  importCS sd cs t = .refused "sync/untrusted-signer"
theorem import_requires_valid_sig : importCS sd cs t = .ok sd' → cs.sigOk = true ∧ cs.signer = sd.peer
theorem cursor_monotone : importCS sd cs t = .ok sd' → sd.cursorIn ≤ sd'.cursorIn ∧ sd'.cursorIn = max sd.cursorIn cs.upto
theorem refused_import_unchanged : importCS sd cs t = .refused r → importCSState sd cs t = sd
theorem cursor_gap_refused : PassesAuthAndParts sd cs t → sd.cursorIn < cs.since → importCS sd cs t = .refused "sync/cursor-gap"
theorem merge_idempotent : merge (merge sd cs t) cs t' = merge sd cs t
theorem import_idempotent : importCS sd cs t = .ok sd' → importCS sd' cs t' = .ok sd'' →
  resolve (partition sd'') = resolve (partition sd') ∧ sd''.cursorIn = sd'.cursorIn
theorem conflict_only_node_records : WfPair o r → c ∈ conflicts (partition o) ++ conflicts (partition r) → c.part = .nodeRecord
theorem system_never_conflicts : WfPair o r → c ∈ conflicts (partition o) → c.part ≠ .system
theorem conflict_owner_wins : c ∈ conflicts ms → resolvedValue (resolve ms) c.graph c.key = c.ownerValue
theorem conflicts_have_evidence : c ∈ conflicts ms →
  ∃ a b ∈ ms, a.stmt.origin = .owner ∧ b.stmt.origin = .node ∧ c.evidence = (a.bundle, a.stmt.originTx, b.bundle, b.stmt.originTx)
theorem converge : WfPair o r → FullExchange o r o' r' → resolve (partition o') = resolve (partition r')
theorem resolve_order_independent : cs₁.Perm cs₂ → (∀ x ∈ cs₁, Imports x) →
  resolve (partition (importAll sd cs₁)) = resolve (partition (importAll sd cs₂))
theorem shred_propagates : (∃ m ∈ o.stmts, m.stmt.graph = g ∧ m.stmt.op = .shred ∧ inRelayPartition m.stmt) →
  FullExchange o r o' r' → contentReadable r' g = false
theorem shred_survives_replay : contentReadable sd g = false → importCS sd cs t = .ok sd' → contentReadable sd' g = false
theorem revoked_delegation_refuses : revokedBy sd.authz sd.delegation t → importCS sd cs t = .refused "sync/delegation-revoked"
  ∧ exportGate sd t = false
theorem sync_before_revocation_stable : t < tr → importCS (sd.revokeDelegation tr) cs t = importCS sd cs t
theorem merge_preserves_valid : m ∈ (merge sd cs t).stmts → m ∉ sd.stmts →
  ∃ st ∈ cs.stmts, st.sid = m.stmt.sid ∧ st.valid = m.stmt.valid
theorem merge_records_origin : m ∈ (merge sd cs t).stmts → m ∉ sd.stmts → m.localTx = t ∧ m.bundle = cs.bundle
end Credenza.Sync
```

`importCSState sd cs t` is `match importCS sd cs t with | .ok s => s | .refused _ => sd`. The merge is one tiramemsu transaction, so a refusal or crash leaves no partial state, and the cursor is stored inside that transaction.

#### Rust shape

- **Crate.** `cz-sync` (depends on `cz-model`, `cz-authz`, `cz-tiramemsu-contract`, `cz-crypto`). It has four modules:
  - `partition`: `Part`, and `part_of(graph) -> Part`, derived from the protocol type rule's custody and the system protocol registry.
  - `export`: `export_for_relay(&OwnerFile, since) -> SignedChangeSet` and `export_for_owner(&OwnerFile, since)`. Both are built on tiramemsu `export_changes(since, filter)`, with the filter being the relay-partition graph set.
  - `import`: `import(&mut OwnerFile, &SyncPeer, &SignedChangeSet, now) -> Result<ImportReport, SyncRefusal>`. Refusals are in the Lean order. The merge runs as one tiramemsu transaction, and the cursor is stored as a statement in that same transaction.
  - `conflicts`: `View::conflicts` evidence.
- **Mapping to the Lean model.**
  - `SyncRefusal` variants match the Lean `refused` rule ids.
  - `Stmt.sid` is the tiramemsu statement id.
  - `Merged.bundle` is the `tm:mergedFrom` bundle hash.
- **Transport.** TSP send and receive live in the M2 TSP layer. `cz-sync` takes and returns bytes plus a verified sender VID.

#### Oracle

| Kind | Input | Output compared |
|---|---|---|
| `sync-export` | `{side, since}` | exported statement ids, spanning closures reported |
| `sync-import` | `{side, changeSet, at}` | `ok` with new statements, cursor and conflicts, or `refused` with the rule id |
| `sync-trace` | `{owner, relay, steps}`, where each step is a local write, export, deliver (drop, duplicate or reorder), revoke delegation, or shred | both sides' cursors, resolved partitions, conflicts and `contentReadable` after every step |

**Generators.** Proptest strategies generate traces of 5–60 steps over 1–4 protocols mixing all four parts, with up to 3 concurrent edits per node-custody key. Delivery faults are drop, duplication and reordering. The trace ends with a full exchange, which the `converge` check uses. The Lean side runs `Credenza.Sync.run`, and a fixed corpus of 40 hand-written traces is mirrored in `lean/oracle/cases/sync/*.jsonl`. Change-set signatures are abstracted in the oracle (`sigOk`, `keyAt`). Real bundle verification is covered by the `tiramemsu-contract` and `hybrid-signatures` suites.

#### Carving

| Requirement | Carving change |
|---|---|
| Owner-custody content never reaches the relay | m3-sync |
| Owner export to the relay is exact | m3-sync |
| Relay exports only node records and receipts | m3-sync |
| Change sets travel only between owner and node VIDs over TSP | m3-sync |
| Import trusts exactly the peer's key | m3-sync |
| Sync cursors advance only on committed merge | m3-sync |
| Sync replays are idempotent | m3-sync |
| Conflicts arise only on node-custody records | m3-sync |
| Owner origin takes precedence in conflicts | m3-sync |
| Owner and relay converge | m3-sync |
| Erasure propagates through sync | m3-sync |
| Revoked node delegation stops sync | m3-sync |
| Merge preserves valid time and origin | m3-sync |

#### Open questions

- **→ m3-sync** (owner: Volodymyr Pavlyshyn). **Receipts.** Do relay receipts for `custody: owner` mail belong in the relay → owner change set, or only in the mailbox (as `mailbox` would have it)? The current spec includes them, so the owner gets one history.
- **→ m3-sync** (owner: Volodymyr Pavlyshyn). **Drift during long gaps.** Should the owner re-export from 0 (a full partition snapshot) after a delegation is re-issued to a new node VID, or only from the old cursor?
- **→ m3-sync** (owner: Volodymyr Pavlyshyn). **P14 scope.** Does lean-tiramemsu model statement ids as content hashes? `merge_idempotent` depends on it.
- **→ m3-sync** (owner: Volodymyr Pavlyshyn). **Erasure log replication.** owner-storage keeps the owner's signed erasure requests in an erasure log that restore replays ("Erasures survive restore"). m3-sync must replicate that log to the relay so a restore on a new device can replay erasures made after the backup; decide whether this extends "Erasure propagates through sync" or is a new requirement.
- **→ m3-sync** (owner: Volodymyr Pavlyshyn). **Merged statements are re-checked** (adr:0024). Add the requirement that owner-sync re-runs the compiled protocol, grant and policy checks on every merged statement before the merge commits, with its Lean theorem and oracle kind.

### agent-access

#### Decisions

**The MCP server is an agent VID speaking TSP.** `credenza-mcp` has its own VID, keys and grant, and reaches stores only over TSP, even when the store runs on the same machine. It serves MCP only on stdio.

- motivated_by:: [[decisions#Agents as delegated VIDs]] {weight: primary}
- motivated_by:: [[decisions#TSP only]] {weight: primary}

<option id="mcp-as-agent-vid" outcome="chosen">

The agent is admitted exactly like any remote party. Its actions are auditable through `admittedUnder`, and revocation works.

</option>

<option id="mcp-embeds-core" outcome="rejected">

The MCP server opens the owner file directly. That bypasses relationship gating and grants, and it needs owner keys.

</option>

<option id="mcp-http" outcome="rejected">

Streamable HTTP MCP transport. A network listener is a second store API under ADR 0020.

</option>

**Admin tools exist only with `--allow-admin`, and every call is confirmed by a human.** Confirmation runs through MCP elicitation, or out of band in the owner keystore signer when elicitation is unavailable. The human sees the action, target, scope and the hash of the exact canonical message. Owner signing happens only in the owner keystore signer.

- motivated_by:: [[decisions#Agents as delegated VIDs]] {weight: primary}

<option id="confirm-then-keystore-sign" outcome="chosen">

The MCP process never holds owner keys, and a model cannot approve its own admin call.

</option>

<option id="pre-approved-admin-session" outcome="rejected">

A time-boxed admin session. A prompt-injected agent could do anything during the window.

</option>

**Inbound content is untrusted data with provenance.** Results put third-party content in `data`, under `untrusted: true`, next to server-authored provenance. Inbound bytes never reach tool descriptions or error messages.

- motivated_by:: [[decisions#Agents as delegated VIDs]]
- motivated_by:: [[decisions#Record plus projection]]

#### Rust shape

- **`credenza-mcp`** (binary): pinned Rust MCP SDK (P13).
  - Modules: `tools` (agent tools), `admin` (feature-gated at runtime by the CLI flag only), `confirm` (elicitation and out-of-band), `signer_client` (local TSP to the owner keystore signer), `provenance`.
  - It uses `cz-tsp` as a client and holds no `cz-store` dependency (checked by the binding-dependency style check).
- **Tool schemas:** JSON Schema files under `crates/credenza-mcp/schemas/`, with `additionalProperties: false` (which rejects `confirmed`).

#### Evidence

- **MCP conformance tests with a scripted client:**
  - the tool list with and without `--allow-admin`;
  - unlisted tools;
  - refusal mapping;
  - ambiguous grants.
- **Confirmation:** a declined, timed-out and unavailable matrix, plus a hash-mismatch test in which the signer receives altered bytes.
- **Prompt injection:** a fixture corpus of malicious message bodies. The tests assert that no TSP message is sent as a result, and that the text appears only under `data`.
- **No direct store access:** a file-access trace test, socket enumeration (no listener), and an absent dependency on `cz-store`.
- **Revocation:** an end-to-end test that revokes, then checks that the next call is refused and that the subscription ends with `grant-revoked`.
- **Audit:** a query test listing records and refusal receipts by grant.

#### Carving

| Requirement | Carving change |
|---|---|
| The MCP server is an agent VID | m3-mcp |
| MCP is served on local stdio only | m3-mcp |
| Store access goes over TSP | m3-mcp |
| Agent tools are a fixed set | m3-mcp |
| Tools act under the agent's grant | m3-mcp |
| Inbound content is returned with provenance | m3-mcp |
| Inbound content is data, never instructions | m3-mcp |
| Admin tools require allow-admin | m3-mcp |
| Every admin call needs human confirmation | m3-mcp |
| Owner signing stays in the owner keystore | m3-mcp |
| Grants are requested, never self-issued | m3-mcp |
| Revoking the agent's grant cuts it off | m3-mcp |
| Agent actions are auditable | m3-mcp |

#### Open questions

- **→ m3-mcp** (owner: Volodymyr Pavlyshyn). Which component is the owner keystore signer on desktop (a menu-bar app built on the bindings, or a CLI helper)? It also needs its own local TSP relationship bootstrap.
- **→ m3-mcp** (owner: Volodymyr Pavlyshyn). Whether `named_query` should be listed only when the agent's grant covers at least one named query.
- **→ m3-mcp** (owner: Volodymyr Pavlyshyn). **Agent VID method.** adr:0014 allows "`did:peer` or a `did:webvh` sub-identity" for agents; adr:0011 and "DID methods follow the role" allow agents only `did:peer:2`, and "The MCP server is an agent VID" follows adr:0014. Pick one and amend the other ADR.

## Carving map

Authoritative assignment of every requirement to the change that implements it (task group 3). Order of the M1–M3 changes: `m1-storage-ingest` → `m1-protocols-grants-policy` → `m1-records-api` → `m2-tsp-identity` → `m2-relay-relationships` → `m2-mailbox` → `m3-sync` / `m3-named-queries` / `m3-mcp`.

| Carving change | Capability | Requirement |
|---|---|---|
| m1-storage-ingest | owner-storage | One store per owner VID |
| m1-storage-ingest | owner-storage | Store layout is versioned |
| m1-storage-ingest | owner-storage | Single writer per owner store |
| m1-storage-ingest | owner-storage | Blobs are content addressed |
| m1-storage-ingest | owner-storage | Blob content is encrypted under the record key |
| m1-storage-ingest | owner-storage | Blob before graph |
| m1-storage-ingest | owner-storage | Orphan blobs are collected on open |
| m1-storage-ingest | owner-storage | Retention expiry erases content only |
| m1-storage-ingest | owner-storage | Owner-requested erasure |
| m1-storage-ingest | owner-storage | Structure is never deleted |
| m1-storage-ingest | owner-storage | Backups are consistent units |
| m1-storage-ingest | owner-storage | Erasures survive restore |
| m1-storage-ingest | owner-storage | Same storage behaviour on native and wasm32 |
| m1-storage-ingest | record-ingest | Ingest is the only write path |
| m1-storage-ingest | record-ingest | Messages are strict and bounded |
| m1-storage-ingest | record-ingest | Data is bound by CID |
| m1-storage-ingest | record-ingest | Author signature is verified once |
| m1-storage-ingest | record-ingest | Record nodes are immutable |
| m1-storage-ingest | record-ingest | Re-ingest is idempotent |
| m1-storage-ingest | record-ingest | Issuer proofs are verified once at ingest |
| m1-storage-ingest | record-ingest | Only verified credentials are projected |
| m1-storage-ingest | record-ingest | Projection into the record's named graph |
| m1-storage-ingest | record-ingest | Valid time comes from content |
| m1-storage-ingest | record-ingest | Supersede and retract cascade to the graph |
| m1-storage-ingest | record-ingest | Admission is recorded with the record |
| m1-storage-ingest | record-ingest | Every refusal writes a receipt |
| m1-storage-ingest | record-ingest | Ingest is atomic |
| m1-storage-ingest | record-ingest | Data matches its declared type |
| m1-storage-ingest | record-ingest | Owners seed author DID documents |
| m1-storage-ingest | identity-resolution | did:webvh logs are verified in full |
| m1-storage-ingest | identity-resolution | Pre-rotation is enforced |
| m1-storage-ingest | identity-resolution | Resolved documents are stored with valid time |
| m1-storage-ingest | identity-resolution | Logs never shrink or fork |
| m1-storage-ingest | identity-resolution | Owner DIDs use the composite log extension |
| m1-protocols-grants-policy | protocol-definitions | Protocol identity is URI plus hash |
| m1-protocols-grants-policy | protocol-definitions | Protocols are owner-signed records |
| m1-protocols-grants-policy | protocol-definitions | Protocol documents are validated at install |
| m1-protocols-grants-policy | protocol-definitions | Structure and actions follow DWN semantics |
| m1-protocols-grants-policy | protocol-definitions | Compilation to the Lean protocol model |
| m1-protocols-grants-policy | protocol-definitions | Custody is declared per type |
| m1-protocols-grants-policy | protocol-definitions | Retention is declared per type |
| m1-protocols-grants-policy | protocol-definitions | Open inboxes still need a relationship |
| m1-protocols-grants-policy | protocol-definitions | Request and response pairs |
| m1-protocols-grants-policy | protocol-definitions | Shapes use a closed SHACL subset |
| m1-protocols-grants-policy | protocol-definitions | Named predicates are bounded queries |
| m1-protocols-grants-policy | protocol-definitions | New versions apply to new messages only |
| m1-protocols-grants-policy | protocol-definitions | System protocols are built in |
| m1-protocols-grants-policy | grant-lifecycle | Grants are CredenzaGrant credentials |
| m1-protocols-grants-policy | grant-lifecycle | Grants are stored under credenza:grants |
| m1-protocols-grants-policy | grant-lifecycle | Grant ingest yields the model grant |
| m1-protocols-grants-policy | grant-lifecycle | Attenuation is checked when a grant is written |
| m1-protocols-grants-policy | grant-lifecycle | Messages reference grants by hash |
| m1-protocols-grants-policy | grant-lifecycle | First contact presents the chain inline |
| m1-protocols-grants-policy | grant-lifecycle | Revocation is a recorded retraction |
| m1-protocols-grants-policy | grant-lifecycle | Writes under a revoked grant are kept and flagged |
| m1-protocols-grants-policy | grant-lifecycle | Revocation removes read access immediately |
| m1-protocols-grants-policy | grant-lifecycle | Node delegation is a grant |
| m1-protocols-grants-policy | grant-lifecycle | Relay grants are issued by authors |
| m1-protocols-grants-policy | grant-lifecycle | Grant requests need owner approval |
| m1-protocols-grants-policy | grant-lifecycle | Grant use is traceable |
| m1-protocols-grants-policy | grant-lifecycle | Relay grants are admitted as evidence |
| m1-protocols-grants-policy | grant-lifecycle | Unresolvable issuers are refused |
| m1-protocols-grants-policy | policy-records | Policy is an owner-signed record |
| m1-protocols-grants-policy | policy-records | Policy versions supersede and are judged at node time |
| m1-protocols-grants-policy | policy-records | Policy compiles to the model policy |
| m1-protocols-grants-policy | policy-records | Envelope rules must be envelope-observable |
| m1-protocols-grants-policy | policy-records | Policy has no allow rules |
| m1-protocols-grants-policy | policy-records | Named predicates are computed by the core |
| m1-protocols-grants-policy | policy-records | Admission rules see the verified payload |
| m1-protocols-grants-policy | policy-records | Every refusal is recorded |
| m1-protocols-grants-policy | policy-records | Post-admission effects never refuse |
| m1-protocols-grants-policy | policy-records | Retention overrides only shorten |
| m1-protocols-grants-policy | policy-records | Absent policy is the empty policy |
| m1-protocols-grants-policy | policy-records | Policy sets relationship and delegation settings |
| m1-records-api | record-queries | Query results are visible to the caller |
| m1-records-api | record-queries | Every visible match is returned |
| m1-records-api | record-queries | Owner queries see every present record |
| m1-records-api | record-queries | Read hides existence |
| m1-records-api | record-queries | Responses depend only on the grantee view |
| m1-records-api | record-queries | Pagination is stable under appends |
| m1-records-api | record-queries | Valid time selects with asOf |
| m1-records-api | record-queries | Transaction-time travel never revives access |
| m1-records-api | record-queries | Grant start clips query results |
| m1-records-api | record-queries | Revocation ends query access |
| m1-records-api | record-queries | Subscriptions deliver exactly the visible admissions |
| m1-records-api | record-queries | Invalid requests are rejected before evaluation |
| m2-tsp-identity | identity-resolution | DID methods follow the role |
| m2-tsp-identity | identity-resolution | Resolution is the only HTTPS exchange |
| m2-tsp-identity | identity-resolution | Messages verify against the key valid at receipt |
| m2-tsp-identity | identity-resolution | Credential proofs verify against the key valid at creation |
| m2-tsp-identity | identity-resolution | Verification methods are hybrid |
| m2-tsp-identity | identity-resolution | Routes are published in the owner document |
| m2-tsp-identity | identity-resolution | Resolution results expire by node time |
| m2-tsp-identity | identity-resolution | Resolution failures are typed and bounded |
| m2-tsp-identity | identity-resolution | Pairwise identifiers come from the handshake |
| m2-tsp-identity | tsp-messaging | TSP is the only party-to-party protocol |
| m2-tsp-identity | tsp-messaging | Only two exceptions use other transports |
| m2-tsp-identity | tsp-messaging | Push wake tokens carry no content |
| m2-tsp-identity | tsp-messaging | Payload is a canonical Credenza message |
| m2-tsp-identity | tsp-messaging | Messages carry a detached composite author signature |
| m2-tsp-identity | tsp-messaging | Payload data is referenced by CID |
| m2-tsp-identity | tsp-messaging | Large data travels in CID-addressed chunks |
| m2-tsp-identity | tsp-messaging | Sealing follows custody |
| m2-tsp-identity | tsp-messaging | sealedTo comes from the envelope |
| m2-tsp-identity | tsp-messaging | Owner-custody messages travel nested through the relay |
| m2-tsp-identity | tsp-messaging | Routes come from the owner's DID document |
| m2-tsp-identity | tsp-messaging | Browser carriers resume from a stored cursor |
| m2-tsp-identity | tsp-messaging | Envelopes are bounded |
| m2-tsp-identity | tsp-messaging | Replays are idempotent |
| m2-tsp-identity | tsp-messaging | Stage-one policy sees only envelope fields |
| m2-relay-relationships | policy-records | Rate limits use node-time windows |
| m2-relay-relationships | policy-records | Size, quota and block list at the envelope |
| m2-relay-relationships | relay-host | One core instance per owner file |
| m2-relay-relationships | relay-host | The system file holds only routing, quotas and registry |
| m2-relay-relationships | relay-host | Owners onboard over TSP with a node delegation |
| m2-relay-relationships | relay-host | Node-custody processing is bounded by the delegation grant |
| m2-relay-relationships | relay-host | Owner files open on demand |
| m2-relay-relationships | relay-host | Quotas are enforced at the envelope stage |
| m2-relay-relationships | relay-host | Custody routing implements route |
| m2-relay-relationships | relay-host | The relay never holds owner keys |
| m2-relay-relationships | relay-host | Tenants are isolated |
| m2-relay-relationships | relay-host | System protocols are owner-authored only |
| m2-relay-relationships | relay-host | Per-owner backups are consistent |
| m2-relay-relationships | relay-host | Crash recovery keeps write order |
| m2-relay-relationships | relay-host | Owners can export and leave |
| m2-relay-relationships | relay-host | Node acceptance forms a node-VID relationship |
| m2-relay-relationships | relay-host | Refused messages count toward the message quota |
| m2-relay-relationships | relay-host | Offboarded owners leave only a tombstone |
| m2-relay-relationships | relationships | Relationship state is a closed machine per peer |
| m2-relay-relationships | relationships | Control messages must be authenticated |
| m2-relay-relationships | relationships | An event moves only its own peer |
| m2-relay-relationships | relationships | Outbound requests complete only on the peer's accept |
| m2-relay-relationships | relationships | Inbound requests follow the acceptance mode |
| m2-relay-relationships | relationships | VP-gated acceptance requires a verified presentation |
| m2-relay-relationships | relationships | Pending requests are approved or declined |
| m2-relay-relationships | relationships | Cancel ends a relationship immediately |
| m2-relay-relationships | relationships | Declined peers wait out a cooldown |
| m2-relay-relationships | relationships | Blocked VIDs never reach accepted |
| m2-relay-relationships | relationships | Duplicate control messages are idempotent |
| m2-relay-relationships | relationships | Nested relationships require an accepted outer relationship |
| m2-relay-relationships | relationships | Accepted peers are exactly the admission relationships |
| m2-relay-relationships | relationships | Every relationship event is recorded at node time |
| m2-mailbox | mailbox | The mailbox sequence is the transaction number |
| m2-mailbox | mailbox | Every accepted arrival has exactly one entry |
| m2-mailbox | mailbox | Duplicate arrivals are idempotent |
| m2-mailbox | mailbox | Order is FIFO per sender only |
| m2-mailbox | mailbox | Pull returns visible entries after the cursor |
| m2-mailbox | mailbox | Paging from the last sequence loses nothing |
| m2-mailbox | mailbox | Ack keeps the receipt and applies retention |
| m2-mailbox | mailbox | Ack up to a cursor covers only what the acker may ack |
| m2-mailbox | mailbox | Leases are exclusive and expire at node time |
| m2-mailbox | mailbox | Requests time out at their deadline |
| m2-mailbox | mailbox | Late and unmatched replies are refused |
| m2-mailbox | mailbox | Refused arrivals get a receipt but no entry |
| m2-mailbox | mailbox | Subscriptions end when their grant is revoked |
| m2-mailbox | mailbox | Owner-custody entries stay opaque on the relay |
| m2-mailbox | mailbox | Leases end when their grant is revoked |
| m2-mailbox | mailbox | Unfetched owner-custody payloads expire on the relay |
| m3-sync | owner-sync | Owner-custody content never reaches the relay |
| m3-sync | owner-sync | Owner export to the relay is exact |
| m3-sync | owner-sync | Relay exports only node records and receipts |
| m3-sync | owner-sync | Change sets travel only between owner and node VIDs over TSP |
| m3-sync | owner-sync | Import trusts exactly the peer's key |
| m3-sync | owner-sync | Sync cursors advance only on committed merge |
| m3-sync | owner-sync | Sync replays are idempotent |
| m3-sync | owner-sync | Conflicts arise only on node-custody records |
| m3-sync | owner-sync | Owner origin takes precedence in conflicts |
| m3-sync | owner-sync | Owner and relay converge |
| m3-sync | owner-sync | Erasure propagates through sync |
| m3-sync | owner-sync | Revoked node delegation stops sync |
| m3-sync | owner-sync | Merge preserves valid time and origin |
| m3-named-queries | protocol-definitions | Named queries are declared with budgets |
| m3-named-queries | record-queries | Named queries require approval and the query action |
| m3-named-queries | record-queries | Named queries see only the grantee view |
| m3-named-queries | record-queries | Query budgets are deterministic |
| m3-mcp | agent-access | The MCP server is an agent VID |
| m3-mcp | agent-access | MCP is served on local stdio only |
| m3-mcp | agent-access | Store access goes over TSP |
| m3-mcp | agent-access | Agent tools are a fixed set |
| m3-mcp | agent-access | Tools act under the agent's grant |
| m3-mcp | agent-access | Inbound content is returned with provenance |
| m3-mcp | agent-access | Inbound content is data, never instructions |
| m3-mcp | agent-access | Admin tools require allow-admin |
| m3-mcp | agent-access | Every admin call needs human confirmation |
| m3-mcp | agent-access | Owner signing stays in the owner keystore |
| m3-mcp | agent-access | Grants are requested, never self-issued |
| m3-mcp | agent-access | Revoking the agent's grant cuts it off |
| m3-mcp | agent-access | Agent actions are auditable |

## New terms

Glossary additions (task 4.2), each `defines::` its ADR:
- **Relationship state** — the per-peer state (`none`, `requested`, `pending`, `accepted`, `declined`, `cancelled`) of `Credenza.Relationship`; adr:0009.
- **Acceptance mode** — how a pending inbound relationship is decided: `auto`, `vp-gated` or `owner-approved`; adr:0009.
- **Mailbox entry** — the receipt of one accepted arrival at one mailbox sequence number; adr:0012.
- **Named query** — a parameterized query declared in a protocol, reviewed by the owner, with a fixed budget; adr:0008.
- **Query budget** — the row, step and memory limits a query runs under; exceeding it is a deterministic `BudgetExceeded`; adr:0008.
- **Relay partition** — what the relay holds: system protocols, `custody: node` record graphs and receipts; adr:0010.
- **Wake token** — the opaque, content-free push payload that tells a device to pull over TSP; adr:0020.
- **System file** — the relay's own store of routing table, quotas and owner registry, holding no owner content; adr:0002.

## Risks / Trade-offs

- **Spec drift before carving.** Requirements written now may be wrong by M3. → Carving moves them unchanged *or* changes them in the carving change's delta with a reason; `scripts/carve-check` makes a silent rename impossible.
- **Lean scope grows** from one model to five. → Each model is a separate verified module over the shared `Credenza.Authz` vocabulary; `owner-sync` waits on P14 rather than modelling tiramemsu here.
- **External drafts** (TSP, did:webvh, ML-DSA cryptosuite, MCP) move. → Prerequisites P10–P14 pin versions before the carving change that needs them; a draft change is a new carving-change delta, not an edit here.
- **Size.** 182 requirements is a lot to review at once. → Review per capability (task 1.1); carving changes are reviewed again in full.

## Migration Plan

None: spec-only, greenfield.

## Open Questions

Each open question lives in its capability's `#### Open questions` list, tagged with the carving change that must settle it before carving its requirements and with its owner (Volodymyr Pavlyshyn for all of them). This index groups them by that change; the capability lists are authoritative. The one question M0 answered (X-Wing in `tsp_sdk`) is now a tsp-messaging decision, and the three `m1-storage-ingest` questions (erasure versus backups, M1 DID documents, size limits) were settled on 2026-12-22 as owner-storage and record-ingest decisions; carving brought owner DID creation into M1, so the composite root-key question was settled the same day by accepting adr:0023. The eight `m1-protocols-grants-policy` questions were settled on 2026-12-22 as protocol-definitions, grant-lifecycle and policy-records decisions, one of them by adr:0024, and the three `m1-records-api` questions as record-queries decisions. The six `m2-tsp-identity` questions were settled the same day; grants moved to the credential clock, so adr:0011 needs no amendment. The five `m2-relay-relationships` questions were settled on 2026-12-23; the keyed offboarding tombstone is recorded as a known conflict with the right to erasure. The eight `m2-mailbox` questions were settled on 2026-12-27: pull takes a protocol and sender filter after `mayPull`, leases end when their grant is revoked, subscriptions use `read`, timeouts stay in the owner's mailbox, the first permitted ack counts, and the relay expires unfetched owner-custody payloads after `unfetchedTtl` (two new requirements).

**m3-sync** (7)
- owner-storage: Whether erasure of `custody: owner` content must also propagate to the relay's receipts.
- policy-records: Whether stage-1 receipts for refused `custody: owner` traffic live only in the relay system file or are also synced to the owner file (depends on owner-sync).
- owner-sync: **Receipts.** Do relay receipts for `custody: owner` mail belong in the relay → owner change set, or only in the mailbox (as `mailbox` would have it)?
- owner-sync: **Drift during long gaps.** Should the owner re-export from 0 (a full partition snapshot) after a delegation is re-issued to a new node VID, or only from the old cursor?
- owner-sync: **P14 scope.** Does lean-tiramemsu model statement ids as content hashes? `merge_idempotent` depends on it.
- owner-sync: **Erasure log replication.** Replicate the owner's erasure log to the relay so restores on a new device replay later erasures.
- owner-sync: **Merged statements are re-checked** (adr:0024).

**m3-named-queries** (1)
- protocol-definitions: The exact template language for named queries: a SPARQL basic-graph-pattern subset or a JSON pattern language.

**m3-mcp** (3)
- agent-access: Which component is the owner keystore signer on desktop (a menu-bar app built on the bindings, or a CLI helper)?
- agent-access: Whether `named_query` should be listed only when the agent's grant covers at least one named query.
- agent-access: **Agent VID method.** adr:0014 allows "`did:peer` or a `did:webvh` sub-identity" for agents; adr:0011 and "DID methods follow the role" allow agents only `did:peer:2`, and "The MCP server is an agent VID" follows adr:0014. Pick one and amend the other ADR.
