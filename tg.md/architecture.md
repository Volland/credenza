---
type: Concept
openspec: [build-toolchain, proof-policy, authorization-model, differential-oracle, hybrid-signatures, pinned-jsonld, language-bindings, owner-storage, record-ingest, identity-resolution, protocol-definitions, grant-lifecycle, policy-records, record-queries, tsp-messaging, relationships, relay-host, mailbox, tiramemsu-contract]
---
# Architecture

How the repository is built and checked. One section per capability; each says where it lives and which decisions it realizes.

## Build toolchain

A Rust workspace (`crates/`, Rust 1.91.1, edition 2024) and a Lean project (`lean/`, v4.34.0 with pinned Mathlib), gated by one script, `scripts/ci.sh`.

- cites:: [[decisions-m0#Repository layout]] {intent: usesMethodIn}
- cites:: [[decisions-m0#Lint and safety baseline]] {intent: usesMethodIn}
- cites:: [[decisions-m0#Supply chain and pins]] {intent: usesMethodIn}
- cites:: [[decisions-m0#Parser-fuzzing registry]] {intent: usesMethodIn}
- cites:: [[decisions#Rust engineering baseline]] {intent: citesAsAuthority}

The gates, in the order `scripts/ci.sh` runs them: `scripts/pin-check` (lockfile, lint inheritance, `forbid(unsafe_code)` outside `generated-unsafe` crates, exact Lake revisions, advisory-ignore expiries) with its seeded self-test; `cargo fmt`; clippy with `-D warnings`; `cargo test`; `cargo deny`; `scripts/parser-coverage` against `fuzz/parsers.toml`; `scripts/feature-check` against `scripts/feature-denylist.txt`; the wasm32 build and tests of the four core crates; `lake build`; `policy-check` and its self-test; `scripts/spec-lean-consistency` over every open change (critical-path requirements name theorems and oracle kinds their design declares, and every cross-cutting invariant names requirements that exist; a capability carved out whole is checked in its carving change, and left to `policy-check` once that change archives it to `openspec/specs`) with its seeded fixtures; `scripts/carve-check --all` (each product-spec requirement moves to its carving change unchanged and exactly once, against `carving-baseline.json`) and its self-test; the differential oracle (100,000 generated cases) and its seeded-bug self-test. The CI workflow runs the same script on macOS arm64 and Linux x86_64; the nightly workflow fuzzes every registered parser and runs the oracle at 10,000,000 cases.

## Proof policy

`lean/tools/Policy` (`lake exe policy-check`) decides when a Lean proof counts: no `sorry`, no project axioms, only `propext`, `Classical.choice` and `Quot.sound`, total verified modules, and a theorem index tied to the specs.

- cites:: [[decisions-m0#Proof policy]] {intent: usesMethodIn}
- cites:: [[decisions#Lean-guided specification]] {intent: citesAsAuthority}

A requirement is proven exactly when it has a `Machine-checked` scenario and `lean/policy/theorem-index.toml` maps it to theorems of `CredenzaProofs` that pass the axiom rule and mention a constant of a verified module (`index-mentions-model`). The index is strict for `openspec/specs`, report-only for open changes, and strict for one change with `--change <name> --strict` before it is archived. The rules and their fixtures are listed in `lean/tools/Policy/README.md`.

## Authorization model

`lean/src/Credenza/Authz` defines `decide`, `route` and `visible` as total functions; `lean/CredenzaProofs/Authz` proves each requirement about them; `crates/cz-authz` is their Rust refinement.

- cites:: [[decisions-authz#Lean authorization model]] {intent: usesMethodIn}
- cites:: [[decisions-authz#Node time and timestamped revocation]] {intent: usesMethodIn}
- cites:: [[decisions-authz#Relay routing on the envelope]] {intent: usesMethodIn}
- cites:: [[decisions#Receipts and blobs]] {intent: usesMethodIn}
- cites:: [[decisions-storage#Erasure log of signed requests, replayed on restore]] {intent: usesMethodIn}
- cites:: [[decisions-authz#Rust refinement of the model]] {intent: usesMethodIn}
- cites:: [[decisions#Lean-guided specification]] {intent: citesAsAuthority}
- cites:: [[decisions#Relay grants]] {intent: citesAsAuthority}
- cites:: [[decisions#Node VID and custody]] {intent: citesAsAuthority}

The model trusts the inputs the node supplies (node time, `sealedTo`, `sender`, `authorSigOk`, `proofOk`, facts); `lean/README.md` lists them. The 18 requirements of `openspec:authorization-model` are indexed in `lean/policy/theorem-index.toml`. Each hand-written scenario is a `#guard` in `lean/CredenzaTests/Authz` and a Rust test in `crates/cz-authz/tests/scenarios.rs`, both on the case recorded in `lean/oracle/cases/authorization-model.jsonl`.

## Differential oracle

`crates/cz-oracle` runs every case through `cz-authz` and through the Lean runner `lake exe cz-oracle` (`lean/tools/Oracle`), and fails on any difference of their JCS results.

- cites:: [[decisions-authz#Differential oracle]] {intent: usesMethodIn}
- cites:: [[decisions#Lean-guided specification]] {intent: citesAsAuthority}

Case kinds and their coverage buckets are registered in `lean/oracle/kinds.toml` and described by `lean/oracle/schema.json`. A run covers the recorded corpus (`lean/oracle/cases`, one case per scenario, and `cases/regressions`), `ORACLE_CASES` generated cases with every bucket non-empty, one focused suite per Differential scenario and the metamorphic suites (restrict-only, revocation, custody, envelope observability). A disagreement is shrunk and written to `cases/regressions/<hash>.jsonl`; accepted differences live in `lean/oracle/deviations.toml` and fail the run once expired.

The `decide` and `route` corpus also runs through real TSP envelopes (`crates/cz-oracle/tests/tsp.rs`): `sender`, `sealedTo` and `authorSigOk` come from `cz-tsp` sealing, receiving and author-signature verification, and the rebuilt cases must agree.

Tests that need the Lean runner carry `lean_oracle` in their name. The plain `cargo test` gate of `scripts/ci.sh` runs before `lake build` and skips them, and the oracle gate runs them after it. This covers the compiled-policy, grant, query and core checks, and the relay router's `route` differential.

## Hybrid signatures

`crates/cz-crypto` signs with composite Ed25519 plus ML-DSA-65, seals with X-Wing and canonicalizes with JCS; `lean/src/Credenza/Crypto` decides acceptance and `lean/CredenzaProofs/Crypto` proves it.

- cites:: [[decisions-crypto#Lean acceptance model]] {intent: usesMethodIn}
- cites:: [[decisions-crypto#Composite signature encoding]] {intent: usesMethodIn}
- cites:: [[decisions-crypto#X-Wing seal]] {intent: usesMethodIn}
- cites:: [[decisions-crypto#Pinned JCS crate]] {intent: usesMethodIn}
- cites:: [[decisions#Hybrid post-quantum crypto]] {intent: citesAsAuthority}

The library takes randomness from its caller and never serializes a private key. Known-answer vectors (NIST ACVP, X-Wing draft-06, RFC 8032, RFC 8785, RFC 10073) and Credenza's frozen composite vectors live in `crates/cz-crypto/tests/vectors` with their sources and run natively and on wasm32. The oracle's `accept` kind compares `cz-crypto::accept` with the Lean functions over `lean/oracle/cases/hybrid-signatures.jsonl` and generated cases.

Its four parsers are fuzzed (`fuzz/fuzz_targets/{composite_sig,composite_key,jcs,seal_public_key}.rs`): none may panic, accepted keys and signatures re-encode to their input, and JCS output canonicalizes to itself.

- cites:: [[decisions-m0#Parser-fuzzing registry]] {intent: usesMethodIn}

## Pinned JSON-LD

`crates/cz-jsonld` expands JSON-LD with pinned contexts only and canonicalizes the dataset with RDFC-1.0, bounded throughout and identical on native and wasm32.

- cites:: [[decisions#Record plus projection]] {intent: usesMethodIn}
- cites:: [[decisions-jsonld#Pin manifest separate from the context store]] {intent: usesMethodIn}
- cites:: [[decisions-jsonld#JSON-LD limits]] {intent: usesMethodIn}
- cites:: [[decisions-jsonld#JSON-LD and RDFC crates]] {intent: usesMethodIn}
- cites:: [[decisions-jsonld#Patched json-ld dependencies]] {intent: usesMethodIn}

`expand` parses under `Limits`, refuses the `#t0131` construct, and runs `json-ld`'s expansion with a loader that serves only contexts whose bytes match the `PinManifest`; `to_dataset` labels blank nodes in document order; `canonicalize` runs `rdf-canon` with the HNDQ bound and SHA-256 or SHA-384. Conformance runs against the W3C suites pinned as submodules in `crates/cz-jsonld/tests/suites` (`PINS`, checked by `scripts/ci.sh`): 378 expansion tests, 86 RDFC-1.0 tests and the `eddsa-rdfc-2022` example of the EdDSA Cryptosuites Recommendation. A frozen corpus of 556 documents (`tests/vectors/corpus.json`) gives the same canonical N-Quads or error natively and on wasm32. The pinning and limit tests also run with networking denied.

Its two parsers are fuzzed (`fuzz/fuzz_targets/jsonld_{parse_document,decode_context}.rs`).

- cites:: [[decisions-m0#Parser-fuzzing registry]] {intent: usesMethodIn}

## Language bindings

`crates/credenza` is the one facade over the core; `crates/credenza-ffi` (UniFFI) and `crates/credenza-node` (napi-rs) expose it to Swift, Kotlin, Python and Node, with no network API.

- cites:: [[adr:0020]] {intent: citesAsSourceDocument}
- cites:: [[adr:0021]] {intent: citesAsSourceDocument}
- cites:: [[constraints#Mobile platforms]] {intent: citesAsAuthority}
- cites:: [[decisions-bindings#One facade for every binding]] {intent: usesMethodIn}
- cites:: [[decisions-bindings#Generated bindings from two generators]] {intent: usesMethodIn}
- cites:: [[decisions-bindings#Binding properties checked mechanically]] {intent: usesMethodIn}
- cites:: [[decisions-bindings#Conformance through every binding]] {intent: usesMethodIn}
- cites:: [[decisions-bindings#Panics become InternalError]] {intent: usesMethodIn}

Artifacts: a Python wheel (maturin, `py3-none`), a Node addon (`bindings/node`), a Swift package over `Credenza.xcframework` (`scripts/build-xcframework`) and an Android AAR (`bindings/kotlin`, cargo-ndk). The generated sources live in `bindings/*/generated/` and `bindings/node/index.{js,d.ts}`, checked by `scripts/regen-check`. `scripts/ci.sh --bindings` runs the API-manifest, secret-surface, dependency and conformance checks (`ran=570 mismatches=0` in each language) and the smoke tests; `.github/workflows/bindings.yml` runs it on macOS arm64 and Linux x86_64, builds the wheels (macOS arm64, manylinux_2_28 x86_64 and aarch64) and Node prebuilds with `scripts/build-artifacts` and smoke-tests each on a clean runner with `scripts/artifact-smoke` (see [[decisions-bindings#Linux artifacts built for glibc 2.28]]); the nightly workflow runs the Android emulator smoke test. `bindings/README.md` is the user guide. Since `m2-mailbox` the facade exposes `Store.mailbox_pull`, `mailbox_ack`, `mailbox_claim`, `mailbox_release` and `mailbox_subscribe` in every language (JSON in the mailbox encoding; a refusal is a result). Since `m1-storage-ingest` the facade also exposes owner stores: `Store.open`, `ingest` and `import_did`, with refusals returned as results and compiled inputs passed as a JSON `Inputs` document until `m1-protocols-grants-policy`.

Since `m2-tsp-identity` the facade also carries TSP: `TspParty`, `OwnerDid.onboard`, `Resolver`, `seal_to_owner`, `chunk_data`, `Store.receive` and `Store.expire_uploads`, with the host's DID fetch lent per call (see [[decisions-bindings#TSP through the facade with a lent host fetch]]).

Since `m2-relay-relationships` it also builds the relay's onboarding and offboarding payloads (`OwnerDid.onboard_payload`, `OwnerDid.offboard_payload`) and steps the owner's relationship book on a `Store`: `relationship_request`, `relationship_receive`, `relationship_approve`, `relationship_decline`, `relationship_cancel`, `relationship_block` and `relationship_state`. Each step returns a `RelationshipResult` with the TSP message to send (see [[decisions-relay#The facade steps the owner's book and returns the TSP message to send]]).


## Owner storage

`crates/cz-store` keeps one tiramemsu file and one encrypted blob directory per owner VID, behind `StoreHost` and `BlobStore` traits; `cz-store-native` and `cz-store-opfs` are the hosts.

- cites:: [[adr:0004]] {intent: citesAsSourceDocument}
- cites:: [[constraints#Right to erasure]] {intent: citesAsAuthority}
- cites:: [[constraints#Tiramemsu never forgets]] {intent: citesAsAuthority}
- cites:: [[decisions-storage#Store naming by VID hash]] {intent: usesMethodIn}
- cites:: [[decisions-storage#Blobs encrypted under the record's content key]] {intent: usesMethodIn}
- cites:: [[decisions-storage#Write order: blob first, orphan collection on open]] {intent: usesMethodIn}
- cites:: [[decisions-storage#Erasure and expiry are key shredding plus blob deletion]] {intent: usesMethodIn}
- cites:: [[decisions-storage#Erasure log of signed requests, replayed on restore]] {intent: usesMethodIn}
- cites:: [[decisions-storage#Host traits for native and wasm32]] {intent: usesMethodIn}
- cites:: [[decisions-storage#Pin tiramemsu for M1 before the contract lands]] {intent: usesMethodIn}

A store is opened by one writer at a time (`flock` natively). Blobs are named by the CIDv1 of their plaintext and sealed with ChaCha20-Poly1305 under a per-record content key held as a `sys:sensitive` literal, so `erase_subject` on the record makes the bytes unreadable everywhere, backups included. The erasure log sits outside backups and is re-applied by restore. Crash safety is tested with failpoints at every write step.

Since `m2-relay-relationships`, `OwnerStore` also passes through tiramemsu's P11 volatile leases: `claim_lease`, `release_lease` and `live_leases` on `(subject, key)`. A lease is not a statement and has no history, but each claim or release commits a transaction with an empty `tx` row. The relay's subscriptions are its first user (see [[decisions-relay#Subscriptions hold leases in the owner file]]).

## Record ingest

`crates/cz-ingest` is the only way a record enters an owner store: one pipeline with a fixed step order, ending in one tiramemsu transaction per message or one refusal receipt.

- cites:: [[adr:0024]] {intent: citesAsSourceDocument}
- cites:: [[decisions#Single enforcement path]] {intent: usesMethodIn}
- cites:: [[decisions-storage#One pipeline with a fixed step order]] {intent: usesMethodIn}
- cites:: [[decisions-storage#Record id = CID of the signed message]] {intent: usesMethodIn}
- cites:: [[decisions-storage#Author key resolved at node time]] {intent: usesMethodIn}
- cites:: [[decisions-storage#Size limits]] {intent: usesMethodIn}
- cites:: [[decisions-storage#Unverified credentials only when opted in]] {intent: usesMethodIn}
- cites:: [[decisions-storage#Graph name urn:cz:record:<cid>]] {intent: usesMethodIn}
- cites:: [[decisions-storage#Compiled protocol, grant and policy inputs until M1's second change]] {intent: usesMethodIn}
- cites:: [[decisions-storage#Local entry in M1, same signed form as TSP]] {intent: usesMethodIn}

Steps run decode, data binding, format and context checks, author signature, authorization through `cz-authz` (`decide`, `route`, the witness), then the write. Every refusal names its stage and rule and leaves a receipt; re-delivery of an admitted message is `Existing`. The M0 decide, route and accept corpora replay through `ingest` against the Lean oracle.

## Identity resolution

`crates/cz-identity` verifies did:webvh 1.0 logs and the adr:0023 composite extension with no I/O; resolved versions are stored in the owner's store with valid time.

- cites:: [[adr:0023]] {intent: citesAsSourceDocument}
- cites:: [[decisions#Composite did:webvh extension]] {intent: usesMethodIn}
- cites:: [[decisions-storage#did:webvh verification in-repo (cz-identity)]] {intent: usesMethodIn}
- cites:: [[decisions-storage#Owner-seeded DID documents in M1]] {intent: usesMethodIn}
- cites:: [[decisions-storage#Resolved versions are records with valid time]] {intent: usesMethodIn}
- cites:: [[decisions-storage#Logs only grow]] {intent: usesMethodIn}

`WebvhLog::verify` checks the SCID, the entry-hash chain, entry and witness proofs, `versionTime` order and pre-rotation; `check_extends` refuses a rewritten or shortened log as `LogForked`; `key_at` gives the assertion key valid at a time. It passes all 106 logs of the vendored `didwebvh-test-suite`, and the `webvh_log` fuzz target covers the parser.

In M2, `cz-identity` enforces per-role DID methods (`check_role`), requires hybrid verification methods (`NoHybridKeys`), publishes the owner's `CredenzaTSPRoute` and creates `did:peer:2` pairwise identifiers. `crates/cz-resolve` is the only HTTP client: GET only over validated TLS, bounded in size and time, with a node-time cache. Messages are verified with the key valid at receipt, credentials and grants with the key valid at proof `created`.

- cites:: [[decisions-tsp#Per-role DID methods, enforced]] {intent: usesMethodIn}
- cites:: [[decisions-tsp#HTTPS resolution is the single network exception]] {intent: usesMethodIn}
- cites:: [[decisions-tsp#Two verification clocks: receipt time for messages, proof creation time for credentials]] {intent: usesMethodIn}
- cites:: [[decisions-tsp#Route entries use a Credenza-defined service type]] {intent: usesMethodIn}

## Protocol definitions

`crates/cz-protocol` turns an owner-signed protocol document into the M0 `Protocol` actions, custody, retention, shapes and named predicates that ingest enforces; its identity is the hash of the document's JCS.

- cites:: [[decisions-protocols#Identity = URI + hash of JCS(document − proof)]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#Layers, each compiled separately]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#Custody defaults to owner]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#Versions retire forward]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#System protocols are built in]] {intent: usesMethodIn}
- cites:: [[decisions-authz#Relay routing on the envelope]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#Ingest is the single enforcement path (adr:0024)]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#Install is an owner-signed record]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#Custody downgrade needs an owner override]] {intent: usesMethodIn}
- cites:: [[decisions-named-queries#Install checks a protocol's named queries]] {intent: usesMethodIn}
- cites:: [[decisions-named-queries#Approval is an owner-only record of credenza:protocols]] {intent: usesMethodIn}

Install is an ordinary ingest of a `credenza:protocols` record. Shapes are a closed SHACL subset evaluated with a step budget and checked against the vendored W3C cases; named predicates are typed, non-recursive and bounded. System protocols are compiled into the release with fixed hashes; `credenza:protocols` also holds the owner's `queryApproval` records. A document may declare named `queries`, which install checks. Generated protocol documents compile to `decide` cases on which Rust and the Lean oracle agree.

## Grant lifecycle

`crates/cz-grants` keeps grant credentials as the source of truth and derives exactly one M0 `Grant` from each, checks attenuation at write and decision time, and revokes whole subtrees.

- cites:: [[adr:0011]] {intent: citesAsSourceDocument}
- cites:: [[decisions-protocols#The grant credential is the source; the model Grant is derived]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#Attenuation is checked twice: at write time and at decision time]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#Inline chain presentation by VP, cached as records]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#Revocation writes (id, tr) for the whole subtree in one transaction]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#Relay grants arrive as holder-signed evidence]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#Unresolvable issuers are refused, not held]] {intent: usesMethodIn}

Grants, revocations and grant requests are records under `credenza:grants`, written through ingest; cz-grants decides through hooks and ingest writes. Revocation records `(id, tr)` and `revokedBy` for every descendant in one transaction and flags, never retracts, what was admitted under a revoked grant. Node delegation and relay grants are ordinary grants with fixed shapes.

## Policy records

`crates/cz-policy` compiles the owner's JSON-LD policy into the M0 `Policy` (deny-only, closed predicate catalogue), and `crates/cz-core` computes facts before `decide` and runs post-admission effects.

- cites:: [[decisions-protocols#One compiler, deny-only language, closed predicate catalogue]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#Facts are computed before decide and passed in State.facts]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#Policy version in force is the one current at m.at]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#Policy documents are JSON-LD]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#Relationship and delegation settings default closed]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#No new oracle kind for Policy.wf]] {intent: usesMethodIn}

The policy in force is the version current at the message's node time; with no policy record the empty policy applies and the relationship requirement stays. Admission rules that need the verified payload run in a second `decide` after issuer proofs; because rules only restrict, the result equals one decision over all facts. Post-admission effects (retention shortening, content-free notifications) never refuse.

## Record queries

`crates/cz-query` answers read, query and subscribe requests through `respond`, which builds the grantee view first and evaluates only over it, so nothing invisible can change an answer.

- cites:: [[decisions-queries#The view is computed first, and evaluation only ever sees it]] {intent: usesMethodIn}
- cites:: [[decisions-queries#Uniform not-found]] {intent: usesMethodIn}
- cites:: [[decisions-queries#Order key (addedAt, id) and key cursors]] {intent: usesMethodIn}
- cites:: [[decisions-queries#Deterministic budgets]] {intent: usesMethodIn}
- cites:: [[decisions-queries#Subscriptions]] {intent: usesMethodIn}
- cites:: [[decisions-queries#The Lean model, verified module Credenza.Query]] {intent: usesMethodIn}
- cites:: [[decisions-queries#Watchdog outside the model in M1 too]] {intent: usesMethodIn}

Visibility is the M0 `visible` function over the grants and revocations of the owner store. Reads of missing, invisible, retracted and out-of-window records give one byte-identical `NotFound`. Pages are ordered by `(addedAt, id)` with key cursors that stay stable as records are added, and budgets count rows, steps and bindings so that `BudgetExceeded` depends only on the view. Subscriptions deliver each visible admission once and end with `grant-revoked` at the first revocation of a chain link. The Lean model `Credenza.Query` proves these properties, and the oracle kinds `query-view`, `query-noninterference`, `query-named` and `query-subscribe` check the Rust side against it.

## TSP messaging

`crates/cz-tsp` is the only party-to-party path: TSP envelopes over the pinned `tsp_sdk` post-quantum suites, sealed by custody, carrying the strictly decoded Credenza payload from `cz-model::wire`, or a mailbox operation from `cz-mailbox::wire`.

- cites:: [[adr:0022]] {intent: citesAsSourceDocument}
- cites:: [[decisions-tsp#Payload is JCS JSON with a type tag]] {intent: usesMethodIn}
- cites:: [[decisions-tsp#Custody decides sealing; the envelope decides sealedTo]] {intent: usesMethodIn}
- cites:: [[decisions-tsp#Data by CID, chunked above the inline limit]] {intent: usesMethodIn}
- cites:: [[decisions-tsp#Envelopes use tsp_sdk's post-quantum suites]] {intent: usesMethodIn}
- cites:: [[decisions-tsp#Replay protection is idempotency by message hash]] {intent: usesMethodIn}
- cites:: [[decisions-tsp#Transport is a byte carrier the host can supply]] {intent: usesMethodIn}
- cites:: [[decisions-tsp#Push lives in cz-push]] {intent: usesMethodIn}
- cites:: [[decisions-tsp#TSP envelope keys sit beside the hybrid keys]] {intent: usesMethodIn}

Envelopes are sealed with X-Wing and signed with ML-DSA-65; the composite author signature covers `credenza/message/v1\0 ‖ JCS(message)` inside. Data travels by CID and is chunked above the inline limit, with a per-relay assembly window. Nested mode lets the relay open only the outer layer, and routed mode follows the `CredenzaTSPRoute` intermediaries. Stage-1 policy sees only an `EnvelopeView`, and replays are idempotent by message hash. Carriers are a byte-carrier trait: native tcp, tls, quic and http(s) carriers of its own (the SDK's `async` feature clashes with tiramemsu's SQLite), and on wasm32 a host-injected streaming `fetch` that resumes from a persisted cursor. `crates/cz-push` sends content-free wake tokens to APNs and FCM over HTTP/2.

Keys and routes come from DID documents through `DidResolver`, which fills the `Resolver` seam over `cz-resolve` (built without its HTTPS client; the host injects the `Fetch`). A document publishes the SDK's X-Wing key as `#key-2`, its ML-DSA-65 envelope key as `#key-3` and a `TSPTransport` endpoint beside the composite author key `#key-1`. Pairwise parties are `did:peer:2` identifiers made by `Pairwise::generate`, resolved without network. On wasm32, `scripts/ci.sh --wasm` runs a direct and a nested round trip and the browser resume under `wasm-bindgen-test`.

Hosts reach all of this through the `credenza` facade (`crates/credenza/src/tsp.rs`), which builds `cz-tsp` without native carriers and `cz-resolve` without its client, and `crates/credenza/tests/tsp_e2e.rs` runs it end to end against a relay fixture.

## Relationships

Each owner keeps a book of per-peer relationship states, changed only by the Lean machine `Credenza.Relationship.step`, whose accepted peers are the `relationships` that `decide` reads.

- cites:: [[decisions-relay#Nested relationships are one level deep]] {intent: usesMethodIn}
- cites:: [[decisions-relay#Cancels cascade whatever the outer peer's state]] {intent: usesMethodIn}
- cites:: [[decisions-relay#Unlisted table cells are ignored with a named rule]] {intent: usesMethodIn}
- cites:: [[decisions#Lean-guided specification]] {intent: citesAsAuthority}
- cites:: [[decisions-relay#Relationship book in the owner file, stepped by a verified machine]] {intent: usesMethodIn}
- cites:: [[decisions-relay#Who accepts while the owner is offline]] {intent: usesMethodIn}
- cites:: [[decisions-relay#Declines are rate limited by a cooldown in node time; blocks are absolute]] {intent: usesMethodIn}
- cites:: [[decisions-relay#Nested (pairwise) relationships hang off an accepted outer relationship]] {intent: usesMethodIn}
- cites:: [[decisions-relay#Failed VP-gated requests write a receipt only]] {intent: usesMethodIn}
- cites:: [[decisions-relay#Lean first for relationships]] {intent: usesMethodIn}

A step applies one event (request, inbound request, accept, approve, decline, cancel, block, unblock) at node time and returns one receipt, `applied <state>` or `ignored <rule>`. Events from the owner's own VID and unauthenticated control messages never change the book. The 21 theorems in `lean/CredenzaProofs/Relationship/` prove the table closed, local, idempotent and invariant-preserving, and that a peer not accepted is refused `relationship-required`. The oracle kinds `relationship-step`, `relationship-trace` and `relationship-admission` run the hand-written corpus `lean/oracle/cases/relationships/`, one case per scenario, covering every table row and ignore rule.

`crates/cz-relationship` is the Rust side. Module `machine` ports `step` name for name, over the serde mirrors in `cz-model::relationship`. Module `tsp` maps `tsp_sdk` control messages to events and derives sends and owner notifications from `applied` receipts only; a cancel moves only the sender or its own nested VIDs. Module `store` reads the book and each peer's receipts back. The write, one receipt item per event under `credenza:relationships` with the changed entries and block list in one owner-file transaction, is `cz_ingest::relationships::record_relationship`, since ingest is the only code that writes owner stores.

On the Rust side, `cz-oracle` runs the same three kinds through `cz-relationship` (`crates/cz-oracle/tests/relationships.rs`). Its generators draw books over four peers and two pairwise VIDs, every mode, both hosts and node times on both sides of `declinedAt + cooldown`. Every trace is replayed with each event delivered twice, and every registered bucket must fill.

Each `relationships` scenario is also named by one Rust test. `crates/cz-relationship/tests/scenarios.rs` covers the cells the machine alone decides. The relay's `tests/e2e.rs` covers the scenarios that need admission: pending and accepted peers writing, and records that stay after a cancel. `tg trace relationships`, `relay-host` and `policy-records` show no gap.

## Mailbox

Each owner's mailbox is a verified operation log over the receipts ingest already writes: the entry sequence is the tiramemsu transaction number, and the Lean model `Credenza.Mailbox.apply` defines arrive, pull, ack, claim, release and tick.

- cites:: [[decisions#Mailbox delivery]] {intent: usesMethodIn}
- cites:: [[decisions#Lean-guided specification]] {intent: citesAsAuthority}
- cites:: [[decisions#Receipts and blobs]] {intent: usesMethodIn}
- cites:: [[decisions-mailbox#The mailbox is a verified operation log over receipts]] {intent: usesMethodIn}
- cites:: [[decisions-mailbox#Store-backed mailbox decides with the model]] {intent: usesMethodIn}
- cites:: [[decisions-mailbox#Relay mailbox settings and ticks]] {intent: usesMethodIn}

Pull returns the entries after a cursor that `mayPull` allows (the owner sees all; a grantee sees what `visible` allows, never an opaque owner-custody entry on the relay), narrowed by a filter on protocol and sender. Ack and claim also need `process`. An entry lease names the grant it was claimed under and stops being live when that grant's chain is revoked. A tick drops expired payloads (ttl, and unfetched opaque payloads after the relay's `unfetchedTtl`) and writes at most one timeout entry, for the earliest expired request without a reply. The 30 theorems in `lean/CredenzaProofs/Mailbox/` prove the sequence, no loss, idempotent arrival, per-sender order, paging without gaps, bounded ack, lease exclusivity and revocation, timeouts, refusals, opacity and expiry, over the invariant `Wf` that every operation preserves.

The oracle kind `mailbox-trace` (`{state, box, ops}` to `{replies, box}`) runs the hand-written corpus `lean/oracle/cases/mailbox/`: at least one case per scenario, and all 31 buckets filled. `crates/cz-mailbox` module `model` ports `apply` name for name over the serde mirrors in `cz-model::mailbox`. It is pure and builds for wasm32. `crates/cz-oracle/tests/mailbox.rs` compares it with the Lean model on generated traces. Each trace starts with seed arrivals and may add lease contention on one entry, revocations of leaves and chain links inside its time span, and arrivals replayed twice. Every bucket must fill.

Module `store` (default feature `store`) binds the model to an owner file. `Mailbox` reads the model's box back from the receipts, decides each operation with `model::apply`, and then makes the writes that decision implies, so the store operations refine the proven model by construction. The mapping:

- An entry is an admitted message record (not a presented grant or an imported DID version) or a relay's receipt-only or held receipt. Its sequence is the transaction that wrote its `kind` statement.
- A timeout entry is a request's `timedOut` statement. `cz_ingest::record_timeouts` writes one transaction per timeout, so each timeout has its own sequence.
- Acks are `urn:cz:p:acked` statements, written by `cz_ingest::mailbox::record_acks`. An until-ack payload is then erased (`OwnerStore::ack`), and an opaque payload is released (`OwnerStore::release_blob`).
- Entry leases are tiramemsu leases on `(urn:cz:mailbox:leases, entry subject)`, held by the owner VID or by `urn:cz:grant:<id>`. A claim over a revoked holder's lease releases that lease and claims, in one transaction (`claim_lease_replacing`).
- Ingesting a revocation releases the leases held under the revoked subtree, in the revocation's transaction.
- A relay keeps one receipt per retransmitted opaque message, found by sender and payload CID. `cz_ingest::mailbox::arrival_seq` gives an arrival's sequence.
- Deadlines come from the installed protocol's reply ttl, via the `Protocols` trait.

Without the `store` feature the crate is the pure model and builds for bare wasm32. Late and unmatched replies are refused by `cz-protocol`'s reply check. On the relay, `credenza-relay` module `mailbox` runs the same code with `Settings::relay`, so owner-custody entries are opaque. `unfetchedTtl` is a relay setting in the system file: 30 days by default, refused outside 1 to 365 days. `Relay::tick_open` ticks the open files, and a file is also ticked when it opens, so a file that stayed closed gets the same result at its next open. A subscription holds its `Tenant::subscribe` lease while the stream lives and releases it when the stream ends with `grant-revoked`. The `credenza` facade exposes `Store.mailbox_pull`, `mailbox_ack`, `mailbox_claim`, `mailbox_release` and `mailbox_subscribe` on the owner's store, for the owner or the grantee of a grant, with JSON arguments and results in the mailbox encoding. They reach every binding through `credenza-ffi` and `credenza-node`. Over TSP, an operation is a `credenza/mailbox/v1` payload from the authenticated sender. `Store.receive` answers it with outcome `mailbox` and a reply sealed back to that sender, and `Relay::mailbox_payload` answers it on the relay. An operation is never stored.

- cites:: [[decisions-mailbox#Mailbox operations travel as typed TSP payloads]] {intent: usesMethodIn}
- cites:: [[decisions-sync#Statements are partitioned by part and checked on both ends]] {intent: usesMethodIn}
- cites:: [[decisions-sync#Merged statements are re-checked by the receiver]] {intent: usesMethodIn}

## Tiramemsu contract

`crates/cz-tiramemsu-contract` holds tests only, against the pinned tiramemsu: filtered export, filtered merge and composite signed bundles, on SQLite and redb. `cz_crypto::bundle` is Credenza's side of bundle signatures.

- cites:: [[decisions-tiramemsu#Contract tests live in this repository]] {intent: usesMethodIn}
- cites:: [[decisions-tiramemsu#Closures spanning custody boundaries are excluded and reported]] {intent: usesMethodIn}
- cites:: [[decisions-tiramemsu#Bundle acceptance is driven by the signer's key]] {intent: usesMethodIn}

The fixture puts a node-custody graph, an owner-custody graph, default-graph statements and a closure spanning both in one source file at transaction 50, then writes G1 in transactions 51 and 53 and G2 in 52. An export for G1 from cursor 50 covers `(50, 53]` and carries exactly the G1 events and their `sys:inGraph` rows; the spanning closure is in `ChangeSet.excluded`. Merging it into a fresh peer reproduces G1 as the set of (canonical id, content, valid time, retracted, kind), relates each statement by `tm:mergedFrom` to its origin transaction, records it at the receiver's own transaction time, and leaves the cursor alone when a commit-time check fails. `accept_bundle` refuses, with `ProofTooWeak`, a classical envelope or a single-algorithm `/2` envelope from a signer held as composite; `sign_bundle` writes `/2` envelopes that tiramemsu's own verifier accepts. The tiramemsu pin is raised only with a green contract suite.

## Relay host

`credenza-relay` hosts each owner as one tiramemsu file and blob directory, opened by the same `cz-store` and ingest as the device, beside a system file that holds only registry and routing.

- cites:: [[decisions#File per owner VID]] {intent: usesMethodIn}
- cites:: [[decisions#Node VID and custody]] {intent: usesMethodIn}
- cites:: [[decisions#Grants as VCs]] {intent: usesMethodIn}
- cites:: [[decisions-protocols#System protocols are built in]] {intent: usesMethodIn}
- cites:: [[decisions-relay#One core instance per owner, plus a system file]] {intent: usesMethodIn}
- cites:: [[decisions-relay#Open on demand with an LRU of handles]] {intent: usesMethodIn}
- cites:: [[decisions-relay#Subscriptions hold leases in the owner file]] {intent: usesMethodIn}
- cites:: [[decisions-relay#Onboarding is a TSP message carrying the node delegation grant]] {intent: usesMethodIn}
- cites:: [[decisions-relay#Quotas at the envelope stage]] {intent: usesMethodIn}
- cites:: [[decisions-relay#Indistinguishable unknown owners]] {intent: usesMethodIn}
- cites:: [[decisions-relay#Consistent per-owner backups]] {intent: usesMethodIn}
- cites:: [[decisions-relay#Offboarded owners leave a keyed tombstone]] {intent: usesMethodIn}
- cites:: [[decisions-relay#Refused messages count toward the message quota]] {intent: usesMethodIn}
- cites:: [[decisions-relay#Node acceptance forms a node-VID relationship]] {intent: usesMethodIn}
- cites:: [[decisions-relay#Stage-one policy runs here]] {intent: usesMethodIn}

Module `tenants` keeps one instance per owner, named by the SHA-256 of the owner VID under `<root>/owners`. Each instance is its owner's single writer: concurrent writes run in one order, each at node time `max(clock, last + 1)`. Files open on demand. At most `maxOpenOwners` (default 1024) stay open, and the least recently used idle one closes to make room. A file is never evicted while a write in progress holds its handle, or while a subscription lease in it is live at the pool's node clock (`Tenant::subscribe`, a P11 lease since tiramemsu v0.15.1). When all are busy, the new file opens above the cap with a capacity warning. A reopened instance starts from the highest `receivedAt` in its file, so node time keeps rising across a close. Module `system` is a separate tiramemsu file, `<root>/system/system.tm`. It holds the owner registry (owner VID, store name, node delegation grant id, onboarding and offboarding times), the routing table from receiver VID to owner, and per-owner quota settings and per-minute message counts. Its subjects are named by VID hashes, and nothing in it comes from a message payload. A receiver VID is routed through that table alone, without opening any other owner file.

Module `onboard` hosts an owner that sends the node VID, over an accepted TSP relationship, its `did:webvh` log (signed for import) and a `credenza:grants` write carrying a delegation to the node VID with `process` and `read`. The shape of the grant is checked before any file exists. Then the file is created, the log imported and the grant ingested through the ordinary pipeline. Any failure refuses `(admission, "onboard-invalid")` and removes the new file. Onboarding again keeps the file and stores the new grant. The owner side builds the write with the facade's `signed_grant_write`, the same function `Store::issue_grant` ingests.

Module `serve` is the relay's message and read path. `Relay::receive` ingests in the owning instance as host `relay` with the node VID. Its inputs relate every peer the owner's relationship book has accepted. A node-custody type is projected only while a node delegation valid at the message's node time covers it with `process` and `read`; otherwise the message is a receipt held for the owner. The system protocols are exempt: the relay holds them for the owner, and their writes stay owner-only. `Relay::serve_read` serves a grantee read under the same bound, refusing `(admission, "no-authority")` from the delegation's revocation on.

Module `mailbox` runs each owner's mailbox on the relay (host `relay`, Owner custody opaque), as described in [[architecture#Mailbox]]. Pull, ack, claim and release run at the instance's writer time. A subscription holds a P11 lease until its stream ends. The system file holds `unfetchedTtl`, a whole number of days from 1 to 365 (default 30). Every open file is ticked: on `tick_open`, and when a file opens (`tenant_opened`), so an owner file closed past a deadline catches up when it is next opened.

- cites:: [[decisions-mailbox#Relay mailbox settings and ticks]] {intent: usesMethodIn}

Module `keystore` holds the node VID's keys and nothing else. `NodeKeystore::generate` makes the composite author key and the TSP party (ML-DSA-65 envelope key, X-Wing sealing key), and `list` names each key by its public half, every one published in the node's DID document. No constructor takes key material, the facade with its owner-key types is not a relay dependency, and owner-custody inner messages stay opaque bytes. `Relay::onboard_payload` reads the closed `onboard` wire form (`didLog`, `witness`, `importSignature`, `grantWrite`), so a payload with any other field, such as an offered private key, is refused `(admission, "payload-malformed")` before anything is stored.

Module `isolation` keeps tenants apart. Every operation names one owner and reaches only that owner's file, so a record CID that exists only in another owner's file reads as one that exists nowhere. A receiver no hosted owner serves, never hosted or offboarded, gets `EnvelopeOutcome::UnknownOwner` before any owner file is opened. Its reply bytes are the constant `{"rule":"unknown-owner","stage":"envelope"}`, no receipt is written, and the system file counts it per minute with neither payload nor receiver, so the relay does not reveal whom it hosts.

On a relay the system protocols (`credenza:protocols`, `credenza:grants`, `credenza:policy`, `credenza:relationships`, `credenza:did`) are owner-authored only. `CompiledInputs::owner_only` defaults to no protocol, and the relay's protocol layer marks the system hashes, which the grant and policy layers pass through. `cz-ingest` admission then refuses a record of one by any author but the owner VID with `(admission, "system-protocol")`, writing a receipt. The check only refuses and runs before `route` and the grant hooks, so no grant can widen it, and the proven routing stays unchanged.

Module `backup` takes per-owner backups and restores them. `Relay::backup_owner` runs `OwnerStore::backup` while the owner's writer is paused, so the graph snapshot as of transaction `t` and the blobs live items reference are one node time. Each file under `<root>/backups/<store>/<label>/` is sealed with ChaCha20-Poly1305 under the operator's `BackupKey`, which is never stored under the relay root, with associated data binding it to its owner store, backup and role. `Relay::restore_owner` closes and clears one owner's file and restores it through a staging store, re-applying its erasure log. It then sets that owner's inbound sync cursor (`urn:cz:relay:syncCursor`, advanced by M3 owner sync) back to the backup's value, so the owner re-sends what the relay lost.

Crash recovery adds no relay code. Reopening an owner file recovers it to its last committed transaction and deletes orphan blobs, those written before a commit that never happened (`OwnerStore::open`). The tenant's writer starts from the file's last `receivedAt`, so node time, and with it the mailbox order of held receipts, keeps increasing. `tests/crash.rs` checks this by killing a real process. The test binary re-runs itself as a child that arms one store failpoint and calls `abort()` when it fires, then the parent restarts the relay on the same directory. The relay's dev-dependency enables `cz-store/failpoints`, so the store's own crash suite also runs in the workspace `cargo test` gate.

Module `offboard` exports and offboards. `Relay::export_owner` exports every change set of the owner file since transaction 0, as `tiramemsu-changeset/1` inside a `credenza-relay-export/1` payload signed with the node's composite `#key-1`. The owner's core checks it with `verify_export` and merges it. To leave, the owner sends a revocation of its node delegation signed with its own key, since the relay holds none. `Relay::offboard` ingests it, which ends node processing, and marks the owner offboarded, so every later message is refused `unknown-owner` as for a VID never hosted. For 30 days of node time (`GRACE_MS`) the owner can still export its receipts. Then `Relay::sweep_offboarded` deletes the owner file, blobs, erasure log and backups, and removes the registry, route and count entries. Relay owner files take origin 2 and owner cores origin 1 (`decisions-relay#Relay owner files take the node origin`).

Module `accept` handles node acceptance (design D9). A peer sends the node VID a TSP relationship request for a hosted owner. `Relay::relationship_request` opens it with the node's keys through a `cz_tsp::relationship::Endpoint`, then steps the owner's book as host `node` under the compiled policy. `nodeMayAccept` counts only while the node delegation covers `process` on `credenza:relationships`. The receipt goes into the owner file. On acceptance, the relay seals the TSP accept from the node VID to the peer with the node's keys alone. The accepted peer then feeds `decide` as related, so its node-custody writes are admitted. A peer introduced by its `did:peer:4` form is bound by its keys (`decisions-relay#Introduced peer VIDs are bound by their keys`).

When the owner's core comes online, it nests its own relationship with the peer over the peer's relationship with the node VID. The core makes a `did:peer:4` nested VID (`Party::generate_nested`) and the signed inner request (`Endpoint::detached_nested_request`). `Relay::nest_for_owner` checks that the node accepted the peer, routes the nested VID to the owner, and seals the inner request in an outer message from the node VID (`relationship::nest`). The peer's nested accept and its owner-custody messages are held for the owner, and the core opens them with `Endpoint::open_detached_nested_accept` and `Endpoint::open`. This uses a second patch to the `tsp_sdk` fork (`decisions-relay#The owner nests its relationship over the node's, through a patched tsp_sdk`).

Module `tombstone` keeps what is left of a deleted owner, as design D7 requires. When the grace period ends, the sweep replaces the owner's registry, route and count entries with one tombstone in the same system-file transaction. The tombstone is named by `HMAC-SHA-256` of the owner VID under the relay tombstone key, which lives in the node keystore, and holds the offboarding and deletion node times. Only the operator's `Relay::departure` reads it. No routing, refusal or quota module names tombstones, so an offboarded VID is refused exactly as one never hosted. `tests/tombstones.rs` checks this in the source.

Module `quota` is the envelope stage, run before decryption. Per owner it checks the storage quota (file, SQLite sidecars and blobs), the message quota over a rolling 24 hours of node time, and a per-sender rate over a rolling minute. A breach refuses `(envelope, "quota-bytes" | "quota-messages" | "rate-limit")` and writes a refusal receipt in the owner file. The owner counts toward every quota but is never rate limited. A message that passes is counted at once, in its own system-file transaction, so a later refusal at admission still counts. Rate windows stay in memory: they span a minute, and keeping them out of the system file keeps correspondents' VIDs out of it.

Module `router` is custody routing. Every inbound message's outcome comes from `cz_ingest::relay_outcome`, the proven `route .relay` followed by the node-delegation hook, and relay ingest decides through that function alone. A message sealed to the owner gets the envelope stage, then `Relay::hold_for_owner` keeps its opaque inner message in the owner's mailbox as a `held` receipt. A node-custody message is decided and projected by `Relay::receive`. `router::route` runs the same function on an in-memory tenant; the differential replays generated `route` cases and the hand-written corpus through it, and each outcome must equal the model's, which the oracle checks against Lean.
