# Changelog

All notable changes to Credenza. Versions follow [Semantic Versioning](https://semver.org); before
1.0 a minor version may break the API. Each entry names the OpenSpec changes it archives, which
hold the requirements, design decisions and proofs behind it.

## [0.1.0] - 2026-12-25 (preview)

The first preview. The embedded owner store, its authorization core and TSP messaging run on
every target host. The relay host, relationships and mailbox (M2) and owner-to-relay sync (M3)
are not in it, so two parties can exchange messages but no relay yet keeps a mailbox for an owner
who is offline. Nothing is published to crates.io, npm or PyPI; the wheels and Node prebuilds
are attached to the GitHub release.

### Foundations (M0)

- **Toolchain** (`m0-toolchain`): a Rust workspace pinned to 1.91.1 and a Lean 4 project share one
  CI entry point, `scripts/ci.sh`. Libraries forbid `unsafe`, `unwrap`, `expect`, `panic` and
  indexing. `cargo deny` runs with expiring ignores, and a proof-policy checker refuses `sorry`,
  axioms and `native_decide`.
- **Authorization model** (`m0-authz-model`): the authorization core is a Lean model with theorems
  on relationship gating, author binding, grants and policy. The Rust refinement (`cz-authz`:
  `decide`, `route`, `visible`) is checked against the Lean executable by a differential oracle.
  ADR 0019.
- **Hybrid crypto** (`m0-hybrid-crypto`): composite Ed25519 + ML-DSA-65 signatures over
  domain-separated JCS (RFC 8785) bytes, X-Wing HPKE sealing, composite multikeys, and a
  Lean-guided acceptance model. Known-answer vectors pass on native and wasm32.
- **Pinned JSON-LD** (`m0-pinned-jsonld`): JSON-LD expansion and RDFC-1.0 canonicalization from
  pinned contexts, with no network access and bounded work.
- **Bindings** (`m0-bindings`): the `credenza` facade, with UniFFI bindings for Swift
  (XCFramework), Kotlin (AAR) and Python (abi3 wheels), plus napi-rs bindings for Node with
  TypeScript types. One conformance corpus runs in every language. No secret key bytes cross the
  boundary. ADRs 0020 and 0021.

### Embedded store (M1)

- **Storage and ingest** (`m1-storage-ingest`): one tiramemsu graph file and one encrypted,
  content-addressed blob directory per owner. A single ingest pipeline enforces every write
  (ADR 0024). Retention and erasure shred keys. Offline `did:webvh` log verification, with the
  composite owner-key extension of ADR 0023.
- **Protocols, grants and policy** (`m1-protocols-grants-policy`): owner-signed JSON-LD protocol
  documents, `CredenzaGrant` credentials and policy records, each compiled to the verified model.
- **Records API** (`m1-records-api`): tier-1 queries, paging, as-of reads and subscriptions over a
  grantee's view only. A new Lean module, `Credenza.Query`, carries non-interference theorems, and
  oracle kinds cover queries.

### TSP and identity (M2, first part)

- **TSP messaging** (`m2-tsp-identity`): TSP (Trust Spanning Protocol, via `tsp_sdk` 0.16.0 with
  post-quantum suites) is the only protocol between parties (ADR 0020, ADR 0022). It supports
  direct, nested and routed delivery, chunked uploads, and replay protection. Native carriers
  are TCP, TLS, QUIC and HTTPS (in `cz-tsp`'s `native` feature); in the browser the host injects
  the carrier. APNs/FCM wake pushes are confined to the relay.
- **Identity resolution** (`m2-tsp-identity`): `did:webvh` for owners, `did:web` for nodes and
  `did:peer:2` for pairwise and agent VIDs. Resolution is HTTPS only, with a TTL cache and an
  explicit refresh. DID documents carry TSP envelope keys beside the hybrid keys, and a TSP
  transport service.
- **In the bindings**: `seal_to_owner`, `Store.receive`, resolution through a host-supplied fetch,
  pairwise parties, owner onboarding and chunked data, in every language. The facade still opens
  no sockets.

### Fixed

- JCS canonicalization refuses serde_json's reserved `$serde_json::private::` keys. Nightly fuzzing
  found a document whose canonical form did not parse once serde_json's `raw_value` feature was on.

### Known limitations

- TSP party keys and the next update keys of an owner DID are held in memory only.
- The host's fetch callback is synchronous, and it must not call back into the same resolver.
- `Store.receive` opens messages sealed to the store's owner only; relay custody comes with
  `m2-relay-relationships`.
- `tsp_sdk` is vendored in `third_party/tsp_sdk`, with chrono's clock made optional, until an
  upstream release makes it optional.
- The tiramemsu export contract (`m0-tiramemsu-contract`) is not implemented yet.

[0.1.0]: https://github.com/Volland/credenza/releases/tag/v0.1.0
