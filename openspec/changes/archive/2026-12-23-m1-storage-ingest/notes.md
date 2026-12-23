# Implementation notes: m1-storage-ingest

Decisions taken while implementing, where the design left a choice open or reality differed from it.

## N1. did:webvh vectors come from the companion test-suite repository (task 1.2)

The design pins the did:webvh specification at `decentralized-identity/didwebvh` commit `b471e09b`
and says its vectors are vendored from that commit. That commit carries no test vectors: the
repository holds the specification only. The vectors live in
`decentralized-identity/didwebvh-test-suite`, vendored at commit
`435139032d93903859fc090cbf2ee2100a2e45ff` (2026-11-04) under `crates/cz-identity/tests/vectors/`
with its Apache-2.0 licence. `PINS` names both commits. Each scenario has a `script.yaml` and, per
implementation, a `did.jsonl` and that implementation's `resolutionResult.json`; negative scenarios
are marked `negative: true`.

## N2. tiramemsu pin (task 1.1)

`tiramemsu` is pinned in the workspace `Cargo.toml` by git revision
`360167bdefeef4e3ec09ac24ab767bf859dca5dd` (main on 2026-12-23), which contains
`dc6914b914c5d00cc3ba921093bdafd96e55e24b` (the archived crypto-shredding change).

## N3. The blob key is a sealed literal of the record (design D2)

tiramemsu's crypto-shredding keeps its per-subject keys inside the file (AES-SIV, `seal_key`
table) and exposes no key material, so `cz-store` cannot encrypt blobs "under the record's
data-subject key" directly. Instead each record gets a random 256-bit ChaCha20-Poly1305 content
key, stored as the literal of the `sys:sensitive` predicate `cz:contentKey` on the record node.
tiramemsu seals that literal under the record's data-subject key, and `Tx::erase_subject(record)`
destroys it. After erasure the key reads as `Value::Erased` and the blob cannot be decrypted, which
is the property D2 asks for. The CID stays the associated data.

## N4. cz-identity API differs from the design's sketch (group 4)

- `WebvhLog::verify(log, &VerifyOptions { now, witness_proofs, did })`, not `verify(&[u8])`: the
  future-`versionTime` rule (5-minute tolerance) needs a clock, witnessed logs need the witness
  file, and the did-match rule needs the requested DID.
- `IdentityError` adds `DidInvalid { reason }` (DID parsing, the spec's `invalidDid`) and
  `CreateFailed { reason }` (owner-log creation and fixture writing).
- `OwnerLog::create(&OwnerLogInput, rng)` takes the update and assertion keys directly; a pure crate
  has no keystore. The fresh pre-rotation key is returned as `NextKeys`, and the log holds only its
  hash.
- A method-version change in the middle of a log is refused (`method`): the only two methods are
  standard 1.0 and the composite extension, so any change is a downgrade or a key-type switch.
- Extension witness proofs sign `{"proof": cfg, "entry": {"versionId": vid}}` with
  `credenza-composite-jcs-v1`; adr:0023 spells out the payload only for entry proofs.
- Pre-rotation is checked before the entry proof, so a stolen-key entry reports `pre-rotation`.
- IDNA is partial: domains are lowercased and non-ASCII labels Punycode-encoded (RFC 3492), but no
  UTS 46 / IDNA2008 tables (NFC, CONTEXTJ, bidi). Raw Unicode is still refused by the DID ABNF.
- Limits: log 1 MiB, 10,000 entries, witness file 1 MiB. A composite entry is about 13 KB, so an
  owner log holds roughly 80 entries.

## N5. did:webvh vector results

All 106 vendored `did.jsonl` files pass, none excluded. Positive logs verify and their DID document
and core metadata match each implementation's `resolutionResult.json`. Comparisons ignore fields the
implementations write differently: `witness`, `watchers` and `ttl` metadata; relative versus
absolute implicit-service ids; the bare `state` of deactivated DIDs. Python's
`multi-update/resolutionResult.{1,2}.json` actually hold version 3 (a bug in that implementation),
on an explicit allowlist. The twelve negative log scenarios fail with named `LogInvalid` reasons.
The seven DID-string scenarios ship an empty log; their content is checked through
`WebvhDid::from_did_url`. The `webvh_log` fuzz target ran for 60 s (1.8 M runs) and again seeded with
the vectors, with no crash.

## N6. cz-store as built (group 2)

- tiramemsu 360167b does not compile with `default-features = false` (`db.rs` calls `seal_keys()`
  on the feature-gated engine), so `cz-store` enables tiramemsu's `exec` feature only, without
  SPARQL or Cypher.
- CIDv1 (raw codec, sha2-256, base32) is implemented in the crate and checked against known CIDs;
  the `cid` and `multihash` crates were not added.
- The single-writer lock is std `File::try_lock` (flock, stable since Rust 1.89), so no new
  dependency; a second writer gets `StoreLocked` after a 2 s wait.
- `StoreError` adds `ItemNotFound`, `ItemExists`, `ReadOnly`, `StoreExists`, `Inconsistent`,
  `Graph`, `Host`, and `InjectedCrash` under the `failpoints` feature. `ErasureLogInvalid { entry }`
  is 0-based, and a corrupt blob counts as missing in `BackupIncomplete`.
- `erase(&ErasureRequest { requester, record, signed }, now)` takes the signed request bytes, which
  the log needs; the request CID is the CID of those bytes. The caller verifies the signature;
  storage checks that the requester is the owner and otherwise writes an `erase-not-owner` receipt.
- `restore(host, vid, source, erasure_log, verifier)` verifies every log entry (signature, author is
  the owner, record matches), unpacks into a staging store, re-applies the log, checks blobs, and
  only then renames the store into place.
- Erasure order: log entry made durable, then one transaction shreds the key and writes `erasedAt`,
  then the blob is deleted. `open(Write)` re-applies log entries the graph does not show yet; at open
  entries are checked by a SHA-256 hash chain, while restore re-verifies signatures.
- Transaction 1 holds only the layout statement; transaction 2 declares `sys:sensitive` on
  `urn:cz:p:contentKey` and records the owner VID. Vocabulary IRIs are `urn:cz:p:*`,
  `urn:cz:Record` and `urn:cz:Receipt` (`cz_store::vocab`).
- An orphan is a blob no live (non-erased, non-expired) item references. Identical data shares one
  blob; each record seals the key under its own subject, and the blob is deleted only when no live
  item references it.
- Projected literals are erased only if sealed on the record subject, because `erase` shreds only
  the record's key; the ingest projection (task 5.12) must account for this.
- Crashes are simulated in-process with one-shot failpoints at 8 write points; there is no real
  process kill.

## N7. Open: RUSTSEC-2026-0459 (SQLite before 3.54) through tiramemsu

`cargo deny check advisories` fails: tiramemsu 360167b requires `rusqlite 0.40`, which bundles
SQLite 3.53.2 (`libsqlite3-sys 0.38.2`). The fix is `rusqlite 0.41`, which needs a tiramemsu change.
Exposure needs a crafted `-wal` file beside an owner file; only `cz-store` writes owner files, and
restore installs the main file only after removing any `-wal`/`-shm`. The owner approved an ignore entry
(2026-12-23): `deny.toml` ignores RUSTSEC-2026-0459 with that reason, expiring 2027-03-31
(`scripts/pin-check` fails past it). Raise the tiramemsu pin when it moves to rusqlite 0.41.

## N8. cz-store-opfs as built (group 3)

wasm32 needed no tiramemsu change: `cz-store` (tiramemsu `exec`) builds for
`wasm32-unknown-unknown` once each getrandom version gets its browser feature, set only in
`cz-store-opfs`; rusqlite links SQLite through `sqlite-wasm-rs` there. One test list
(`suite_tests!`) runs 33 shared scenarios natively against `cz-store-native` and in headless
Chromium against OPFS (35 there, with two browser-only tests). Deviations:

- OPFS creates files and handles only asynchronously while `StoreHost` is synchronous, so blobs and
  erasure logs live in a pool of pre-opened `FileSystemSyncAccessHandle` files, each with a header
  naming its path; `OpfsHost::reserve(..).await` grows the pool, and an empty pool is `Full`.
- tm-wasm keeps one OPFS VFS per worker: `OpfsHost::install` runs once per worker; `scoped(root)`
  separates roots.
- A `LOCK` sync access handle locks the host directory against other workers and tabs; one writer
  per owner is enforced in memory inside the worker, and `lock()` refuses at once (a
  single-threaded worker could never see the lock released while waiting).
- The OPFS pool VFS allows one SQLite connection per file, so a reader beside a writer is refused
  with `StoreLocked` (the writer serves reads). Reader-beside-writer stays tested natively.
- The VFS has no rename: `rename_store` copies the graph (main file last) and deletes the source.
- Thread-, child-process-, raw-SQLite- and failpoint-based tests stay native-only in `cz-store`.
- The quota scenario uses a configured byte quota (`with_quota`); a real `QuotaExceededError` maps
  to `Full` but cannot be provoked in a test.
- The browser build bundles SQLite 3.53.0 through `sqlite-wasm-rs =0.5.5`, the same pre-3.54
  family as RUSTSEC-2026-0459 (N7), though no advisory names that crate.
- Local toolchain: Homebrew LLVM 20 here is broken (missing `libz3`), so building SQLite for wasm32
  needs `CC_wasm32_unknown_unknown=/usr/bin/clang` and the `llvm-tools` `llvm-ar`;
  `scripts/ci.sh` falls back to these when the defaults fail.

## N9. cz-ingest as built (groups 5–6)

- `SignedMessage { payload, sender: Option<String>, sealed_to }` (`local`, `from_envelope`); `None`
  means the sender is the author. An undecodable local payload's receipt names sender
  `urn:cz:sender:local`.
- `IngestOutcome` adds `ReceiptOnly { receipt }` (`route` on a relay); `Refused` also carries the
  expansion error for `projection-failed`.
- `import_did(store, &OwnerSignature, &DidSource::{Webvh{log, witness}, Peer}, now) ->
  ImportOutcome`: the owner signs `import_request(source)`; the owner's own first import takes its
  key from the imported document (bootstrap); a fork writes a `did-log-forked` receipt and returns
  `LogForked`; a refresh closes the previous last version. `did:peer:2` parsing is in-crate.
- `RefusalRule` has 19 ids: the decide rules plus `malformed-message`, `data-cid-mismatch`,
  `data-too-large`, `author-unresolvable`, `unknown-target`, `data-format-mismatch`,
  `projection-failed`, `credential-proof-failed`, `credential-unverified`, `proof-too-weak`,
  `invalid-validity`, `import-not-owner`, `did-log-forked`. One test per id.
- Step order: decode, `Existing` check, bind data, author signature (`author-unresolvable` only
  when no version of the DID is stored; otherwise the result goes to `decide`), decide/route,
  target check, format and size, JSON-LD expansion with the type's contexts only, issuer proofs,
  shapes (no-op in M1), valid time, commit. Expansion precedes proofs, so an undeclared context is
  `projection-failed`; RDFC still runs only after `decide` (D7).
- Decide state: owner from the store; protocols, grants and policy from `CompiledInputs`; records
  are the parent chain plus the same protocol's records addressed to the author.
- Issuer proofs: `eddsa-rdfc-2022` per W3C (checked against the W3C vector, byte for byte) and
  `mldsa65-rdfc-2024`, a Credenza-chosen name (RDFC with SHA-384, ML-DSA-65, empty context); other
  suites are `unsupported`. Methods resolve from `did:key` or stored DID versions at node time.
- Issuer binding (decision taken while merging): each `proofResult` layer records `issuerBound`,
  true when the verification method's DID equals the credential's `issuer` (or the presentation's
  `holder`). Data Integrity verification proves who signed the bytes; whether that signer may speak
  for the issuer is validation, which VC Data Model 2.0 keeps separate. Recording it lets the records
  API and policy refuse unbound credentials without re-verifying. The W3C vector (issuer is an https
  URL, signer a did:key) verifies with `issuerBound: false`. Test
  `issuer_proofs_record_issuer_binding`.
- Erasure-safe projection: blank nodes become `<record>#bN`; each literal becomes a handle
  `<record>#lN` whose value sits on the `sys:sensitive` predicate `urn:cz:p:literalValue` of the
  record subject, so it reads as `Erased` after `erase`. IRIs in the data (subject DIDs, types)
  survive erasure; literals carry the personal content. Inline contexts are not filtered by the
  type's `contexts`, only context URLs.
- Valid time from `validFrom`/`validUntil` (RFC 3339); neither gives `[receivedAt, ∞)`;
  `until <= from` is `invalid-validity`.
- `record_revocations(store, inputs, now)` flags `grantRevokedAt` once per record. The `GrantChain`
  witness lists ids leaf-first (`[g2, g1]`), as the Lean model resolves them.
- Crash points `ingest:after-record-node`, `-layers`, `-cascade`, `-projection` (feature
  `failpoints`); 1,000 random crashes with reopen leave no partial message.
- `MAX_VID_BYTES` is 8 KiB, because a composite `did:peer:2` is about 2.7 KB.
- 5.16: `cargo public-api` is not installed, so `write_path_no_record_constructor_outside_ingest`
  scans every crate's source except cz-store and cz-ingest for record writes.
- Dev profile: `opt-level = 2` for ml-dsa, sha3, keccak, curve25519-dalek, ed25519-dalek, sha2 and
  bs58, because unoptimized signing made each ingest suite take over two minutes.
- 6.1: the M0 corpora replay through `ingest` with zero deviations (decide 69, route 5,
  accept-composite 4, accept-inbound 14).

## N10. Facade and bindings (task 5.17)

- `credenza` now depends on cz-store, cz-store-native, cz-ingest and cz-identity; the binding crates
  still depend only on `credenza`.
- Surface, identical in Swift, Kotlin, Python and Node (camelCase there): `Store.open(root,
  owner_vid, mode)`, `owner_vid()`, `ingest(signed_message, inputs, now_ms) -> IngestResult`,
  `import_did(source, owner_signature, now_ms) -> ImportResult`; `DidSource.webvh/peer` with
  `import_request()`; `Inputs.from_json/to_json`. The design named only `Store`, `ingest` and
  `import_did`; `CompositeKey.sign_message`, `signed_message`, `peer_did` and `data_cid` were added
  because a host could not otherwise write a message or seed its own DID.
- Refusals are results, not errors. Outcomes are flat enums plus optional fields, because napi-rs
  cannot carry data-holding enums.
- Compiled inputs (D18) cross the boundary as a JSON `Inputs` document in the oracle's state format
  (`protocols`, `grants`, `revoked`, `relationships`, `facts`, `maxDepth`, `policy`, `host`, plus
  per-type `types` and `contexts`); `{}` means no protocol, `maxDepth` 3, core host. It is replaced
  when `m1-protocols-grants-policy` lands (its task 5.13).
- New error codes before `InternalError`: `OwnerNotFound`, `StoreLocked`, `UnsupportedLayout`,
  `ReadOnly`, `StorageFull`, `StoreFailed`, `DidLogInvalid`, `DidLogForked`, `DidInvalid`.
- No explicit `close()`: a writer's lock is released when the handle is dropped.
- Every binding artifact now bundles SQLite 3.53.2 (libsqlite3-sys), so N7 applies to shipped
  bindings too.
- `scripts/build-xcframework` falls back to `xcrun -f clang` when the default clang is broken (the
  local Homebrew LLVM problem of N8).
- Not run locally: the iOS simulator smoke test (no simulator runtime installed; Swift tests ran on
  the macOS host) and the nightly Android emulator smoke test (store case runs in Kotlin JVM tests).
