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
restore installs the main file only after removing any `-wal`/`-shm`. No ignore entry has been added:
that is the owner's decision.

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
