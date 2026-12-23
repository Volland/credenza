## 1. Prerequisites and pins

- [x] 1.1 PREREQUISITE, owner tiramemsu maintainers, outside this repository: P11 (shredding half). Pin tiramemsu in the workspace `Cargo.toml` at an exact revision containing the archived `2026-12-11-add-crypto-shredding`. That is commit `dc6914b914c5d00cc3ba921093bdafd96e55e24b`, or a later main-line commit; record the revision here. As built: `360167bdefeef4e3ec09ac24ab767bf859dca5dd` (notes N2).
  - **Spec:** proposal P11; design D16 and "Pins".
  - **Proof:** n/a (prerequisite). Evidence: the recorded revision.
  - **Verify:** `grep -E 'tiramemsu.*rev *= *"[0-9a-f]{40}"' Cargo.toml` → one match, and `git -C ../tiramemsu merge-base --is-ancestor dc6914b914c5d00cc3ba921093bdafd96e55e24b <rev>` → exit 0.
- [x] 1.2 Vendor the did:webvh v1.0 test vectors from `decentralized-identity/didwebvh` at commit `b471e09b` under `crates/cz-identity/tests/vectors/`, with a `PINS` file naming the commit. As built: that commit has no vectors; they come from `didwebvh-test-suite` at `4351390`, and `PINS` names both (notes N1).
  - **Spec:** proposal P12; design D17 and "Pins".
  - **Proof:** n/a. Evidence: `PINS`.
  - **Verify:** `grep -c b471e09b crates/cz-identity/tests/vectors/PINS` → 1.
- [x] 1.3 Confirm that the M0 changes this change depends on are archived.
  - **Spec:** proposal "M1 sequence".
  - **Proof:** n/a.
  - **Verify:** `ls -d openspec/changes/archive/*-m0-{toolchain,authz-model,hybrid-crypto,pinned-jsonld,bindings}` → five directories.

## 2. Owner storage (`cz-store`, `cz-store-native`)

- [x] 2.1 Create the crates `cz-store` (pure, `forbid(unsafe_code)`) and `cz-store-native`, with the `StoreHost` and `BlobStore` traits, VID-hash naming and `OwnerStore::open` with its modes.
  - **Spec:** [[openspec:owner-storage#One store per owner VID]]; design D1, D6.
  - **Proof:** n/a (ordinary). Evidence: two-owner isolation test; a property test that names are 64 lowercase hex characters; an `OwnerNotFound` test.
  - **Verify:** `cargo test --locked -p cz-store -p cz-store-native isolation` → `test result: ok`.
- [x] 2.2 Write the layout version and refuse unknown versions.
  - **Spec:** [[openspec:owner-storage#Store layout is versioned]].
  - **Proof:** n/a. Evidence: fixture stores with layouts 1 and 2.
  - **Verify:** `cargo test --locked -p cz-store layout` → ok, and the layout-2 fixture fails with `UnsupportedLayout`.
- [x] 2.3 Add the single-writer lock (`flock` natively) and monotonic transaction numbers under concurrent ingest.
  - **Spec:** [[openspec:owner-storage#Single writer per owner store]]; [[constraints#Tiramemsu single writer]].
  - **Proof:** n/a. Evidence: a two-process lock test and a concurrent-writes test.
  - **Verify:** `cargo test --locked -p cz-store-native lock` → ok.
- [x] 2.4 Add content-addressed blobs (CIDv1, sha2-256), verified on read.
  - **Spec:** [[openspec:owner-storage#Blobs are content addressed]].
  - **Proof:** n/a. Evidence: multiformats CID vectors; a bit-flip test that yields `BlobCorrupt`.
  - **Verify:** `cargo test --locked -p cz-store blobs` → ok.
- [x] 2.5 Encrypt blobs with ChaCha20-Poly1305 under the record's data-subject key, with the CID as associated data.
  - **Spec:** [[openspec:owner-storage#Blob content is encrypted under the record key]]; design D2.
  - **Proof:** n/a. Evidence: a plaintext scan of the blob directory and a blob swap test.
  - **Verify:** `cargo test --locked -p cz-store encryption` → ok.
- [x] 2.6 Enforce blob-before-graph write order, with failpoints at every write point.
  - **Spec:** [[openspec:owner-storage#Blob before graph]]; design D3.
  - **Proof:** n/a. Evidence: a crash-injection harness (1,000 iterations).
  - **Verify:** `cargo test --locked -p cz-store --features failpoints crash` → ok.
- [x] 2.7 Collect orphan blobs on open, under the write lock.
  - **Spec:** [[openspec:owner-storage#Orphan blobs are collected on open]].
  - **Proof:** n/a. Evidence: an orphan fixture test.
  - **Verify:** `cargo test --locked -p cz-store orphans` → ok.
- [x] 2.8 Add the retention sweep (`sweep_expired(now)`): delete the blob, shred the key, write `expiredAt`.
  - **Spec:** [[openspec:owner-storage#Retention expiry erases content only]]; design D4.
  - **Proof:** n/a. Evidence: sweep tests with an injected node clock.
  - **Verify:** `cargo test --locked -p cz-store retention` → ok.
- [x] 2.9 Add owner-requested erasure, with the `erase-not-owner` refusal for any other VID.
  - **Spec:** [[openspec:owner-storage#Owner-requested erasure]]; [[constraints#Right to erasure]].
  - **Proof:** n/a. Evidence: an erasure test (`ContentErased`, provenance kept) and a refusal-receipt test.
  - **Verify:** `cargo test --locked -p cz-store erasure` → ok.
- [x] 2.10 Test that structure is never deleted: a direct SQLite `DELETE` fails through the tiramemsu triggers, and as-of reads still see erased records.
  - **Spec:** [[openspec:owner-storage#Structure is never deleted]]; [[constraints#Tiramemsu never forgets]].
  - **Proof:** n/a. Evidence: the two tests.
  - **Verify:** `cargo test --locked -p cz-store never_forget` → ok.
- [x] 2.11 Add backup and restore as consistent units (snapshot at t plus every referenced blob), failing with `BackupIncomplete`.
  - **Spec:** [[openspec:owner-storage#Backups are consistent units]].
  - **Proof:** n/a. Evidence: a backup under concurrent load and a missing-blob restore test.
  - **Verify:** `cargo test --locked -p cz-store backup` → ok.
- [x] 2.12 Add the erasure log: append each admitted erasure request's signed bytes; restore re-applies the log before opening and fails on a tampered entry with `ErasureLogInvalid`.
  - **Spec:** [[openspec:owner-storage#Erasures survive restore]]; design D5.
  - **Proof:** n/a. Evidence: a pre-erasure backup restored with the log, and a tampered-log test.
  - **Verify:** `cargo test --locked -p cz-store erasure_log` → ok.

## 3. wasm32 host (`cz-store-opfs`)

- [x] 3.1 Add the OPFS host: `FileSystemSyncAccessHandle` as the exclusive lock, and a blob directory in OPFS.
  - **Spec:** [[openspec:owner-storage#Same storage behaviour on native and wasm32]]; design D6; [[constraints#WebAssembly host limits]].
  - **Proof:** n/a. Evidence: the crate builds for `wasm32-unknown-unknown`.
  - **Verify:** `cargo build --locked --target wasm32-unknown-unknown -p cz-store-opfs` → exit 0.
- [x] 3.2 Run the `cz-store` suite under `wasm-bindgen-test` in headless Chromium, and add it to `scripts/ci.sh`.
  - **Spec:** [[openspec:owner-storage#Same storage behaviour on native and wasm32]].
  - **Proof:** n/a. Evidence: the same test names pass on both hosts.
  - **Verify:** `wasm-pack test --headless --chrome crates/cz-store-opfs` → all passed.

## 4. did:webvh verification (`cz-identity`)

- [x] 4.1 Create the crate `cz-identity` (pure) and `WebvhLog::verify` for standard logs: SCID, entry-hash chain, `eddsa-jcs-2022` entry proofs, monotonic `versionTime`, witnesses.
  - **Spec:** [[openspec:identity-resolution#did:webvh logs are verified in full]]; design D17.
  - **Proof:** n/a. Evidence: the vendored did:webvh vectors, valid and invalid.
  - **Verify:** `cargo test --locked -p cz-identity vectors` → every vector matches its expected result.
- [x] 4.2 Enforce pre-rotation (`nextKeyHashes`), and make `OwnerLog::create` always commit to next keys.
  - **Spec:** [[openspec:identity-resolution#Pre-rotation is enforced]].
  - **Proof:** n/a. Evidence: a stolen-key fixture and an owner-creation test.
  - **Verify:** `cargo test --locked -p cz-identity prerotation` → ok.
- [x] 4.3 Add the adr:0023 extension: method version `did:webvh:1.0+credenza-composite-v1`, composite update keys, `credenza-composite-jcs-v1` entry and witness proofs with both halves required.
  - **Spec:** [[openspec:identity-resolution#Owner DIDs use the composite log extension]]; [[decisions#Composite did:webvh extension]].
  - **Proof:** n/a. Evidence: a creation test, a one-half-invalid fixture, and a standard log through the same verifier.
  - **Verify:** `cargo test --locked -p cz-identity composite` → ok.
- [x] 4.4 Add `key_at` and the fork and shrink checks against a stored log (`LogForked`).
  - **Spec:** [[openspec:identity-resolution#Logs never shrink or fork]]; design D15.
  - **Proof:** n/a. Evidence: shrink and fork fixtures.
  - **Verify:** `cargo test --locked -p cz-identity fork` → ok.
- [x] 4.5 Add the fuzz target `webvh_log`, registered in `fuzz/parsers.toml`.
  - **Spec:** [[openspec:identity-resolution#did:webvh logs are verified in full]].
  - **Proof:** n/a. Evidence: the nightly fuzz job.
  - **Verify:** `grep -c webvh_log fuzz/parsers.toml` → 1, and `cargo fuzz run webvh_log -- -max_total_time=60` → no crash.

## 5. Ingest pipeline (`cz-ingest`)

- [x] 5.1 Create the crate `cz-ingest`: `SignedMessage` decode (strict field set, 16 KiB, path depth 8, duplicate keys refused), plus the fuzz target `fuzz_message_decode`.
  - **Spec:** [[openspec:record-ingest#Messages are strict and bounded]]; design D19.
  - **Proof:** n/a. Evidence: golden `malformed/*.json` fixtures and the fuzz target.
  - **Verify:** `cargo test --locked -p cz-ingest decode` → ok; `grep -c fuzz_message_decode fuzz/parsers.toml` → 1.
- [x] 5.2 Add `CompiledInputs` and `TypeRules` (design D18), with test builders.
  - **Spec:** design D18; [[openspec:record-ingest#Data matches its declared type]].
  - **Proof:** n/a. Evidence: builder unit tests.
  - **Verify:** `cargo test --locked -p cz-ingest inputs` → ok.
- [x] 5.3 Bind data by CID and enforce size limits (1 MiB default, 64 MiB ceiling).
  - **Spec:** [[openspec:record-ingest#Data is bound by CID]]; design D11.
  - **Proof:** n/a. Evidence: mismatch and boundary-size tests.
  - **Verify:** `cargo test --locked -p cz-ingest data_cid` → ok.
- [x] 5.4 Check `dataFormat` against `dataFormats` (`data-format-mismatch`) and contexts against the type's `contexts`.
  - **Spec:** [[openspec:record-ingest#Data matches its declared type]].
  - **Proof:** n/a. Evidence: mismatch and undeclared-context fixtures.
  - **Verify:** `cargo test --locked -p cz-ingest data_type` → ok.
- [x] 5.5 Add `import_did`: an owner-only import of a did:webvh log or a `did:peer:2`, stored under `credenza:dids` with valid time.
  - **Spec:** [[openspec:record-ingest#Owners seed author DID documents]], [[openspec:identity-resolution#Resolved documents are stored with valid time]]; design D10, D14.
  - **Proof:** n/a. Evidence: valid, tampered and non-owner import fixtures, and a three-version `key_at` test.
  - **Verify:** `cargo test --locked -p cz-ingest import_did` → ok.
- [x] 5.6 Verify the author signature over `"credenza/message/v1\0" ‖ JCS(M)` against the key valid at node time, set `authorSigOk` and store the layer.
  - **Spec:** [[openspec:record-ingest#Author signature is verified once]]; design D9.
  - **Proof:** n/a. Evidence: composite vectors from `m0-hybrid-crypto` and a rotation fixture.
  - **Verify:** `cargo test --locked -p cz-ingest author_sig` → ok.
- [x] 5.7 Call `decide`/`route` and record `admittedUnder` from the witness.
  - **Spec:** [[openspec:record-ingest#Admission is recorded with the record]]; [[openspec:authorization-model#Admission carries a sound witness]].
  - **Proof:** inherited from M0 (`decide` soundness theorems). Evidence: the replay test in 7.1.
  - **Verify:** `cargo test --locked -p cz-ingest admission` → ok.
- [x] 5.8 Write record nodes and keep the signed message and author signature.
  - **Spec:** [[openspec:record-ingest#Record nodes are immutable]]; design D8.
  - **Proof:** n/a. Evidence: a statement snapshot before and after an update, and re-verification from the kept bytes.
  - **Verify:** `cargo test --locked -p cz-ingest record_node` → ok.
- [x] 5.9 Make re-ingest idempotent (`Existing`), and re-evaluate refusals on redelivery.
  - **Spec:** [[openspec:record-ingest#Re-ingest is idempotent]].
  - **Proof:** n/a. Evidence: triple-delivery and refusal-then-admit tests.
  - **Verify:** `cargo test --locked -p cz-ingest idempotent` → ok.
- [x] 5.10 Verify issuer proofs once (`accept_inbound`), storing `proofResult` layers and the set's `proofStrength`.
  - **Spec:** [[openspec:record-ingest#Issuer proofs are verified once at ingest]].
  - **Proof:** n/a. Evidence: W3C VC Data Integrity vectors and `accept` oracle cases through ingest.
  - **Verify:** `cargo test --locked -p cz-ingest issuer_proofs` → ok.
- [x] 5.11 Project only verified credentials, unless the type sets `allowUnverified` (then project and flag them).
  - **Spec:** [[openspec:record-ingest#Only verified credentials are projected]]; design D12.
  - **Proof:** n/a. Evidence: tamper and `allowUnverified` fixtures.
  - **Verify:** `cargo test --locked -p cz-ingest unverified` → ok.
- [x] 5.12 Project into `urn:cz:record:<cid>`, with valid time from content.
  - **Spec:** [[openspec:record-ingest#Projection into the record's named graph]], [[openspec:record-ingest#Valid time comes from content]]; design D13.
  - **Proof:** n/a. Evidence: quad-set equality against `cz-jsonld`, and `valid_at` view tests.
  - **Verify:** `cargo test --locked -p cz-ingest projection` → ok.
- [x] 5.13 Cascade supersede and retract to the record's graph only, never to child records.
  - **Spec:** [[openspec:record-ingest#Supersede and retract cascade to the graph]].
  - **Proof:** n/a. Evidence: as-of reads around the cascade transaction.
  - **Verify:** `cargo test --locked -p cz-ingest cascade` → ok.
- [x] 5.14 Write a refusal receipt for every rule id, including undecodable payloads.
  - **Spec:** [[openspec:record-ingest#Every refusal writes a receipt]].
  - **Proof:** n/a. Evidence: one test per rule id.
  - **Verify:** `cargo test --locked -p cz-ingest receipts` → ok, covering every rule id in the `RefusalRule` enum.
- [x] 5.15 Make ingest atomic: one tiramemsu transaction per message, checked by the failpoint harness shared with 2.6.
  - **Spec:** [[openspec:record-ingest#Ingest is atomic]].
  - **Proof:** n/a. Evidence: crash injection at every step.
  - **Verify:** `cargo test --locked -p cz-ingest --features failpoints atomic` → ok.
- [x] 5.16 Make ingest the only write path: no record constructor outside `cz-ingest`, and owner writes go through ingest.
  - **Spec:** [[openspec:record-ingest#Ingest is the only write path]].
  - **Proof:** n/a. Evidence: the `cargo public-api` check and an owner-write test.
  - **Verify:** `cargo test --locked -p cz-ingest write_path` → ok.
- [x] 5.17 Expose `Store`, `ingest` and `import_did` through the `credenza` facade, then regenerate the bindings and the API manifest.
  - **Spec:** [[openspec:language-bindings#Same API in every language]].
  - **Proof:** n/a. Evidence: `scripts/api-manifest` and `scripts/regen-check`.
  - **Verify:** `scripts/ci.sh --bindings` → `ci: all gates passed`.
  - **As built:** `scripts/ci.sh --bindings-only` → `ci: binding gates passed` (api-manifest 0 differences, secret-surface 0, `ran=570 mismatches=0` in all four languages, smoke ok, regen-check 0). The full `--bindings` run stops only at the `cargo deny` advisory RUSTSEC-2026-0459 (notes N7), which task 9.2 tracks; notes N10.

## 6. Differential replay

- [x] 6.1 Add a replay test that runs the M0 `decide`, `route` and `accept` corpora through `ingest`: each outcome (admit with witness, or refusal stage and rule) equals the oracle's expected result. Record any accepted difference in `lean/oracle/deviations.toml`, with a reason and an expiry.
  - **Spec:** [[openspec:record-ingest#Admission is recorded with the record]], [[openspec:differential-oracle#Scenario corpus]], [[openspec:differential-oracle#Deviations expire]]; design "Evidence".
  - **Proof:** refines the proven M0 model; no new theorems.
  - **Verify:** `cargo test --locked -p cz-ingest --test replay` → every case agrees, and `git diff --exit-code lean/oracle/deviations.toml` passes unless a deviation is recorded here.

## 7. Annotations

- [x] 7.1 Annotate the code implementing each `owner-storage` requirement with `@tg: implements:: [[openspec:owner-storage#<Requirement>]]`, adding `{confidence: partial}` where it applies.
  - **Spec:** the 13 `owner-storage` requirements.
  - **Proof:** n/a.
  - **Verify:** `tg trace owner-storage --gaps` → 13/13 implemented.
- [x] 7.2 Annotate the code implementing each `record-ingest` and `identity-resolution` requirement with `@tg: implements::`.
  - **Spec:** the 16 `record-ingest` and 5 `identity-resolution` requirements.
  - **Proof:** n/a.
  - **Verify:** `tg trace record-ingest --gaps` → 16/16 implemented; `tg trace identity-resolution --gaps` → 5 implemented.
- [x] 7.3 Annotate each scenario's test with `@tg: verifies:: [[openspec:<capability>#<Requirement>#<Scenario>]]` directly above the test.
  - **Spec:** all 79 scenarios of this change.
  - **Proof:** n/a.
  - **Verify:** `tg trace owner-storage --gaps`, `tg trace record-ingest --gaps` and `tg trace identity-resolution --gaps` → every requirement verified.

## 8. Docs and typed graph

- [x] 8.1 Record D1–D19 as `type: Decision` sections, with their options, `motivated_by::` edges and the constraints that bind them, in a new `tg.md/decisions-storage.md`.
  - **Spec:** design "Decisions".
  - **Proof:** n/a.
  - **Verify:** `tg cypher "MATCH (d:Decision) WHERE d.file CONTAINS 'decisions-storage' RETURN count(d)"` → 19.
- [x] 8.2 Add `owner-storage`, `record-ingest` and `identity-resolution` sections to `tg.md/architecture.md`, and list the three capabilities in its `openspec:` frontmatter.
  - **Spec:** proposal "Impact".
  - **Proof:** n/a.
  - **Verify:** `tg check` → all checks passed.
- [x] 8.3 Add glossary terms: Erasure log, Owner store, Data-subject key.
  - **Spec:** design D2, D5.
  - **Proof:** n/a.
  - **Verify:** `grep -c '^## Erasure log' tg.md/glossary.md` → 1.
- [x] 8.4 Run `tg check`, `tg ontology check` and `tg trace <capability> --gaps` for the three capabilities, and close every gap.
  - **Spec:** CLAUDE.md post-task checklist.
  - **Proof:** n/a.
  - **Verify:** all three commands report no problems.

## 9. Final gate

- [x] 9.1 `openspec validate m1-storage-ingest --strict` and `scripts/carve-check m1-storage-ingest` pass.
  - **Spec:** product-spec task 3.1.
  - **Proof:** n/a.
  - **Verify:** both exit 0, with `0 problem(s)`.
- [x] 9.2 `scripts/ci.sh` is green on macOS arm64 and Linux x86_64: fmt, clippy, tests, deny, the wasm32 build of the core crates, lake build, `policy-check --change m1-storage-ingest --strict` and the oracle.
  - **Spec:** [[openspec:build-toolchain#Single CI entry point]].
  - **Proof:** n/a.
  - **Verify:** the local run → `ci: all gates passed`; the GitHub `ci` run on the final commit → `success`.
  - **As built:** local `scripts/ci.sh` → `ci: all gates passed`; GitHub `ci` run 51316437969 on `c97c0e9` → `success` (macos-15 and ubuntu-24.04). The workflow now installs wasm-pack and uses Homebrew LLVM for wasm32 C on macOS.
