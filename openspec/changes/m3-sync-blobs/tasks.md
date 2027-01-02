# Tasks

## 1. Wire

- [x] 1.1 `credenza/sync/blob/v1` and `wantBlobs` in `credenza/sync/pull/v1`: strict decode, canonical encode, the sender check.
  - **Spec:** [[openspec:owner-sync#Blobs travel with the change set that references them]]
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test -p cz-sync wire` → pass.

## 2. Store

- [x] 2.1 Blob offers from the exported statements and blob import (decrypt, CID check, store, key statement) in `cz-store` and `cz-sync::store`.
  - **Spec:** [[openspec:owner-sync#Blobs travel with the change set that references them]]; [[openspec:owner-sync#Owner-custody blobs are never offered]]
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test -p cz-sync --features store blobs` → pass.

- [x] 2.2 Erasure reaches the relay's copy: replay of the erasure log destroys the carried key.
  - **Spec:** [[openspec:owner-sync#Erasure reaches the relay's blob copy]]
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test -p cz-sync --features store erasure` → pass.

## 3. Re-check

- [x] 3.1 The D2 re-check over stored DID documents and record data, replacing the caller's callback.
  - **Spec:** [[openspec:owner-sync#Merged statements pass the ingest checks]]
  - **Proof:** refines `m3-sync` task 3.6.
  - **Verify:** `cargo test -p cz-sync --features store recheck` → pass.

## 4. Gates

- [x] 4.1 `tg.md` decisions, `openspec validate m3-sync-blobs --strict`, `tg check`, `tg ontology check`, `scripts/ci.sh`.
  - **Spec:** n/a.
  - **Proof:** n/a (ordinary).
  - **Verify:** each exits 0.
