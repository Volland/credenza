# Tasks

## 1. Prerequisites

- [x] 1.1 PREREQUISITE, owner lean-tiramemsu maintainers, outside this repository: land and archive P14 (a Lean model of tiramemsu change sets: filter, cursor, merge, with statement ids as content hashes), and pin its commit here. Landed as `m3c-change-sets` in `../lean-tiramemsu`, commit `e5ae909dd63ccd56851c04c4f99a14798b2c5141` (not pushed yet).
  - **Spec:** design D7; `product-spec` task 2.5.
  - **Proof:** the P14 change's own theorems (`Tiramemsu.Model.Sync.export_mem`, `export_range_split`, `merge_idempotent`, `cursor_monotone` and the others of the spec `change-sets`). `Credenza.Sync` restates their `Stmt`/`ChangeSet` shape (design "Lean model") instead of importing it, so no `require` is added to `lean/lakefile.lean`.
  - **Verify:** `ls ../lean-tiramemsu/openspec/changes/archive | grep -c m3c-change-sets` → 1; `git -C ../lean-tiramemsu merge-base --is-ancestor e5ae909dd63ccd56851c04c4f99a14798b2c5141 HEAD` → exit 0.

- [x] 1.2 Confirm `m0-tiramemsu-contract` is archived (filtered export, filtered merge, composite signed bundles), so `[[openspec:tiramemsu-contract#…]]` links resolve.
  - **Spec:** proposal "Impact".
  - **Proof:** n/a (ordinary).
  - **Verify:** `ls -d openspec/changes/archive/*-m0-tiramemsu-contract` → one directory.

- [x] 1.3 Confirm `m2-relay-relationships`, `m2-mailbox` and `m2-tsp-identity` are archived: sync runs over TSP between the owner and node VIDs, and receipts come from the relay host.
  - **Spec:** proposal "M3 sequence".
  - **Proof:** n/a (ordinary).
  - **Verify:** `ls -d openspec/changes/archive/*-m2-*` → three directories.

## 2. Lean model (`Credenza.Sync`)

- [x] 2.1 `lean/src/Credenza/Sync.lean`: `Origin`, `Part`, `Op`, `Stmt`, `Merged`, `Side`, `ChangeSet`, the exports, `gateOpen`, `importCS` (refusals in the design's order, with `sync/ingest-check` after `sync/forbidden-part`), `merge`, `resolve`, `conflicts`, `partition` and `contentReadable`, with the erasure log in `Side`.
  - **Spec:** design "Lean model", D2, D3.
  - **Proof:** n/a (definitions).
  - **Verify:** `(cd lean && lake build Credenza)` → success.

- [x] 2.2 `#guard` tests for each scenario that is neither `Machine-checked` nor `Differential`, and the 15 requirements' entries in `lean/policy/theorem-index.toml` under their exact names.
  - **Spec:** [[openspec:proof-policy#Theorem index for proven requirements]].
  - **Proof:** n/a (index).
  - **Verify:** `(cd lean && lake build CredenzaTests && lake exe policy-check --change m3-sync)` → `0 violation(s)`, with the 30 theorems pending.

## 3. Proofs (`CredenzaProofs.Sync`)

- [x] 3.1 Partition safety: `export_excludes_owner_custody`, `relay_import_rejects_owner_custody`, `relay_never_holds_owner_custody`; and exports: `export_exact`, `relay_export_parts`, `owner_rejects_node_system`.
  - **Spec:** [[openspec:owner-sync#Owner-custody content never reaches the relay]]; [[openspec:owner-sync#Owner export to the relay is exact]]; [[openspec:owner-sync#Relay exports only node records and receipts]]
  - **Proof:** the theorems named.
  - **Verify:** `(cd lean && lake build CredenzaProofs)` → success; `lake exe policy-check --change m3-sync` no longer lists them as pending.

- [x] 3.2 Peer and key: `import_requires_peer`, `import_requires_peer_key`, `import_requires_valid_sig`.
  - **Spec:** [[openspec:owner-sync#Change sets travel only between owner and node VIDs over TSP]]; [[openspec:owner-sync#Import trusts exactly the peer's key]]
  - **Proof:** the theorems named.
  - **Verify:** `(cd lean && lake build CredenzaProofs)` → success; `lake exe policy-check --change m3-sync` no longer lists them as pending.

- [x] 3.3 Cursors and idempotence: `cursor_monotone`, `refused_import_unchanged`, `cursor_gap_refused`, `merge_idempotent`, `import_idempotent`.
  - **Spec:** [[openspec:owner-sync#Sync cursors advance only on committed merge]]; [[openspec:owner-sync#Sync replays are idempotent]]
  - **Proof:** the theorems named.
  - **Verify:** `(cd lean && lake build CredenzaProofs)` → success; `lake exe policy-check --change m3-sync` no longer lists them as pending.

- [x] 3.4 Conflicts and convergence: `conflict_only_node_records`, `system_never_conflicts`, `conflict_owner_wins`, `conflicts_have_evidence`, `converge`, `resolve_order_independent`.
  - **Spec:** [[openspec:owner-sync#Conflicts arise only on node-custody records]]; [[openspec:owner-sync#Owner origin takes precedence in conflicts]]; [[openspec:owner-sync#Owner and relay converge]]
  - **Proof:** the theorems named.
  - **Verify:** `(cd lean && lake build CredenzaProofs)` → success; `lake exe policy-check --change m3-sync` no longer lists them as pending.

- [x] 3.5 Erasure and delegation: `shred_propagates`, `shred_survives_replay`, `revoked_delegation_refuses`, `sync_before_revocation_stable`.
  - **Spec:** [[openspec:owner-sync#Erasure propagates through sync]]; [[openspec:owner-sync#Revoked node delegation stops sync]]
  - **Proof:** the theorems named.
  - **Verify:** `(cd lean && lake build CredenzaProofs)` → success; `lake exe policy-check --change m3-sync` no longer lists them as pending.

- [x] 3.6 Merge: `merge_preserves_valid`, `merge_records_origin`, `merge_rechecked`, `recheck_refusal_unchanged`; erasure log: `erasure_log_exported`, `restore_replays_erasures`.
  - **Spec:** [[openspec:owner-sync#Merge preserves valid time and origin]]; [[openspec:owner-sync#Merged statements pass the ingest checks]]; [[openspec:owner-sync#The erasure log reaches the relay]]
  - **Proof:** the theorems named.
  - **Verify:** `(cd lean && lake build CredenzaProofs)` → success; `lake exe policy-check --change m3-sync` no longer lists them as pending.

## 4. Oracle

- [x] 4.1 Register `sync-export`, `sync-import` and `sync-trace` in `lean/oracle/kinds.toml` with their buckets, add the JSON codecs and the case runner in `lean/tools/Oracle`, and write the 40 hand-written traces as a fixed corpus under `lean/oracle/cases/sync/`.
  - **Spec:** design "Oracle".
  - **Proof:** n/a (oracle).
  - **Verify:** `(cd lean && lake exe cz-oracle --self-test)` → every scenario of the 15 requirements has a case. Rust is red until 5.6, so commit with the Rust side.

## 5. Rust (`cz-sync`)

- [x] 5.1 Crate `cz-sync` with `partition` (`Part`, `part_of`) and the model types in `cz-model`, equal to the Lean ones.
  - **Spec:** design "Rust shape".
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test -p cz-sync partition`; `scripts/api-manifest` clean.

- [x] 5.2 `export`: `export_for_relay` and `export_for_owner` on the filtered export of `m0-tiramemsu-contract`, closures spanning the boundary excluded and reported, and the erasure log included.
  - **Spec:** [[openspec:owner-sync#Owner export to the relay is exact]]; D3.
  - **Proof:** refines tasks 3.1 and 3.6.
  - **Verify:** `cargo test -p cz-sync export`.
  - **Status:** the model-side export (`tests/export.rs`) and the store-backed export `cz_sync::store::{export_for_relay, export_for_owner}` (feature `store`, `tests/store_export.rs`) are done, on the part graphs of `m3-part-graphs`. Spanning closures are excluded and reported by tiramemsu's filtered export (`ChangeSet::excluded`). The store-backed test runs with `--features store`. The erasure log travels as `(urn:cz:erasure:<cid>, signedErasure, hex)` statements in `urn:cz:part:system`, written by `OwnerStore::erase` (and its replay), so the export carries it (D3; `the_erasure_log_is_in_the_export`).

- [x] 5.3 `import`: refusals in the Lean order, the ingest re-check of every statement (D2), and the merge with the cursor in one tiramemsu transaction.
  - **Spec:** [[openspec:owner-sync#Sync cursors advance only on committed merge]]; D2.
  - **Proof:** refines tasks 3.2, 3.3 and 3.6.
  - **Verify:** `cargo test -p cz-sync import`, including the crash-mid-merge scenario.
  - **Status:** `cz_sync::store::{import_change_set, import_with_blobs}` (feature `store`) run the gate, the peer check (caller), the cursor, the partition by graph and custody, the D2 re-check and one tiramemsu merge whose transaction also advances the peer cursor and attaches the blob keys. `recheck_records` is the real D2 re-check: it verifies each merged record's author signature against the author's stored DID document or one that came as a blob (any assertion method of those documents; the receiver cannot see which key was valid at first admission). `tests/store_export.rs` covers the merge, replay, owner-custody refusal, closed gate, failed re-check, cursor gap, crash inside the merge transaction, blobs and erasure. Origin numbers are fixed by role (owner 1, relay 2). Blob data travels through `m3-sync-blobs`.


- [x] 5.4 `conflicts`: `View::conflicts` evidence, and `tm:mergedFrom` provenance on every merged statement.
  - **Spec:** [[openspec:owner-sync#Owner origin takes precedence in conflicts]].
  - **Proof:** refines task 3.4.
  - **Verify:** `cargo test -p cz-sync conflicts`.
  - **Status:** `cz_sync::store::{conflicts, owner_value}` list the cross-origin conflicts of a store (both values, origins, valid time, transaction and instant, from tiramemsu's conflict inspection) and resolve each to the owner's value; `concurrent_edits_make_conflicts_and_both_sides_resolve_to_the_owner` shows both sides agree and keep the other value as history. The `tm:mergedFrom` link is tiramemsu's own virtual predicate on every merged statement; it is not re-tested here, and the evidence carries the origin and transaction of each statement.

- [x] 5.5 The delegation gate and the TSP payloads `credenza/sync/changeset/v1` and `credenza/sync/pull/v1`, wired through the relay host and the owner core; no other transport carries change sets.
  - **Spec:** design D1; [[openspec:owner-sync#Revoked node delegation stops sync]].
  - **Proof:** refines task 3.5.
  - **Verify:** `cargo test -p credenza-relay --test sync` and `cargo test -p cz-core --test sync`.
  - **Status:** `cz_sync::store::Endpoint` (`answer_pull`, `accept`) checks the gate, the TSP sender, the peer's composite key (`cz_crypto::bundle::verify_bundle`: exactly the pinned key signs, no downgrade) and the partition, then imports with the blobs; `Relay::{sync_accept, sync_answer_pull, sync_gate_open}` run it as the owner's single writer with the gate read from the node delegation (`cz_grants::node_delegation_valid`), and `cz_core::sync::custody_of` gives the owner core's classifier from the compiled inputs. As for the mailbox, the host exposes methods the TSP loop calls with the authenticated sender; no other entry carries a change set.

- [x] 5.6 Differential run: the three kinds through the oracle, traces with drop, duplicate and reorder, ending in a full exchange; add the lean-oracle test to the `ci.sh` oracle step.
  - **Spec:** the `Differential` scenarios of the 15 requirements.
  - **Proof:** refinement: Rust and the Lean model agree on every generated and recorded case.
  - **Verify:** `cargo test -p cz-sync --locked lean_oracle` → 0 disagreements.

## 6. Docs

- [x] 6.1 `tg.md/decisions-sync.md` for D1–D7 with typed edges, glossary entries (`Change set`, `Relay partition` if missing) and a pointer from `tg.md/architecture.md`.
  - **Spec:** proposal "Impact".
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg check` and `tg ontology check` → clean.

## 7. Gates

- [x] 7.1 `openspec validate m3-sync --strict`, `scripts/carve-check m3-sync` and `scripts/spec-lean-consistency m3-sync` pass.
  - **Spec:** `product-spec` task 3.7.
  - **Proof:** n/a (ordinary).
  - **Verify:** each exits 0 with `0 problem(s)` / `missing=0`.

- [x] 7.2 `lake exe policy-check --change m3-sync --strict` passes, and `tg trace owner-sync --gaps` shows no gap for the 15 requirements.
  - **Spec:** proof policy.
  - **Proof:** all 30 theorems.
  - **Verify:** exit 0 with no pending entry of this change.
  - **Status:** `lake exe policy-check --change m3-sync --strict` exits 0 (`0 violation(s); 81 indexed requirements; 81 proven requirement(s); 0 pending`), and `tg trace owner-sync --gaps` reports `18 requirements: 18 implemented, 18 verified, 18 documented` (the 15 of `m3-sync` and the 3 added by `m3-sync-blobs`).

- [x] 7.3 `scripts/ci.sh` is green and the GitHub `ci` run on the final commit succeeds.
  - **Spec:** [[openspec:build-toolchain#Single CI entry point]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `gh run list` shows `success` for `ci` and `bindings`.
  - **Status:** `scripts/ci.sh` exit 0 locally (macOS arm64) and the GitHub `ci` run succeeded on `macos-15` and `ubuntu-24.04` for commit `9fee642`; the archive commit that follows changes only OpenSpec and tg.md files, and its own `ci` run is checked before the change is archived.
