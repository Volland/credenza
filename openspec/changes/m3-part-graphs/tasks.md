# Tasks

## 1. Store

- [ ] 1.1 `PartGraph` and `assert_in` in `cz-store`; the store's own writes (`store.rs`, `graph.rs`) use it; layout version raised.
  - **Spec:** [[openspec:owner-storage#Every statement is in the graph of its part]]
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test -p cz-store` → pass, including the guard test.

- [ ] 1.2 Migration at open, idempotent.
  - **Spec:** [[openspec:owner-storage#Stores written before the part graphs are migrated on open]]
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test -p cz-store migrate` → pass (open twice).

## 2. Ingest and relay

- [ ] 2.1 `cz-ingest` (did, grants, mailbox, pipeline, project, relationships) uses `assert_in`.
  - **Spec:** [[openspec:owner-storage#Every statement is in the graph of its part]]
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test -p cz-ingest` → pass.

- [ ] 2.2 `credenza-relay` system writes and refusal receipts use `assert_in`.
  - **Spec:** [[openspec:owner-storage#Every statement is in the graph of its part]]
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test -p credenza-relay` → pass.

## 3. Docs and gates

- [ ] 3.1 `tg.md` decision and glossary entries; `tg check` and `tg ontology check` clean; `openspec validate m3-part-graphs --strict` passes; `scripts/ci.sh` green.
  - **Spec:** n/a.
  - **Proof:** n/a (ordinary).
  - **Verify:** each exits 0.
