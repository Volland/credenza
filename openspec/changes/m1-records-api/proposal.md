# Proposal

## Why

After the first two M1 changes, an owner store admits and enforces records, but nobody can read them back. Record queries are where confidentiality is won or lost: a grantee must see exactly the records the proven authorization model makes visible, and nothing about the rest, including counts, order, cursors and errors. This change adds tier 1 of queries (`query`, `read`, local `subscribe`), proves it in Lean first, and exposes the records API in every language. It is the last M1 change.

## What Changes

- **record-queries (tier 1):**
  - `query` with filters, `asOf` (valid time) and `asAt` (transaction time), paged by `(addedAt, id)` key cursors.
  - `read` by id, with a uniform `NotFound`.
  - Local subscriptions.
  - Responses are computed as `eval ∘ viewSet`, so they depend only on the grantee view.
- **Lean model:** a new verified module `Credenza.Query`, with 19 theorems in `CredenzaProofs.Query` indexed against the twelve requirements.
- **Oracle:** new kinds `query-view`, `query-noninterference` and `query-subscribe`, with generators and a Lean corpus.
- **Rust:** a new crate `cz-query` whose evaluation code takes only a `GranteeView`. The records API is added to the `credenza` facade and the bindings.

The requirements were carved from `product-spec` unchanged (`scripts/carve-check m1-records-api`).

## M1 sequence

Third and last M1 change: `m1-storage-ingest` → `m1-protocols-grants-policy` → **`m1-records-api`**. Its Lean tasks (groups 2–4) can start at once. Its Rust tasks need both earlier changes (design D10).

## Capabilities

### New Capabilities

- `record-queries` (12 of its 15 requirements; the three named-query requirements go to `m3-named-queries`). **Critical path:** every requirement has a `Machine-checked` scenario naming its theorems and a `Differential` scenario run by `cz-oracle`. The Lean model is in design D9.

### Modified Capabilities

None. `authorization-model` (`visible`) and `differential-oracle` (new kinds only, in the registered format) are used, not changed.

## Impact

**ADRs realized:**
- adr:0007 (tiered queries; tier 1 here);
- adr:0006 (grants bound what queries see);
- adr:0001 (node time orders records).

No ADR is contradicted.

**Docs (tg.md):**
- `[[decisions#Tiered queries]]`, `[[decisions#Lean-guided specification]]` and `[[decisions#Record plus projection]]`.
- A new `record-queries` section in `tg.md/architecture.md`.
- The design decisions are recorded as `type: Decision` sections.

**Binding constraints:**
- `[[constraints#Tiramemsu never forgets]]` (transaction-time travel);
- `[[constraints#WebAssembly host limits]]` (OPFS stores answer queries in the browser).

**Requirements added:** `[[openspec:record-queries#Query results are visible to the caller]]`, `[[openspec:record-queries#Every visible match is returned]]`, `[[openspec:record-queries#Owner queries see every present record]]`, `[[openspec:record-queries#Read hides existence]]`, `[[openspec:record-queries#Responses depend only on the grantee view]]`, `[[openspec:record-queries#Pagination is stable under appends]]`, `[[openspec:record-queries#Valid time selects with asOf]]`, `[[openspec:record-queries#Transaction-time travel never revives access]]`, `[[openspec:record-queries#Grant start clips query results]]`, `[[openspec:record-queries#Revocation ends query access]]`, `[[openspec:record-queries#Subscriptions deliver exactly the visible admissions]]`, `[[openspec:record-queries#Invalid requests are rejected before evaluation]]`.

**Code:**
- Lean: `lean/src/Credenza/Query/`, `lean/CredenzaProofs/Query/`, the oracle kinds in `lean/oracle/kinds.toml` and the corpus in `lean/oracle/cases/query/`.
- Rust: the crate `cz-query`, the `credenza` facade, and the bindings (API manifest).

**Prerequisites outside this repository:** none.

**Dependencies:** `m1-storage-ingest` and `m1-protocols-grants-policy` (for the Rust tasks); M0 `cz-model` and `cz-authz`; Lean, Mathlib and Batteries at the pinned versions.

**Rollback:** greenfield; revert the change.

## Non-goals

- Named queries, their language and budgets: `m3-named-queries`.
- Remote subscriptions delivered over TSP: `m2-mailbox`.
- Timing side channels: responses are value-equal, not time-equal (design D7).
- An `includeRetracted` flag: owners use `asAt` (design D8).
