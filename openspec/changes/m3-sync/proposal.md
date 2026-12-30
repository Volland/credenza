# Proposal

## Why

The owner's file and the relay's file hold one history for the relay partition, but nothing yet moves it between them. Today tiramemsu peer sync exports a whole file, which would put owner-custody content on the relay. This change builds the partitioned, signed, gap-free sync between the owner VID and its node VID over TSP, with deterministic conflict handling, erasure that propagates and survives replay, and a gate on the owner's node delegation.

## What Changes

- **owner-sync (critical path), whole capability:** thirteen requirements carved from `product-spec` unchanged, plus two added here:
  - **Merged statements pass the ingest checks** (adr:0024): the receiver re-runs its protocol, shape, predicate, grant and policy checks on every merged statement, refusing the whole change set with `sync/ingest-check`.
  - **The erasure log reaches the relay:** the owner's signed erasure requests travel in the change set and come back on restore.
- **Crate `cz-sync`** (export, import, partition, conflicts) and the Lean model `Credenza.Sync` with 30 theorem signatures; oracle kinds `sync-export`, `sync-import` and `sync-trace`.

The seven open questions were settled on 2026-12-30 with the recommended defaults (design D1–D7). They may be amended while this change is open.

## M3 sequence

One of the three M3 changes, next to `m3-named-queries` (archived) and `m3-mcp`.

## Capabilities

### Modified Capabilities

- `owner-sync` (15 requirements added, 13 carved and 2 new). **Critical path** (adr:0017): each has a `Machine-checked` scenario naming its theorems and a `Differential` scenario run by `cz-oracle`.

## Non-goals

- More than one node VID per owner, version vectors, and sync with agents.
- Any change to tiramemsu: filtered export, filtered merge and the signed bundle belong to `m0-tiramemsu-contract`.

## Impact

**ADRs realized:** adr:0010 (partial replication, origin precedence), adr:0007 (never forget), adr:0020 (TSP only), adr:0003 (node delegation), adr:0016 (composite bundles), adr:0024 (ingest as the single path, re-checked on merge) and adr:0017. None is amended.

**Docs touched:** a new `tg.md/decisions-sync.md` for D1–D7.

**Requirements added:** all fifteen under `owner-sync`; names are those of `product-spec`, plus `[[openspec:owner-sync#Merged statements pass the ingest checks]]` and `[[openspec:owner-sync#The erasure log reaches the relay]]`.

**Code:** Lean `lean/src/Credenza/Sync.lean` and `lean/CredenzaProofs/Sync.lean`; Rust crate `cz-sync`; oracle kinds `sync-export`, `sync-import`, `sync-trace` and their corpus.

**Prerequisites outside this change (both open):**
- P14: a Lean model of tiramemsu change sets in `../lean-tiramemsu`, with statement ids as content hashes (D7).
- `m0-tiramemsu-contract`: filtered export, filtered merge, composite signed bundles. Its spec links `[[openspec:tiramemsu-contract#…]]` resolve only after it archives.
