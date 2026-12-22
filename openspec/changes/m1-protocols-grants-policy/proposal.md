# Proposal

## Why

`m1-storage-ingest` stores signed messages and runs the proven M0 `decide`, but only with compiled inputs built by tests. An owner cannot yet install a protocol, issue or revoke a grant, or write a policy. This change adds the three documents that say what may be written and by whom, and compiles each into exactly the model value `decide` and `route` take. It is the second M1 change.

## What Changes

- **protocol-definitions:** owner-signed JSON-LD protocol documents, identified by URI plus content hash.
  - Types carry custody, retention, data formats, contexts, `$actions`, a closed SHACL subset, request/response pairs and named predicates.
  - Install validates each document and compiles it to the M0 `Protocol`.
  - New versions apply to new messages only. A custody downgrade needs an explicit owner override.
  - The system protocols are built in.
- **grant-lifecycle:** `CredenzaGrant` credentials under `urn:credenza:context:grants:v1`, stored under `credenza:grants` and compiled to the M0 `Grant`.
  - Attenuation is checked when a grant is written.
  - Chains are presented inline on first contact.
  - Revocation is one transaction over the whole subtree and records `revokedBy`.
  - Writes made under a grant that is later revoked are kept and flagged.
  - Relay grants arrive as holder-signed evidence.
  - In M1, a grant whose issuer is not known locally is refused.
- **policy-records:** an owner-signed JSON-LD policy under `urn:credenza:context:policy:v1`.
  - It compiles to the M0 `Policy` with a deny-only language, so policy can only restrict.
  - Admission rules (stage 2) see the verified payload, and post-admission effects (stage 3) never refuse.
  - It carries the relationship and delegation settings, which default to `ownerApproved`, `nodeMayAccept false`, a 24 h cooldown and `maxDepth 3`.

The requirements were carved from `product-spec` unchanged (`scripts/carve-check m1-protocols-grants-policy`).

## M1 sequence

Second of three M1 changes: `m1-storage-ingest` → **`m1-protocols-grants-policy`** → `m1-records-api`. It depends on `m1-storage-ingest` (design D25) and on the archived M0 changes.

## Capabilities

### New Capabilities

- `protocol-definitions` (13 of its 14 requirements; named queries go to `m3-named-queries`). Ordinary capability: the compiler's output feeds the proven M0 model, and "Compilation to the Lean protocol model" is checked differentially against Lean through the `decide` kind.
- `grant-lifecycle` (all 15 requirements). Ordinary capability: the chain, attenuation and revocation rules are the M0 critical path, already proven (`authorization-model`). This change derives the model `Grant` from credentials and is checked through the `decide` and `visible` kinds.
- `policy-records` (12 of its 14 requirements; the two stage-1 envelope requirements go to `m2-relay-relationships`, design D28). Ordinary capability: restrict-only and `Policy.wf` are proven in M0. Compiled policies are compared with Lean through `decide`, which returns `wf` (design D26).

### Modified Capabilities

None. `authorization-model`, `pinned-jsonld` and `hybrid-signatures` are used, not changed. The two built-in contexts are pin-manifest data, and no requirement of those capabilities changes.

## Impact

**ADRs realized:**
- adr:0003 (custody per protocol);
- adr:0005, as amended by adr:0024 (ingest is the single enforcement path; accepted 2026-12-22 for this change);
- adr:0006 (grants as VCs);
- adr:0009 (restrict-only policy);
- adr:0019 (relay grants).

No ADR is contradicted.

**Docs (tg.md):**
- `[[decisions#Layered protocols]]`, `[[decisions#Single enforcement path]]`, `[[decisions#Node VID and custody]]`, `[[decisions#Grants as VCs]]`, `[[decisions#Relay grants]]` and `[[decisions#Restrict-only policy]]`.
- New `protocol-definitions`, `grant-lifecycle` and `policy-records` sections in `tg.md/architecture.md`.
- The design decisions are recorded as `type: Decision` sections.

**Binding constraints:**
- `[[constraints#W3C Verifiable Credentials and Data Integrity]]`
- `[[constraints#JSON-LD context resolution]]`
- `[[constraints#JSON canonicalization]]`
- `[[constraints#Post-quantum primitives]]`
- `[[constraints#Tiramemsu never forgets]]`

**Requirements added:**
- `protocol-definitions`: `[[openspec:protocol-definitions#Protocol identity is URI plus hash]]`, `[[openspec:protocol-definitions#Protocols are owner-signed records]]`, `[[openspec:protocol-definitions#Protocol documents are validated at install]]`, `[[openspec:protocol-definitions#Structure and actions follow DWN semantics]]`, `[[openspec:protocol-definitions#Compilation to the Lean protocol model]]`, `[[openspec:protocol-definitions#Custody is declared per type]]`, `[[openspec:protocol-definitions#Retention is declared per type]]`, `[[openspec:protocol-definitions#Open inboxes still need a relationship]]`, `[[openspec:protocol-definitions#Request and response pairs]]`, `[[openspec:protocol-definitions#Shapes use a closed SHACL subset]]`, `[[openspec:protocol-definitions#Named predicates are bounded queries]]`, `[[openspec:protocol-definitions#New versions apply to new messages only]]`, `[[openspec:protocol-definitions#System protocols are built in]]`
- `grant-lifecycle`: `[[openspec:grant-lifecycle#Grants are CredenzaGrant credentials]]`, `[[openspec:grant-lifecycle#Grants are stored under credenza:grants]]`, `[[openspec:grant-lifecycle#Grant ingest yields the model grant]]`, `[[openspec:grant-lifecycle#Attenuation is checked when a grant is written]]`, `[[openspec:grant-lifecycle#Messages reference grants by hash]]`, `[[openspec:grant-lifecycle#First contact presents the chain inline]]`, `[[openspec:grant-lifecycle#Revocation is a recorded retraction]]`, `[[openspec:grant-lifecycle#Writes under a revoked grant are kept and flagged]]`, `[[openspec:grant-lifecycle#Revocation removes read access immediately]]`, `[[openspec:grant-lifecycle#Node delegation is a grant]]`, `[[openspec:grant-lifecycle#Relay grants are issued by authors]]`, `[[openspec:grant-lifecycle#Grant requests need owner approval]]`, `[[openspec:grant-lifecycle#Grant use is traceable]]`, `[[openspec:grant-lifecycle#Relay grants are admitted as evidence]]`, `[[openspec:grant-lifecycle#Unresolvable issuers are refused]]`
- `policy-records`: `[[openspec:policy-records#Policy is an owner-signed record]]`, `[[openspec:policy-records#Policy versions supersede and are judged at node time]]`, `[[openspec:policy-records#Policy compiles to the model policy]]`, `[[openspec:policy-records#Envelope rules must be envelope-observable]]`, `[[openspec:policy-records#Policy has no allow rules]]`, `[[openspec:policy-records#Named predicates are computed by the core]]`, `[[openspec:policy-records#Admission rules see the verified payload]]`, `[[openspec:policy-records#Every refusal is recorded]]`, `[[openspec:policy-records#Post-admission effects never refuse]]`, `[[openspec:policy-records#Retention overrides only shorten]]`, `[[openspec:policy-records#Policy sets relationship and delegation settings]]`, `[[openspec:policy-records#Absent policy is the empty policy]]`

**Code:** new crates:
- `cz-protocol` (documents, validation, compiler, shapes, predicates);
- `cz-grants` (credentials, attenuation at write, revocation, presentations);
- `cz-policy` (documents, compiler, `wf`).

The built-in system protocol documents are added, `cz-core` gains the facts and post-effects modules, and the `credenza` facade and the bindings follow the API manifest.

**Prerequisites outside this repository:**

| # | What | Owner | Proof of landing |
|---|---|---|---|
| — | W3C SHACL test suite at a pinned commit of `w3c/data-shapes` | W3C | commit recorded in `crates/cz-protocol/tests/shacl/PINS` (task 1.2) |

No tiramemsu, TSP or lean-tiramemsu prerequisite: the tiramemsu pin of `m1-storage-ingest` suffices.

**Dependencies:** `m1-storage-ingest` crates; M0 crates `cz-model`, `cz-authz`, `cz-crypto` and `cz-jsonld`; a SHACL subset evaluator written in-repo over `cz-jsonld` datasets, so no new external crate.

**Rollback:** greenfield; revert the change.

## Non-goals

- Named queries and their budgets: `m3-named-queries`.
- Evaluating stage-1 envelope rules (rate, size, quota, block list): `m2-relay-relationships`, once envelopes exist.
- Grant requests and admin tools reached by agents over MCP: `m3-mcp`. Here, requests are records the owner approves through the local API.
- Re-checking merged statements (adr:0024): `m3-sync`.
- Grant status lists and selective disclosure (adr:0015).
