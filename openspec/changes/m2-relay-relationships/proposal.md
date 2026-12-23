# Proposal

## Why

`m2-tsp-identity` lets parties exchange TSP messages, but nothing hosts an owner who is offline, and nothing stops a stranger from writing. This change adds the relay host and the relationship lifecycle.
- **Relay host:** one host serves many owners, each in its own file, with no owner key, isolated tenants and quotas on the envelope.
- **Relationships:** a stranger becomes a correspondent only through an authenticated TSP relationship, accepted under the owner's policy.
- **Stage-1 policy:** it runs on envelopes before decryption.

It is the second M2 change.

## What Changes

- **relay-host:**
  - One core instance per owner file plus a system file of routing, quotas, registry and tombstones; owner files open on demand.
  - Onboarding over TSP with a node delegation grant; node-custody processing bounded by that grant.
  - Envelope-stage quotas, counting refused messages too.
  - Custody routing that implements M0 `route`.
  - The relay never holds owner keys; tenants are isolated.
  - Consistent per-owner backups and crash recovery.
  - Export and offboarding, which leave only a keyed tombstone.
  - Node acceptance forms a node-VID relationship.
- **relationships (critical path):**
  - A per-peer closed state machine proven in Lean: authenticated control messages only, acceptance by mode (`auto`, `vpGated`, `ownerApproved`).
  - Owner or delegated-node approval, cancel and its cascade, decline cooldowns, absolute blocks, idempotence and nested relationships.
  - One receipt per event; accepted peers are exactly the admission relationships of `decide`.
- **policy-records (stage 1):** rate limits in node-time windows, and size, quota and block list at the envelope.

The requirements were carved from `product-spec` unchanged (`scripts/carve-check m2-relay-relationships`).

## M2 sequence

Second of three M2 changes: `m2-tsp-identity` → **`m2-relay-relationships`** → `m2-mailbox`. The Lean tasks for relationships can start at once. The Rust tasks need `m2-tsp-identity` (design D16).

## Capabilities

### New Capabilities

- `relay-host` (all 16 requirements). Ordinary capability: custody routing refines the proven M0 `route`, checked through the `route` kind.
- `relationships` (all 14 requirements). **Critical path:** each requirement has a `Machine-checked` scenario naming its theorems (21 in all, design "Capability model"), and a `Differential` scenario run by `cz-oracle` (kinds `relationship-step`, `relationship-trace` and `relationship-admission`).
- `policy-records` (the remaining 2 requirements, stage 1). Ordinary capability: envelope rules are compiled and checked for `Policy.wf` in `m1-protocols-grants-policy`; here they run on the relay.

### Modified Capabilities

None.

## Impact

**ADRs realized:**
- adr:0002 (file per owner VID);
- adr:0003 and adr:0010 (node VID and custody, no owner keys on the relay);
- adr:0009 (restrict-only policy, stage 1);
- adr:0012 (relay as host);
- adr:0019 (relay grants).

No ADR is contradicted. One constraint conflict is recorded: the offboarding tombstone against `[[constraints#Right to erasure]]` (design D7).

**Docs (tg.md):**
- `[[decisions#File per owner VID]]`, `[[decisions#Node VID and custody]]` and `[[decisions#Restrict-only policy]]`.
- New `relay-host` and `relationships` sections in `tg.md/architecture.md`.
- The design decisions are recorded as `type: Decision` sections, with D7's `-contradicts` edge.

**Binding constraints:**
- `[[constraints#Right to erasure]]`
- `[[constraints#Tiramemsu single writer]]`
- `[[constraints#Tiramemsu never forgets]]`
- `[[constraints#TSP wire protocol]]`

**Requirements added:**
- `relay-host`: `[[openspec:relay-host#One core instance per owner file]]`, `[[openspec:relay-host#The system file holds only routing, quotas and registry]]`, `[[openspec:relay-host#Owners onboard over TSP with a node delegation]]`, `[[openspec:relay-host#Node-custody processing is bounded by the delegation grant]]`, `[[openspec:relay-host#Owner files open on demand]]`, `[[openspec:relay-host#Quotas are enforced at the envelope stage]]`, `[[openspec:relay-host#Custody routing implements route]]`, `[[openspec:relay-host#The relay never holds owner keys]]`, `[[openspec:relay-host#Tenants are isolated]]`, `[[openspec:relay-host#System protocols are owner-authored only]]`, `[[openspec:relay-host#Per-owner backups are consistent]]`, `[[openspec:relay-host#Crash recovery keeps write order]]`, `[[openspec:relay-host#Owners can export and leave]]`, `[[openspec:relay-host#Node acceptance forms a node-VID relationship]]`, `[[openspec:relay-host#Refused messages count toward the message quota]]`, `[[openspec:relay-host#Offboarded owners leave only a tombstone]]`
- `relationships`: `[[openspec:relationships#Relationship state is a closed machine per peer]]`, `[[openspec:relationships#Control messages must be authenticated]]`, `[[openspec:relationships#An event moves only its own peer]]`, `[[openspec:relationships#Outbound requests complete only on the peer's accept]]`, `[[openspec:relationships#Inbound requests follow the acceptance mode]]`, `[[openspec:relationships#VP-gated acceptance requires a verified presentation]]`, `[[openspec:relationships#Pending requests are approved or declined]]`, `[[openspec:relationships#Cancel ends a relationship immediately]]`, `[[openspec:relationships#Declined peers wait out a cooldown]]`, `[[openspec:relationships#Blocked VIDs never reach accepted]]`, `[[openspec:relationships#Duplicate control messages are idempotent]]`, `[[openspec:relationships#Nested relationships require an accepted outer relationship]]`, `[[openspec:relationships#Accepted peers are exactly the admission relationships]]`, `[[openspec:relationships#Every relationship event is recorded at node time]]`
- `policy-records`: `[[openspec:policy-records#Rate limits use node-time windows]]`, `[[openspec:policy-records#Size, quota and block list at the envelope]]`

**Code:**
- Lean: `lean/src/Credenza/Relationship/`, `lean/CredenzaProofs/Relationship/`, and the oracle kinds and corpus.
- Rust: the crates `cz-relationship` and `credenza-relay` (system file, quota, tombstone, backup and routing modules), and stage-1 evaluation in `cz-core`.

**Prerequisites outside this repository:**

| # | What | Owner | Proof of landing |
|---|---|---|---|
| P11 (M2 part) | tiramemsu volatile table with expiring entries (leases), for open-on-demand owner files | tiramemsu maintainers | archived tiramemsu change, commit pinned in `tiramemsu.lock` |

**Dependencies:** `m2-tsp-identity` (`cz-tsp`, `cz-resolve`, `cz-push`); the M1 crates; Lean, Mathlib and Batteries at the pinned versions.

**Rollback:** revert the change. Owner stores keep working locally; only the relay goes away.

## Non-goals

- Mailbox pull, ack, retention on the relay and remote subscriptions: `m2-mailbox`.
- Owner-sync and the merge re-check of adr:0024: `m3-sync`.
- Notifying the owner of failed VP-gated requests (receipt only, design D14).
- Full erasure of offboarded owners (design D7).
