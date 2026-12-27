# Proposal

## Why

After `m2-relay-relationships`, a relay holds an offline owner's messages and only related correspondents can write, but nothing delivers what arrived. Agents and owner devices cannot page through new mail, acknowledge it, share work between competing consumers, or learn that a request timed out. This change adds the mailbox: an at-least-once, per-owner delivery log over the receipts ingest already writes. It is the third and last M2 change.

## What Changes

- **mailbox (critical path):**
  - One sequence per owner file: an entry's sequence is the tiramemsu transaction number that wrote it. Sequence numbers can have gaps, for example from grant and lease writes.
  - Exactly one entry per accepted arrival, and duplicates are idempotent. Order is FIFO per sender only. Entries are never removed: acks, retention and erasure change only `acked` and `blob`.
  - `pull` returns the visible entries after a cursor. It now takes a **filter** by protocol and sender, applied after `mayPull`, and paging with the same filter loses nothing.
  - `ack` of one entry or `upTo` a sequence, with `process`. The first permitted ack counts, and `until-ack` payloads are released.
  - Exclusive **leases** for competing consumers, held in the tiramemsu volatile table. A lease now **ends when its grant is revoked**, not only when it expires (new requirement).
  - Requests time out at their deadline as one `timedOut` entry, and late or unmatched replies are refused. A refused arrival gets a receipt but no entry.
  - A subscription ends when its grant is revoked. Owner-custody entries stay opaque on the relay, and only the owner may pull them.
  - On the relay, an **unfetched owner-custody payload expires** after the relay setting `unfetchedTtl` (default 30 days). The entry and its receipt remain (new requirement).

The six open questions were settled with the owner on 2026-12-27 and recorded in `product-spec` first. Two requirements are new and two gained the filter. All 16 then moved to this change unchanged (`scripts/carve-check m2-mailbox`).

## M2 sequence

The last of the three M2 changes: `m2-tsp-identity` → `m2-relay-relationships` → **`m2-mailbox`**. Both earlier changes are archived. The Lean tasks can start at once. The Rust tasks build on `cz-ingest` receipts, the relay's tenant pool, its subscription leases and the TSP facade.

## Capabilities

### New Capabilities

- `mailbox` (all 16 requirements). **Critical path** (adr:0017): every requirement has a `Machine-checked` scenario naming its theorems (30 in all, design "Capability model") and a `Differential` scenario run by `cz-oracle` through kind `mailbox-trace`. Delivery bugs lose or duplicate mail silently, so the operation log is specified and proven in Lean before any Rust.

### Modified Capabilities

None. The protocol-definitions deadline and the grant-lifecycle revocation rule are used as they stand. Agent access ("Revoking the agent's grant cuts it off", still in `product-spec`, M3) is now consistent with this change's lease release.

## Non-goals

- Push notifications for new entries. M2 has pull and subscribe. Content-free push wake tokens are in tsp-messaging, and their delivery hooks wait for a later change.
- Notifying the original requester of a timeout over TSP (settled 2026-12-27: only the owner's mailbox gets the entry).
- Named queries over the mailbox (`m3-named-queries`), and syncing receipts between owner and relay (`m3-sync`).
- Agent access through MCP (`m3-mcp`). This change only provides the operations its tools will call.

## Impact

**ADRs realized:** adr:0012 (mailbox delivery semantics, including `pull(after, filter, limit)`), adr:0007 (receipts in the graph, blobs deleted on ack or TTL) and adr:0017 (Lean-guided specification). None is amended.

**Bound by:**
- `[[decisions#Mailbox delivery]]`, `[[decisions#Receipts and blobs]]`, `[[decisions#Grants as VCs]]` and `[[decisions#Lean-guided specification]]`.
- `[[constraints#Tiramemsu single writer]]`, which makes the transaction number a total order per owner file.
- `[[constraints#Tiramemsu never forgets]]`, which means entries are never removed.
- `[[constraints#Right to erasure]]`, which means payloads are deleted while receipts stay.
- `[[decisions-relay#Subscriptions hold leases in the owner file]]`: subscribe reuses those leases.

**Docs touched:** a new `Mailbox` section in `tg.md/architecture.md`, and `tg.md/glossary.md` (`Mailbox entry`, `Mailbox sequence`, `Lease`). The design's decisions go in a new `tg.md/decisions-mailbox.md`.

**Requirements added:** `[[openspec:mailbox#The mailbox sequence is the transaction number]]`, `[[openspec:mailbox#Every accepted arrival has exactly one entry]]`, `[[openspec:mailbox#Duplicate arrivals are idempotent]]`, `[[openspec:mailbox#Order is FIFO per sender only]]`, `[[openspec:mailbox#Pull returns visible entries after the cursor]]`, `[[openspec:mailbox#Paging from the last sequence loses nothing]]`, `[[openspec:mailbox#Ack keeps the receipt and applies retention]]`, `[[openspec:mailbox#Ack up to a cursor covers only what the acker may ack]]`, `[[openspec:mailbox#Leases are exclusive and expire at node time]]`, `[[openspec:mailbox#Leases end when their grant is revoked]]`, `[[openspec:mailbox#Requests time out at their deadline]]`, `[[openspec:mailbox#Late and unmatched replies are refused]]`, `[[openspec:mailbox#Refused arrivals get a receipt but no entry]]`, `[[openspec:mailbox#Subscriptions end when their grant is revoked]]`, `[[openspec:mailbox#Owner-custody entries stay opaque on the relay]]`, `[[openspec:mailbox#Unfetched owner-custody payloads expire on the relay]]`.

**Code:**
- Lean: `lean/src/Credenza/Mailbox/`, `lean/CredenzaProofs/Mailbox/`, oracle kind `mailbox-trace` and its corpus.
- Rust: a new core crate `cz-mailbox` (no I/O, builds for wasm32), with hooks in `cz-ingest` (arrival, revocation), `cz-store` (blob release), `credenza-relay` (tick, `unfetchedTtl`, subscribe) and the `credenza` facade and bindings.

**Prerequisites outside this repository:** none left. P11 leases landed in tiramemsu v0.15.1, pinned at `67d546c` by `m2-relay-relationships` task 1.3 (product-spec task 2.2).
