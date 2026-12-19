---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# Owner core is the canonical replica; the relay is a partial peer synced by signed change sets over TSP

## Context and Problem Statement

Each owner has at least two writers: the relay (`custody: node` ingest) and the owner's embedded core (drained mailbox, protocols, grants, policy). Decrypted `custody: owner` content must never reach the relay.

## Considered Options

<option id="relay-authoritative" outcome="rejected">

The relay is canonical and the local file is a cache. This breaks custody, and offline agents can't write.

</option>

<option id="full-multi-master" outcome="rejected">

Every replica holds everything. This breaks custody.

</option>

<option id="asymmetric-partial" outcome="chosen">

The owner core holds everything. The relay holds system protocols (owner-authored only), `custody: node` record graphs and receipts. Sync runs between the owner VID and the node VID over TSP as tiramemsu `export_changes` wrapped in signed bundles, imported under a trust policy naming exactly that peer's key.

</option>

## Decision Outcome

Chosen option: "asymmetric-partial". Conflicts are possible only on `custody: node` records. They surface through `View::conflicts` with origin evidence and are resolved by origin precedence (owner over node). v1 has one relay per owner, with origins per node VID so that more relays can be added later.

### Consequences

<consequence kind="bad">

This needs **filtered `export_changes`** (by named-graph set) in tiramemsu. Peer sync is file-wide today. It's a prerequisite in M0.

</consequence>

<consequence kind="good">

System records can't conflict, because only the owner originates them.

</consequence>
