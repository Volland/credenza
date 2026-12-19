---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# One tiramemsu file per owner VID, with an embeddable core

## Context and Problem Statement

DWN gives each DID one logical store, replicated on the nodes it chooses. Credenza stores data in tiramemsu, an embedded graph database with no network server and one writer per file. We need to decide what a Credenza node is and what the unit of tenancy is.

## Considered Options

<option id="file-per-owner" outcome="chosen">

One tiramemsu file per owner VID. `credenza-core` (protocols, policy, storage) is an embeddable library, native and wasm32. The relay is a thin multi-tenant service that hosts one core instance per owner file and terminates TSP.

</option>

<option id="shared-file" outcome="rejected">

One shared file with named graphs per tenant. Every tenant's writes would queue behind one writer, isolation would depend on policy code being bug-free, and per-tenant erasure and sync would have to be carved out of a shared file.

</option>

<option id="library-only" outcome="rejected">

Library only: each agent embeds its own file and a relay is just another agent. Nothing can receive while the owner is offline. This option is still possible as a deployment of the chosen design.

</option>

## Decision Outcome

Chosen option: "file-per-owner", because writes don't contend across tenants, erasure and sync become per-file operations, isolation is physical, and the same core runs in the agent and in the relay.

### Consequences

<consequence kind="good">

Tiramemsu's fork, merge, peer sync and crypto-shredding all work at file level and apply directly.

</consequence>

<consequence kind="bad">

The relay must manage thousands of files (open on demand, LRU of handles, per-file backup) and keep its own system file for routing and quotas. Queries across tenants are impossible by design.

</consequence>

## More Information

Realized by the `cz-*` workspace layout and the relay host. Related: [0003](0003-node-vid-and-custody-per-protocol.md), [0010](0010-asymmetric-partial-replication.md).
