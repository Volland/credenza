---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# Relay node VID with a delegation VC, and custody declared per protocol

## Context and Problem Statement

TSP seals each message to the receiver VID's key. If the relay is the endpoint for an owner VID, it must hold that VID's private keys. If it doesn't, it can only store opaque ciphertext and can't validate protocols, verify credentials, index the graph or answer queries.

## Considered Options

<option id="custodial" outcome="rejected">

The relay holds owner VID keys. It can do everything, but it becomes a honeypot, and "your data, your keys" stops being true.

</option>

<option id="blind-intermediary" outcome="rejected">

The relay is a pure TSP intermediary that stores sealed envelopes and applies only envelope policy. It's private, but nothing can run while the owner is offline.

</option>

<option id="node-vid-delegation" outcome="chosen">

The relay has its own node VID. The owner issues it a delegation VC (a grant, ADR 0006) naming the protocols the node may read and process. Each protocol declares `custody: node | owner`. `node` messages are sealed to the node VID, then validated, projected and queryable on the relay. `owner` messages are routed (TSP nested mode) to the owner VID as opaque mailbox entries and processed by the owner's embedded core.

</option>

## Decision Outcome

Chosen option: "node-vid-delegation", because owner keys never reach the relay, the relay can still serve shared and public data and offline policy, and revoking the delegation VC cuts the node off going forward.

### Consequences

<consequence kind="good">

The same ingest pipeline (one crate) runs both on the relay and in the embedded core.

</consequence>

<consequence kind="risk">

A mistyped `custody` on a protocol exposes payloads to the relay. Protocol review and a policy that pins custody per protocol URI mitigate this.

</consequence>

## More Information

The Lean model proves that relay ingest of a `custody: owner` message yields only a receipt (see the M0 `authorization-model` spec).
