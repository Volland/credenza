---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# Milestones: M0 foundations, M1 embedded core, M2 TSP and relay, M3 agents and sync

## Context and Problem Statement

The decisions in ADRs 0002–0016 add up to a year of work. The first demo should show two agents, owned by two owners, exchanging protocol-governed messages through a relay, with the graph answering "who let this in, under which grant?".

## Considered Options

<option id="tsp-before-mcp" outcome="chosen">

- **M0.** Tiramemsu prerequisites, spikes, the Lean model of the authorization core, and the build and proof toolchain.
- **M1.** Embedded core with no network: protocol compiler, ingest pipeline, grants, policy stages 2–3, blob store, `eddsa-rdfc-2022` plus the PQ proof set.
- **M2.** `tsp_sdk`, VIDs, handshake, relay host, custody routing, stage-1 policy, mailbox.
- **M3.** `credenza-mcp`, relay ↔ owner sync, named queries.

</option>

<option id="mcp-first" outcome="rejected">

A local MCP before TSP. It would test nothing about custody or identity until a real second party exists.

</option>

## Decision Outcome

Chosen option: "tsp-before-mcp". Deferred past v1:
- SD-JWT, JOSE/COSE, `ecdsa-sd` and BBS
- scoped raw queries
- push forwarding
- multiple relays
- grant status lists
- A2A cards
- the DWN protocol converter

### Consequences

<consequence kind="good">

Every milestone ends in something runnable and checked against the Lean model.

</consequence>

<consequence kind="bad">

Agents can only use Credenza from M3 onward.

</consequence>
