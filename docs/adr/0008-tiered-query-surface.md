---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# Tiered query surface: records API and named queries first, scoped raw queries later

## Context and Problem Statement

Exposing SPARQL, Cypher, Datalog, paths and vector search over TSP is the payoff of a graph store. It also invites inference leaks (joins, `COUNT`, `EXISTS`, timing) and denial of service. Read rights are granted on records, while queries range over triples.

## Considered Options

<option id="records-only" outcome="rejected">

A DWN-style records query only. It's safe, but the graph becomes invisible.

</option>

<option id="filtered-raw" outcome="rejected">

Raw queries for any reader, filtered by query rewriting. This is notoriously leaky.

</option>

<option id="tiered" outcome="chosen">

Three tiers:
1. A records API (`query`, `read`, `subscribe` by protocol path and filters).
2. Named, parameterized queries declared in protocols, reviewed by the owner, with fixed budgets.
3. Later: raw queries under a grant with `action: query`, run over a dataset restricted to the named graphs of readable records, excluding the default graph and system statements, with mandatory budgets.

</option>

## Decision Outcome

Chosen option: "tiered", shipping tiers 1 and 2 first. A grantee's view is clipped in transaction time to its grant's `validFrom`, unless the grant says `history: true`.

### Consequences

<consequence kind="good">

Leakage is decided when the protocol is designed, not at runtime.

</consequence>

<consequence kind="risk">

Tier 3 needs its own leak analysis (shared nodes like `did:` IRIs across graphs) before it ships.

</consequence>
