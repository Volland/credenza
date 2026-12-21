---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# TSP is the only protocol between parties

## Context and Problem Statement

Credenza runs as an embedded core (native, wasm32, mobile, Node, Python) and as a relay hosting many cores. Owners, relays, peers and agents exchange writes, queries, grants, receipts and change sets. A second API next to TSP (REST, gRPC, GraphQL, WebSocket JSON) would need its own authentication, its own authorization path and its own replay protection, and it would bypass the envelope stage, relationships and author binding that the decision core proves.

## Considered Options

<option id="tsp-only" outcome="chosen">

Every exchange between two parties is a TSP message between their VIDs: owner ↔ relay, peer ↔ store, agent ↔ store, relay ↔ owner sync, queries and their results, grants and revocations, receipts. TSP messages may travel over any TSP transport (HTTPS, WebSocket, QUIC, local loopback); the carrier is not an API.

</option>

<option id="tsp-plus-rest" outcome="rejected">

TSP for messages, plus a REST API for queries and administration. Familiar to developers, but it is a second trust path that the proofs do not cover.

</option>

<option id="local-direct" outcome="rejected">

TSP only for traffic that leaves the device; local apps call the core with owner authority. Simple, but every local app becomes an owner and ADR 0014's agent isolation is lost.

</option>

## Decision Outcome

Chosen option: "tsp-only", with these rules:

- **No second API.** No crate exposes an HTTP, gRPC or other request/response API for store operations. Relay HTTP endpoints, if any, only carry TSP envelopes.
- **Local adapters are parties.** The MCP server (`credenza-mcp`) and any app built on the bindings act under their own agent VID and talk to the store over TSP, in-process loopback included; an in-process call into the core through the bindings is not communication, but it carries no owner authority except the owner's own app holding the owner keystore (ADR 0014).
- **Exceptions, carrying no store content:** DID resolution for `did:web` and `did:webvh` uses HTTPS as those methods require; mobile platform push (APNs, FCM) carries only an opaque wake token.

### Consequences

<consequence kind="good">

One authentication and authorization path for everything: every request passes relationship gating, envelope policy, author binding and the proven `decide`.

</consequence>

<consequence kind="bad">

Tooling that expects REST (dashboards, curl) needs a TSP client; the bindings and `credenza-mcp` must ship one.

</consequence>

<consequence kind="risk">

Queries over TSP inherit TSP's message size and latency; large result sets need paging in the query protocol (ADR 0008, M3).

</consequence>

## More Information

Refines [0011. VID methods and TSP stack](0011-vid-methods-and-tsp-stack.md) and [0014. Agents as delegated VIDs](0014-agents-as-delegated-vids.md). Checked in M0 by the dependency-feature check of `build-toolchain` and by `[[openspec:language-bindings#No transport in bindings]]`.

Reviewed by Volodymyr Pavlyshyn on 2026-12-21 and accepted as written: `m0-bindings` exposes no network API in any binding, and the dependency-feature check (`HTTP client slips in`) enforces it.
