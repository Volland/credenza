---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# Agents run under their own VIDs and grants; admin operations need human confirmation

## Context and Problem Statement

An LLM agent driving the core over MCP could, if it held owner keys, issue grants, rewrite policy or sign anything. Inbound messages are a prompt-injection path.

## Considered Options

<option id="agent-as-owner" outcome="rejected">

The MCP server signs with owner keys. It's convenient and dangerous.

</option>

<option id="delegated-only" outcome="rejected">

Agents get only delegated identities and no admin surface at all. Owners then need a separate tool for every admin task.

</option>

<option id="delegated-plus-confirmed-admin" outcome="chosen">

Each agent has its own VID (`did:peer` or a `did:webvh` sub-identity) and a grant VC, and its writes are admitted like any remote party's. Owner keys sit in a separate keystore (OS keychain, or non-extractable WebCrypto in wasm). Admin tools (install protocol, issue or revoke grant, change policy) exist only with `credenza-mcp --allow-admin`, and each call needs human confirmation (MCP elicitation or out-of-band).

</option>

## Decision Outcome

Chosen option: "delegated-plus-confirmed-admin". The agent tools are `send`, `pull`, `claim`, `ack`, `reply`, `write`, `query`, `read`, named queries and `request_grant`. Inbound content is returned as data with provenance (author VID, grant, verification status), never as instructions.

### Consequences

<consequence kind="good">

"What did my planner agent do?" is a query over `admittedUnder` its grant. Revoking it is one retraction.

</consequence>

<consequence kind="risk">

A2A-style agent cards, published as public `custody: node` records, are deferred.

</consequence>
