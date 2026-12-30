# Proposal

## Why

Owners want agents (a planner, a coding assistant, a chat client) to read and write their store, without handing them owner keys and without a second store API. `credenza-mcp` is an MCP server on local stdio that is itself an agent VID: it speaks TSP to the owner's core or relay under a grant, so it is admitted, audited and revocable like any remote party. This change builds it, with admin tools behind a flag and a human confirmation, and owner signing kept in a separate keystore signer.

## What Changes

- **agent-access (ordinary), whole capability:** the thirteen requirements carved from `product-spec` unchanged except one wording fix: the agent VID is `did:peer:2` only (D4).
  - The MCP server is an agent VID, served on local stdio only, with store access over TSP.
  - Ten fixed agent tools act under the agent's grant; inbound content is returned as untrusted data with provenance.
  - Admin tools need `--allow-admin` and a human confirmation of every call; owner signing stays in the owner keystore signer.
  - Grants are requested and never self-issued; revoking the grant cuts the agent off; agent actions are auditable.
- **Crates:** `credenza-mcp` (binary, pinned Rust MCP SDK) and `credenza-signer` (CLI keystore signer on the bindings).

The three open questions were settled on 2026-12-30 with the recommended defaults (design D2–D4). They may be amended while this change is open. adr:0014 was amended to match D4.

## M3 sequence

One of the three M3 changes, next to `m3-named-queries` (archived) and `m3-sync`. Its `named_query` tool sends the request `m3-named-queries` provides.

## Capabilities

### Modified Capabilities

- `agent-access` (13 requirements added). Ordinary: conformance, confirmation-matrix, prompt-injection, no-direct-store-access, revocation and audit tests are the evidence.

## Non-goals

- Streamable HTTP MCP or any listener, and opening the owner file from the MCP process.
- A graphical keystore signer, and agent cards as public records.

## Impact

**ADRs realized:** adr:0014 (agents as delegated VIDs, amended by D4), adr:0020 (TSP only), adr:0003 and adr:0021 (owner keys never reach agents). adr:0011 is unchanged.

**Docs touched:** a new `tg.md/decisions-mcp.md` for D1–D4.

**Requirements added:** all thirteen under `agent-access`, with names unchanged (`scripts/carve-check m3-mcp`).

**Code:** crates `credenza-mcp` and `credenza-signer`, JSON Schema files under `crates/credenza-mcp/schemas/`.

**Prerequisites outside this repository:** P13, an MCP revision with elicitation and a pinned Rust MCP SDK (`product-spec` task 2.4). Still open.
