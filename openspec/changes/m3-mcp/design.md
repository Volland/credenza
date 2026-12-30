# Design

## Context

Agents (a planner, a coding assistant, a chat client) need to act on an owner's store without holding owner keys and without a second store API. `credenza-mcp` is an MCP server on local stdio that is itself an agent VID: it speaks TSP to the owner's core or relay under a grant, like any remote party. Everything it does is admitted, audited and revocable through the machinery of `m1` and `m2`; nothing here changes a model or a proof.

## Goals / Non-Goals

**Goals**
- A fixed set of ten agent tools, each acting only under the agent's grant, and returning inbound content as untrusted data with provenance.
- Admin tools only behind `--allow-admin`, each call confirmed by a human and signed in the owner keystore signer, never in the MCP process.
- Grants requested and never self-issued; revocation cuts the agent off at its next call.

**Non-Goals**
- Streamable HTTP MCP or any network listener (adr:0020).
- Opening the owner file directly from the MCP process.
- A graphical keystore signer: v1 ships a CLI helper (D2).

## Decisions

All three open questions were settled with the recommended defaults on 2026-12-30; the owner may amend any of them while this change is open.

### D1. Carried from `product-spec`

The three decisions below were written with the capability and are unchanged: the MCP server is an agent VID speaking TSP, admin needs `--allow-admin` plus a human confirmation, and inbound content is untrusted data.

**The MCP server is an agent VID speaking TSP.** `credenza-mcp` has its own VID, keys and grant, and reaches stores only over TSP, even when the store runs on the same machine. It serves MCP only on stdio.

- motivated_by:: [[decisions#Agents as delegated VIDs]] {weight: primary}
- motivated_by:: [[decisions#TSP only]] {weight: primary}

<option id="mcp-as-agent-vid" outcome="chosen">

The agent is admitted exactly like any remote party. Its actions are auditable through `admittedUnder`, and revocation works.

</option>

<option id="mcp-embeds-core" outcome="rejected">

The MCP server opens the owner file directly. That bypasses relationship gating and grants, and it needs owner keys.

</option>

<option id="mcp-http" outcome="rejected">

Streamable HTTP MCP transport. A network listener is a second store API under ADR 0020.

</option>

**Admin tools exist only with `--allow-admin`, and every call is confirmed by a human.** Confirmation runs through MCP elicitation, or out of band in the owner keystore signer when elicitation is unavailable. The human sees the action, target, scope and the hash of the exact canonical message. Owner signing happens only in the owner keystore signer.

- motivated_by:: [[decisions#Agents as delegated VIDs]] {weight: primary}

<option id="confirm-then-keystore-sign" outcome="chosen">

The MCP process never holds owner keys, and a model cannot approve its own admin call.

</option>

<option id="pre-approved-admin-session" outcome="rejected">

A time-boxed admin session. A prompt-injected agent could do anything during the window.

</option>

**Inbound content is untrusted data with provenance.** Results put third-party content in `data`, under `untrusted: true`, next to server-authored provenance. Inbound bytes never reach tool descriptions or error messages.

- motivated_by:: [[decisions#Agents as delegated VIDs]]
- motivated_by:: [[decisions#Record plus projection]]

### D2. The owner keystore signer is a CLI helper

`credenza-signer` is a small command on the bindings that holds the owner's keys in the OS keystore, bootstraps its own local TSP relationship with the MCP process, and shows the confirmation (action, target, scope, hash of the canonical message). A menu-bar app can replace it later without changing the protocol.

<option id="cli-signer" outcome="chosen">

A CLI helper: cheapest to build and test, and it works over SSH and in CI.

</option>

<option id="menubar-signer" outcome="rejected">

A menu-bar app first: better prompts, but a UI to build and sign on three platforms before the first agent works.

</option>

### D3. The tool list is fixed

The ten tools are listed whatever the grant covers. `named_query` answers `UnknownQuery` or `NoAuthority` itself, as `m3-named-queries` specifies. Listing depends on `--allow-admin` only.

<option id="fixed-list" outcome="chosen">

A fixed list: "Agent tools are a fixed set" stays testable, and the server needs no grant lookup to answer `tools/list`.

</option>

<option id="list-by-grant" outcome="rejected">

List `named_query` only when the grant covers a named query: the list would change with a grant and leak that grant's shape to the model.

</option>

### D4. Agent VIDs are `did:peer:2` only

adr:0011 stands. adr:0014 and the requirement "The MCP server is an agent VID" were amended on 2026-12-30 to drop the `did:webvh` sub-identity option.

<option id="peer-only" outcome="chosen">

`did:peer:2`, created in the TSP handshake: no resolvable public identity for an agent.

</option>

<option id="webvh-sub" outcome="rejected">

Allow a `did:webvh` sub-identity: a public, resolvable agent identity that nothing needs in v1.

</option>


## Evidence and shape

### Rust shape

- **`credenza-mcp`** (binary): pinned Rust MCP SDK (P13).
  - Modules: `tools` (agent tools), `admin` (feature-gated at runtime by the CLI flag only), `confirm` (elicitation and out-of-band), `signer_client` (local TSP to the owner keystore signer), `provenance`.
  - It uses `cz-tsp` as a client and holds no `cz-store` dependency (checked by the binding-dependency style check).
- **Tool schemas:** JSON Schema files under `crates/credenza-mcp/schemas/`, with `additionalProperties: false` (which rejects `confirmed`).

### Evidence

- **MCP conformance tests with a scripted client:**
  - the tool list with and without `--allow-admin`;
  - unlisted tools;
  - refusal mapping;
  - ambiguous grants.
- **Confirmation:** a declined, timed-out and unavailable matrix, plus a hash-mismatch test in which the signer receives altered bytes.
- **Prompt injection:** a fixture corpus of malicious message bodies. The tests assert that no TSP message is sent as a result, and that the text appears only under `data`.
- **No direct store access:** a file-access trace test, socket enumeration (no listener), and an absent dependency on `cz-store`.
- **Revocation:** an end-to-end test that revokes, then checks that the next call is refused and that the subscription ends with `grant-revoked`.
- **Audit:** a query test listing records and refusal receipts by grant.

## Risks / Trade-offs

- **P13 is open.** The pinned Rust MCP SDK with elicitation is a prerequisite outside this repository; task 1.1 blocks the Rust tasks on it.
- **Prompt injection.** Inbound bytes are data only; the fixture corpus of malicious bodies is the evidence, not a proof.
- **Confirmation fatigue.** Every admin call is confirmed; there is deliberately no pre-approved session.
