# Tasks


## 1. Prerequisites

- [ ] 1.1 PREREQUISITE, owner MCP maintainers, outside this repository: P13 (an MCP revision with elicitation, and a pinned Rust MCP SDK).
  - **Spec:** design "Risks"; `product-spec` task 2.4.
  - **Proof:** n/a (external).
  - **Verify:** exact SDK version recorded in this change's design before task 3.1 starts.

- [ ] 1.2 Confirm `m3-named-queries`, `m2-mailbox`, `m2-relay-relationships` and `m2-tsp-identity` are archived: the tools call what they provide.
  - **Spec:** proposal "M3 sequence".
  - **Proof:** n/a (ordinary).
  - **Verify:** `ls -d openspec/changes/archive/*-m3-named-queries openspec/changes/archive/*-m2-*` → four directories.


## 2. Keystore signer

- [ ] 2.1 `credenza-signer`: the CLI helper that holds owner keys in the OS keystore, its own local TSP relationship bootstrap with the MCP process, and the confirmation screen (action, target, scope, hash of the canonical message).
  - **Spec:** design D2; [[openspec:agent-access#Owner signing stays in the owner keystore]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test -p credenza-signer`; a test sends altered bytes and the signer refuses on the hash mismatch.


## 3. MCP server

- [ ] 3.1 `credenza-mcp` skeleton on the pinned SDK: stdio only, agent VID and keys in the OS keystore on first run, `cz-tsp` as a client, and no `cz-store` dependency.
  - **Spec:** [[openspec:agent-access#The MCP server is an agent VID]]; [[openspec:agent-access#MCP is served on local stdio only]]; [[openspec:agent-access#Store access goes over TSP]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test -p credenza-mcp identity`; the binding-dependency style check passes; socket enumeration shows no listener.

- [ ] 3.2 The ten agent tools with JSON Schemas (`additionalProperties: false`) and the grant-bound calls, including `request_grant` and `named_query` (D3: the list is fixed).
  - **Spec:** [[openspec:agent-access#Agent tools are a fixed set]]; [[openspec:agent-access#Tools act under the agent's grant]]; [[openspec:agent-access#Grants are requested, never self-issued]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test -p credenza-mcp tools` with a scripted client: tool list, unlisted tool (`-32601`), refusal mapping, ambiguous grants.

- [ ] 3.3 Provenance and the data rule: third-party content only under `data` with `untrusted: true` beside server-authored provenance, never in tool descriptions or errors.
  - **Spec:** [[openspec:agent-access#Inbound content is returned with provenance]]; [[openspec:agent-access#Inbound content is data, never instructions]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test -p credenza-mcp injection` over the malicious-body fixture corpus: no TSP message is sent as a result.

- [ ] 3.4 Admin tools behind `--allow-admin`, confirmation through elicitation or out of band in the signer, and the declined, timed-out and unavailable matrix.
  - **Spec:** [[openspec:agent-access#Admin tools require allow-admin]]; [[openspec:agent-access#Every admin call needs human confirmation]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test -p credenza-mcp admin`.

- [ ] 3.5 Revocation and audit: the next call after a revoke is refused and the subscription ends with `grant-revoked`; a query lists records and refusal receipts by grant.
  - **Spec:** [[openspec:agent-access#Revoking the agent's grant cuts it off]]; [[openspec:agent-access#Agent actions are auditable]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test -p credenza-mcp revocation audit`.


## 4. Docs

- [ ] 4.1 `tg.md/decisions-mcp.md` for D1–D4 with typed edges, and a pointer from `tg.md/architecture.md`.
  - **Spec:** proposal "Impact".
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg check` and `tg ontology check` → clean.


## 5. Gates

- [ ] 5.1 `openspec validate m3-mcp --strict` and `scripts/carve-check m3-mcp` pass.
  - **Spec:** `product-spec` task 3.9.
  - **Proof:** n/a (ordinary).
  - **Verify:** each exits 0 with `0 problem(s)`.

- [ ] 5.2 `tg trace agent-access --gaps` shows no gap for the 13 requirements: each has an implementing annotation and a verifying test.
  - **Spec:** [[openspec:build-toolchain#Single CI entry point]].
  - **Proof:** n/a (ordinary).
  - **Verify:** no `✗` line for `agent-access`.

- [ ] 5.3 `scripts/ci.sh` is green and the GitHub `ci` run on the final commit succeeds.
  - **Spec:** [[openspec:build-toolchain#Single CI entry point]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `gh run list` shows `success` for `ci` and `bindings`.
