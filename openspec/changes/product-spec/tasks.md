# Tasks

This change is spec-only: its tasks review the specs, settle open questions and carve requirements into the milestone changes that implement them. Implementation tasks (Lean-first ordering, `@tg:` annotations, theorem-index entries, oracle kinds) belong to each carving change and follow `openspec/config.yaml`. Every task below has a Spec, Proof and Verify line like the M0 changes.

## 1. Review

- [x] 1.1 Review each of the thirteen capability specs against its ADRs (proposal, "New Capabilities" table): every ADR rule is a requirement or a stated non-goal.
  - **Spec:** proposal "Capabilities"; design "Cross-cutting invariants".
  - **Proof:** n/a (review). Evidence: a review note per capability in the change's PR, listing ADR rule → requirement name.
  - **Verify:** `grep -c '^### Requirement:' openspec/changes/product-spec/specs/*/spec.md` → every capability ≥ 8; review notes merged. As built: there are no PRs, so the review notes are `openspec/changes/product-spec/review.md` (one ADR rule → requirement table per capability, from four independent reviewers, each finding checked against the ADR and spec text). Requirements per capability: 12–15. Eleven findings were fixed in the specs (among them duplicates writing nothing, late replies refused, deterministic query budgets, one inner-message field set and signing input, kept author signatures, per-type `dataFormats` and `contexts` with the new requirement "Data matches its declared type", the ML-DSA-65 envelope signature, `NodeVidOffDomain`, old suites still verifiable). Ten that need a decision became tagged open questions (43 in all), and the proposal now names the two disagreements with ADRs (grant verification clock vs adr:0011, agent DID method adr:0011 vs adr:0014). `carve-check --baseline` refreshed: 176 requirements, 0 problems.
- [x] 1.2 Review the four critical-path capabilities (`relationships`, `mailbox`, `record-queries`, `owner-sync`) for the Lean rules: every requirement has a `Machine-checked` and a `Differential` scenario, and every theorem a scenario names has a signature in design.md.
  - **Spec:** `openspec/config.yaml` rules `specs` (critical path) and `design` (Lean model first).
  - **Proof:** n/a. Evidence: the consistency script below.
  - **Verify:** `scripts/spec-lean-consistency product-spec` (the same check run for M0) → `missing=0 unknown_theorem=0`. As built: M0 had no such script (its designs are not laid out per capability), so it was written here and runs in `scripts/ci.sh` over every open change. A capability is critical path when its design section has a `#### Lean model`; each requirement needs a `Machine-checked` and a `Differential` scenario, each theorem named before "holds" needs a `theorem` signature in that Lean model, and each Differential scenario must name a kind declared in the `#### Oracle` subsection. Result: 4 capabilities, 56 requirements, 98 signatures (every one named by a scenario), `missing=0 unknown_theorem=0 unknown_kind=0`. Seeded fixtures `missing-differential`, `unknown-theorem` and `unknown-kind` each fail naming the problem.
- [x] 1.3 Review the cross-cutting invariants (design) once across all capabilities: never forget, TSP only, owner keys never on the relay, refusals always recorded, node time for authorization.
  - **Spec:** design "Cross-cutting invariants".
  - **Proof:** n/a. Evidence: each invariant lists the requirements that carry it; a missing carrier is a finding.
  - **Verify:** every invariant row in design.md names ≥ 1 requirement that exists (`grep -F` per name → found). As built: `scripts/spec-lean-consistency product-spec` resolves each carrier (`capability#Requirement` in the change's specs, `[[openspec:…]]` in openspec/specs): 10 invariants, 41 carriers, `unknown_carrier=0`; fixture `unknown-carrier` fails naming the carrier.
- [x] 1.4 Settle each open question in design.md: answer it in the design, or move it to the carving change that owns it, with an owner.
  - **Spec:** design "Open questions".
  - **Proof:** n/a.
  - **Verify:** design "Open questions" lists only items with an owner and a target change. As built: the one question M0 answered (X-Wing in `tsp_sdk`, spike S2, adr:0022) became a tsp-messaging decision; the other 33 are tagged `**→ <carving change>** (owner: Volodymyr Pavlyshyn)` in their capability's list, each assigned to the change that carves the requirements it affects (or that must settle it first), and the closing "Open Questions" section is now an index by carving change instead of a second copy. None was answered here: each is the product owner's decision when its change is proposed.

## 2. Prerequisites

- [ ] 2.1 PREREQUISITE, owner OpenWallet Foundation TSP maintainers, outside this repository: P10 (`tsp_sdk` relationship control messages, nested and routed modes) at a pinned version.
  - **Spec:** proposal P10; `tsp-messaging`, `relationships`.
  - **Proof:** n/a (external). Evidence: spike S2 report from `m0-hybrid-crypto`.
  - **Verify:** exact `tsp_sdk` version recorded in the proposal table before `m2-tsp-identity` starts.
- [x] 2.2 PREREQUISITE, owner tiramemsu maintainers, outside this repository: P11 (volatile table with expiring entries; per-subject crypto-shredding). As built: there is no `tiramemsu.lock`; the pin lives in the workspace `Cargo.toml`. Shredding was in the M1 pin `360167bd` (`m1-storage-ingest` task 1.1). Leases came with tiramemsu v0.15.1, pinned at `67d546c` by `m2-relay-relationships` task 1.3 (archived tiramemsu change `2026-12-26-add-volatile-leases`), before `m2-mailbox` starts.
  - **Spec:** proposal P11; `owner-storage`, `mailbox`.
  - **Proof:** n/a (external). Evidence: archived tiramemsu changes.
  - **Verify:** commits pinned in `tiramemsu.lock` before `m1-storage-ingest` (shredding) and `m2-mailbox` (leases) start.
- [ ] 2.3 PREREQUISITE, owner upstream or Credenza: P12 (`did:webvh` resolver returning the verified log with entry times). Needed from M1: owner-seeded DID documents use the same log verifier (decided 2026-12-22).
  - **Spec:** proposal P12; `identity-resolution`.
  - **Proof:** n/a. Evidence: did:webvh test vectors pass.
  - **Verify:** resolver version or in-repo crate recorded before `m2-tsp-identity` starts.
- [ ] 2.4 PREREQUISITE, owner MCP maintainers: P13 (MCP revision with elicitation, pinned Rust MCP SDK).
  - **Spec:** proposal P13; `agent-access`.
  - **Proof:** n/a (external).
  - **Verify:** versions recorded before `m3-mcp` starts.
- [ ] 2.5 PREREQUISITE, owner lean-tiramemsu maintainers, outside this repository: P14 (Lean model of tiramemsu change sets: filter, cursor, merge).
  - **Spec:** proposal P14; `owner-sync`.
  - **Proof:** the P14 change's own theorems, imported by `Credenza.Sync`.
  - **Verify:** archived change in `../lean-tiramemsu`, commit pinned, before `m3-sync` starts.

## 3. Carving

Each carving task creates the milestone change, moves its requirements there unchanged (same names, same scenarios), and deletes them from this change. Names must not change: code and tests will cite them.

- [x] 3.1 Carve `m1-storage-ingest` (`owner-storage`, `record-ingest`).
  - **Spec:** design "Carving map", rows for `m1-storage-ingest`.
  - **Proof:** n/a. Evidence: requirement names in the new change equal the carving-map rows.
  - **Verify:** `openspec validate m1-storage-ingest --strict` and `openspec validate product-spec --strict` → valid; `scripts/carve-check m1-storage-ingest` → every listed requirement present exactly once across the two changes. As built (2026-12-22): the owner settled the three questions first (erasure log replayed on restore, owner-seeded DID documents, 64 MiB `maxSize` ceiling), which added owner-storage "Erasures survive restore" and record-ingest "Owners seed author DID documents" and moved the four did:webvh log requirements of identity-resolution into M1. That brought owner DID creation into M1, so adr:0023 was accepted and identity-resolution "Owner DIDs use the composite log extension" added. 34 requirements carved (13 owner-storage, 16 record-ingest, 5 identity-resolution); 145 remain. `--baseline` now keeps the fingerprints of carved requirements, and spec-lean-consistency resolves invariant carriers in other open changes.
- [x] 3.2 Carve `m1-protocols-grants-policy` (`protocol-definitions`, `grant-lifecycle`, `policy-records` stages 2–3).
  - **Spec:** design "Carving map".
  - **Proof:** n/a. Evidence: as 3.1.
  - **Verify:** as 3.1 for `m1-protocols-grants-policy`. As built (2026-12-22): the owner settled the eight questions first. Ingest is the single enforcement path (adr:0024, amending adr:0005; merge re-check left to m3-sync). Custody downgrade needs `allowCustodyChange`. Grant context `urn:credenza:context:grants:v1`. Revocations record `revokedBy`. Relay grants arrive as holder-signed evidence (new requirement). Policy is JSON-LD under `urn:credenza:context:policy:v1`. Settings default to `ownerApproved`, `nodeMayAccept false`, 24 h and `maxDepth 3` (new requirement). Unknown issuers are refused with `issuer-unresolvable` in M1 (new requirement). 40 requirements carved (13 protocol-definitions, 15 grant-lifecycle, 12 policy-records); 108 remain. Named queries stay for m3-named-queries, and the two stage-1 envelope requirements for m2-relay-relationships.
- [x] 3.3 Carve `m1-records-api` (`record-queries` tier 1). Critical path: the change must order its tasks Lean first.
  - **Spec:** design "Carving map"; design `record-queries` Lean model.
  - **Proof:** the carved `Machine-checked` scenarios move with their theorem signatures into the new change's design.
  - **Verify:** as 3.1; `lake exe policy-check --change m1-records-api` lists every carved theorem as pending. As built (2026-12-22): the owner settled the three questions first. Timing is out of scope for v1. A watchdog firing returns `InternalError { incident }`. There is no `includeRetracted` flag. 12 requirements carved (record-queries tier 1, with local subscriptions); the three named-query requirements stay for m3-named-queries. The new design keeps the Lean model with the request types fixed (including `named`) and the 19 tier-1 theorem signatures. `policy-check --change m1-records-api` lists all twelve as pending, and spec-lean-consistency checks the change as critical path.
- [x] 3.4 Carve `m2-tsp-identity` (`identity-resolution`, `tsp-messaging`).
  - **Spec:** design "Carving map".
  - **Proof:** n/a.
  - **Verify:** as 3.1. As built (2026-12-22): the owner settled the six questions first. Grants verify at their proof's `created` time, bounded by receipt (I3 revised; adr:0011 holds, no amendment). Witnesses are optional and off by default. Route entries use the Credenza-defined `CredenzaTSPRoute`. Browser carriers resume with a streaming `fetch` and a `Last-Event-ID` header (new requirement). Push lives in a third allowlisted crate, `cz-push`. The chunk window is a relay setting (1–60 min). 24 requirements carved (9 identity-resolution, 15 tsp-messaging); 73 remain.
- [x] 3.5 Carve `m2-relay-relationships` (`relay-host`, `relationships`, `policy-records` stage 1). Critical path for `relationships`.
  - **Spec:** design "Carving map".
  - **Proof:** as 3.3 for `relationships`.
  - **Verify:** as 3.3. As built (2026-12-23): four questions settled with the owner, and one by an accepted requirement (`credenza:relationships` is a built-in system protocol). New requirements: an offboarded owner leaves only a keyed HMAC tombstone, recorded as a known conflict with the right to erasure; a message refused after decryption still counts toward the quota; node acceptance forms a node-VID relationship that the owner's core nests later. Failed VP-gated requests write a receipt only. 32 requirements carved (16 relay-host, 14 relationships, 2 policy-records stage 1); 44 remain. The relationships Lean model (21 theorems) moved into the new design. spec-lean-consistency now treats a capability carved out whole as checked in its new change.
- [x] 3.6 Carve `m2-mailbox` (`mailbox`). Critical path.
  - **Spec:** design "Carving map".
  - **Proof:** as 3.3.
  - **Verify:** as 3.3. As built (2026-12-27): the owner settled the eight questions first. Pull takes a protocol and sender filter after `mayPull`; leases end when their grant is revoked (new requirement, which agent-access needed); subscriptions use `read`; timeouts stay in the owner's mailbox, in the transaction that writes `urn:cz:p:timedOut`; the first permitted ack counts; the relay expires unfetched owner-custody payloads after `unfetchedTtl`, default 30 days, with no envelope hint (new requirement). 16 requirements carved; 30 remain. The model's filter type is `PullFilter`, since `Authz.Filter` is the grant filter.
- [x] 3.7 Carve `m3-sync` (`owner-sync`). Critical path.
  - **Spec:** design "Carving map".
  - **Proof:** as 3.3; imports P14.
  - **Verify:** as 3.3. As built (2026-12-30): the seven questions were settled with the recommended defaults. Receipts, stage-1 refusals included, sync to the owner. Cursors are per peer, so a new node VID starts from 0. Erasure does not touch receipts. P14 must model statement ids as content hashes. Two requirements were added, "Merged statements pass the ingest checks" and "The erasure log reaches the relay". 15 requirements carved (13 moved unchanged, 2 new); 13 remain. The design carries the Lean model with 30 theorem signatures and the kinds `sync-export`, `sync-import` and `sync-trace`. Both prerequisites are still open: P14 and `m0-tiramemsu-contract`, whose archive `review.md` required before this carve. The tasks put them first.
- [x] 3.8 Carve `m3-named-queries` (`record-queries` tier 2, named-query declarations in `protocol-definitions`). Critical path.
  - **Spec:** design "Carving map".
  - **Proof:** as 3.3.
  - **Verify:** as 3.3. As built (2026-12-28): the owner settled the four questions first. The template is a SPARQL text subset. Approval binds to the hash of the query alone. A result over `maxRows` is `BudgetExceeded`, and `LIMIT` must not exceed `maxRows`. The ceilings are fixed at 10,000 rows, 1,000,000 steps and 100,000 bindings. 4 requirements carved (3 record-queries, 1 protocol-definitions); 26 remain. The `record-queries` and `protocol-definitions` deltas left this change whole. The design declares the six theorem signatures and the `query-named` kind; its 17 tasks put the language, the proofs and the oracle kind before any Rust. One question moved into the change (task 5.4): where the owner's approval is stored.
- [x] 3.9 Carve `m3-mcp` (`agent-access`).
  - **Spec:** design "Carving map".
  - **Proof:** n/a.
  - **Verify:** as 3.1. As built (2026-12-30): the three questions were settled with the recommended defaults. The keystore signer is a CLI helper, `credenza-signer`. The ten-tool list is fixed. Agent VIDs are `did:peer:2` only: adr:0014 and the requirement text were amended. 13 requirements carved (one wording change, scenarios unchanged); 0 remain for M3 capabilities. P13 (task 2.4) is still open and blocks the Rust tasks.
- [x] 3.10 Write `scripts/carve-check`: for a carving change, every requirement in its carving-map rows appears in exactly one of (the carving change, `product-spec`, `openspec/specs/`), with identical scenarios.
  - **Spec:** this section's rule "names must not change".
  - **Proof:** n/a. Evidence: seeded fixtures — a renamed requirement and a duplicated requirement both fail.
  - **Verify:** `scripts/carve-check --self-test` → 2 seeded failures detected, exit 0. As built: scenarios are compared with `product-spec/carving-baseline.json` (a fingerprint per requirement taken while it lives here; `scripts/carve-check --baseline` rewrites it after an intended edit, and `--all` fails while product-spec differs from it). `--all` also checks that the rows of changes not started are in product-spec exactly once and that every product-spec requirement has a row: 175 requirements, 175 rows, 0 problems. A carving change may hold no unlisted requirement of its capabilities, so a rename shows as missing and unlisted. `scripts/ci.sh` runs `--all` and `--self-test`; a changed scenario fails as well (checked by hand).

## 4. Docs and typed graph

- [ ] 4.1 Record the design's decisions as `type: Decision` sections in `tg.md/decisions.md` only when their carving change is accepted (not now), each with `motivated_by::` edges as written in design.md.
  - **Spec:** `openspec/config.yaml` rule `tasks` (record decisions).
  - **Proof:** n/a.
  - **Verify:** `tg check` and `tg ontology check` pass after each carving change.
- [x] 4.2 Add the glossary terms this change introduces (see design "New terms") to `tg.md/glossary.md` with `defines::` edges to their ADRs.
  - **Spec:** design "New terms".
  - **Proof:** n/a.
  - **Verify:** `tg check` → all checks passed; `tg ontology check` → agrees. As built: the eight terms (Relationship state, Acceptance mode, Mailbox entry, Named query, Query budget, Relay partition, Wake token, System file), each checked against its spec and Lean model and `defines::` its ADR (0009, 0009, 0012, 0008, 0008, 0010, 0020, 0002).

## 5. Gate

- [ ] 5.1 `openspec validate product-spec --strict` passes.
  - **Spec:** OpenSpec format.
  - **Proof:** n/a.
  - **Verify:** `openspec validate product-spec --strict` → `Change 'product-spec' is valid`.
- [ ] 5.2 After the last carving change archives, delete this change.
  - **Spec:** proposal "Why" (this change empties as milestones carve it).
  - **Proof:** n/a.
  - **Verify:** `grep -c '^### Requirement:' openspec/changes/product-spec/specs/*/spec.md` → all 0; folder removed.
