## 1. Prerequisites

- [x] 1.1 Confirm `m0-authz-model` is archived; the relationship model imports `Credenza.Authz` (`State.relationships`, `decide`, `stranger_refused`).
  - **Spec:** design "Pins".
  - **Proof:** n/a (ordinary).
  - **Verify:** `ls -d openspec/changes/archive/*-m0-authz-model` → one directory.
- [x] 1.2 Before the Rust tasks (group 5): confirm `m2-tsp-identity` is archived, or that its crates are complete on main.
  - **Spec:** design D16.
  - **Proof:** n/a (ordinary).
  - **Verify:** `ls -d openspec/changes/archive/*-m2-tsp-identity` → one directory, or its groups 2–3 complete.
- [x] 1.3 PREREQUISITE P11 (M2 part), owner tiramemsu maintainers, outside this repository: the volatile table with leases lands, and the tiramemsu pin moves to that commit in `tiramemsu.lock`. As built: there is no `tiramemsu.lock`; the pin lives in the workspace `Cargo.toml` (design D16, as in `m1-storage-ingest` task 1.1) and moved from `360167bd` to `67d546c94c50683f91bb9d8b4523f7ebb4459082`, the tiramemsu v0.15.1 release, which contains the archived `2026-12-26-add-volatile-leases` and descends from the old pin. The release is tagged and published, but its branch was not yet merged into tiramemsu `main` when this was pinned.
  - **Spec:** proposal P11; [[openspec:relay-host#Owner files open on demand]].
  - **Proof:** n/a (ordinary).
  - **Verify:** the archived tiramemsu change exists, and `tiramemsu.lock` names a commit that contains it.

## 2. Lean model (`Credenza.Relationship`)

- [x] 2.1 `lean/src/Credenza/Relationship/Types.lean`: `RState`, `Entry`, `Book`, `Mode`, `Actor`, `Event`, `Receipt` and `Result`, with `DecidableEq`.
  - **Spec:** design "Capability model".
  - **Proof:** n/a (definitions).
  - **Verify:** `(cd lean && lake build Credenza)` → success.
- [x] 2.2 `Credenza/Relationship/Step.lean`: `step`, `run`, `accepted` and `withRelationships`; `Inv`.
  - **Spec:** design D10–D13.
  - **Proof:** n/a (definitions).
  - **Verify:** `(cd lean && lake build Credenza)` → success.
- [x] 2.3 Add `Credenza.Relationship` to `lean/policy/verified-modules.txt`, a `#guard` test for each non-`Machine-checked`, non-`Differential` scenario, and the 14 `relationships` entries to `lean/policy/theorem-index.toml`.
  - **Spec:** [[openspec:proof-policy#Verified modules are designated and total]]; [[openspec:proof-policy#Theorem index for proven requirements]].
  - **Proof:** n/a (index).
  - **Verify:** `(cd lean && lake build CredenzaTests && lake exe policy-check --change m2-relay-relationships)` → `0 violation(s)`, with every theorem pending.

## 3. Proofs (`CredenzaProofs.Relationship`)

- [x] 3.1 Prove `transition_allowed`, `self_ignored`.
  - **Spec:** [[openspec:relationships#Relationship state is a closed machine per peer]] (its `Machine-checked` scenario).
  - **Proof:** `transition_allowed`, `self_ignored`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-relay-relationships)` → no pending theorem for this requirement.
- [x] 3.2 Prove `unauthenticated_ignored`.
  - **Spec:** [[openspec:relationships#Control messages must be authenticated]] (its `Machine-checked` scenario).
  - **Proof:** `unauthenticated_ignored`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-relay-relationships)` → no pending theorem for this requirement.
- [x] 3.3 Prove `step_local`.
  - **Spec:** [[openspec:relationships#An event moves only its own peer]] (its `Machine-checked` scenario).
  - **Proof:** `step_local`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-relay-relationships)` → no pending theorem for this requirement.
- [x] 3.4 Prove `accept_justified`.
  - **Spec:** [[openspec:relationships#Outbound requests complete only on the peer's accept]] (its `Machine-checked` scenario).
  - **Proof:** `accept_justified`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-relay-relationships)` → no pending theorem for this requirement.
- [x] 3.5 Prove `auto_accepts`, `owner_approved_waits`.
  - **Spec:** [[openspec:relationships#Inbound requests follow the acceptance mode]] (its `Machine-checked` scenario).
  - **Proof:** `auto_accepts`, `owner_approved_waits`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-relay-relationships)` → no pending theorem for this requirement.
- [x] 3.6 Prove `vp_gated_needs_vp`.
  - **Spec:** [[openspec:relationships#VP-gated acceptance requires a verified presentation]] (its `Machine-checked` scenario).
  - **Proof:** `vp_gated_needs_vp`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-relay-relationships)` → no pending theorem for this requirement.
- [x] 3.7 Prove `node_approve_needs_delegation`, `decline_only_pending`.
  - **Spec:** [[openspec:relationships#Pending requests are approved or declined]] (its `Machine-checked` scenario).
  - **Proof:** `node_approve_needs_delegation`, `decline_only_pending`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-relay-relationships)` → no pending theorem for this requirement.
- [x] 3.8 Prove `cancel_removes`, `outer_cancel_cascades`.
  - **Spec:** [[openspec:relationships#Cancel ends a relationship immediately]] (its `Machine-checked` scenario).
  - **Proof:** `cancel_removes`, `outer_cancel_cascades`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-relay-relationships)` → no pending theorem for this requirement.
- [x] 3.9 Prove `decline_cooldown`.
  - **Spec:** [[openspec:relationships#Declined peers wait out a cooldown]] (its `Machine-checked` scenario).
  - **Proof:** `decline_cooldown`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-relay-relationships)` → no pending theorem for this requirement.
- [x] 3.10 Prove `inv_preserved`, `inv_blocked`.
  - **Spec:** [[openspec:relationships#Blocked VIDs never reach accepted]] (its `Machine-checked` scenario).
  - **Proof:** `inv_preserved`, `inv_blocked`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-relay-relationships)` → no pending theorem for this requirement.
- [x] 3.11 Prove `step_idempotent`.
  - **Spec:** [[openspec:relationships#Duplicate control messages are idempotent]] (its `Machine-checked` scenario).
  - **Proof:** `step_idempotent`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-relay-relationships)` → no pending theorem for this requirement.
- [x] 3.12 Prove `nested_requires_outer`.
  - **Spec:** [[openspec:relationships#Nested relationships require an accepted outer relationship]] (its `Machine-checked` scenario).
  - **Proof:** `nested_requires_outer`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-relay-relationships)` → no pending theorem for this requirement.
- [x] 3.13 Prove `accepted_is_authz_relationships`, `no_write_before_accept`.
  - **Spec:** [[openspec:relationships#Accepted peers are exactly the admission relationships]] (its `Machine-checked` scenario).
  - **Proof:** `accepted_is_authz_relationships`, `no_write_before_accept`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-relay-relationships)` → no pending theorem for this requirement.
- [x] 3.14 Prove `step_receipt_at`, `run_receipts_length`.
  - **Spec:** [[openspec:relationships#Every relationship event is recorded at node time]] (its `Machine-checked` scenario).
  - **Proof:** `step_receipt_at`, `run_receipts_length`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m2-relay-relationships)` → no pending theorem for this requirement.

## 4. Oracle (Lean side)

- [x] 4.1 Register `relationship-step`, `relationship-trace` and `relationship-admission` in `lean/oracle/kinds.toml`, with buckets for every table row and ignore rule. Add their Lean evaluators to `cz-oracle` and the corpus `lean/oracle/cases/relationships/*.jsonl`.
  - **Spec:** design "Capability model" Oracle; [[openspec:differential-oracle#Shared case format]].
  - **Proof:** the cases are checked by the model functions proven in group 3.
  - **Verify:** `(cd lean && lake exe cz-oracle --check oracle/cases/relationships)` → every case passes.

## 5. Rust

- [x] 5.1 Create the crate `cz-relationship`: module `machine` (`step`, with names one-to-one with Lean), module `tsp` (control messages → `Event`, outbound effects only from `applied` receipts) and module `store` (`credenza:relationships`).
  - **Spec:** design D10–D14, "Rust shape".
  - **Proof:** refines `step` (design "Capability model").
  - **Verify:** `cargo test --locked -p cz-relationship` → ok.
- [x] 5.2 `credenza-relay`: one core instance per owner file, and the system file (registry, quotas, routing, tombstones).
  - **Spec:** [[openspec:relay-host#One core instance per owner file]]; design D1.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay instances` → ok.
- [x] 5.3 A system-file dump test: no record content, projections, receipts or owner-custody bytes.
  - **Spec:** [[openspec:relay-host#The system file holds only routing, quotas and registry]]; design D1.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay system_file` → ok.
- [x] 5.4 Onboarding as a TSP message carrying the node delegation grant.
  - **Spec:** [[openspec:relay-host#Owners onboard over TSP with a node delegation]]; design D3.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay onboarding` → ok.
- [x] 5.5 Bound node-custody processing by the delegation grant's scope.
  - **Spec:** [[openspec:relay-host#Node-custody processing is bounded by the delegation grant]]; design D3.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay delegation_bound` → ok.
- [x] 5.6 Open owner files on demand, with an LRU of handles and P11 leases.
  - **Spec:** [[openspec:relay-host#Owner files open on demand]]; design D2.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay open_on_demand` → ok.
  - **As built:** the LRU of handles is in `crates/credenza-relay/src/tenants.rs`. A live subscription is a P11 lease on `(urn:cz:relay:subscriptions, holder)` in the owner file (`Tenant::subscribe`/`unsubscribe`, over `OwnerStore::claim_lease`/`release_lease`/`live_leases`). The pool does not evict a file while one of these leases is live at its node clock. A lease outlives a close and a restart, and one that is never renewed expires. Seven tests in `tests/open_on_demand.rs` pass.
- [x] 5.7 Envelope-stage quotas (`quota-bytes`, `quota-messages`, `rate-limit`).
  - **Spec:** [[openspec:relay-host#Quotas are enforced at the envelope stage]]; design D4.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay quotas` → ok.
- [x] 5.8 Message counters in the system file, written outside the owner transaction.
  - **Spec:** [[openspec:relay-host#Refused messages count toward the message quota]]; design D8.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay quota_counts_refused` → ok.
- [x] 5.9 Custody routing as the refinement of M0 `route`, checked through the `route` kind.
  - **Spec:** [[openspec:relay-host#Custody routing implements route]]; design D1.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay routing` → ok.
- [x] 5.10 No owner key in the relay keystore, enforced by type and by a keystore dump test.
  - **Spec:** [[openspec:relay-host#The relay never holds owner keys]]; design D1.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay no_owner_keys` → ok.
- [x] 5.11 Tenant isolation, with byte-identical `unknown-owner` refusals.
  - **Spec:** [[openspec:relay-host#Tenants are isolated]]; design D5.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay isolation` → ok.
- [x] 5.12 Accept system-protocol writes only from the owner.
  - **Spec:** [[openspec:relay-host#System protocols are owner-authored only]]; design D3.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay system_protocols` → ok.
- [x] 5.13 Consistent per-owner backups.
  - **Spec:** [[openspec:relay-host#Per-owner backups are consistent]]; design D6.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay backups` → ok.
- [x] 5.14 Crash recovery that keeps write order, checked by kill-and-restart tests.
  - **Spec:** [[openspec:relay-host#Crash recovery keeps write order]]; design D6.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay crash` → ok.
- [x] 5.15 Export as signed change-set bundles, then offboarding with a 30-day grace period.
  - **Spec:** [[openspec:relay-host#Owners can export and leave]]; design D7.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay offboarding` → ok.
- [x] 5.16 Tombstones as `HMAC-SHA-256` under the relay tombstone key, read by no routing or refusal path.
  - **Spec:** [[openspec:relay-host#Offboarded owners leave only a tombstone]]; design D7.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay tombstone` → ok.
- [x] 5.17 Node acceptance with a node-VID relationship; the owner core nests the owner relationship when online.
  - **Spec:** [[openspec:relay-host#Node acceptance forms a node-VID relationship]]; design D9.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay node_accept` → ok.
- [x] 5.18 Evaluate stage-1 policy on the relay: sliding per-sender rate windows in node time, and size, quota and block list on `EnvelopeView` only.
  - **Spec:** [[openspec:policy-records#Rate limits use node-time windows]], [[openspec:policy-records#Size, quota and block list at the envelope]]; design D15.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-core stage1` → ok at the `w-1`, `w` and `w+1` ms boundaries.

## 6. Differential

- [x] 6.1 Add the Rust side of the three relationship kinds to `cz-oracle`, with the generators of the design (four peers plus two pairwise VIDs, all modes, both hosts, duplicated events, steps around `declinedAt + cooldown`).
  - **Spec:** each `Differential` scenario of `relationships`.
  - **Proof:** agreement with the proven model.
  - **Verify:** `cargo test --locked -p cz-oracle --test relationships` → every case agrees and every bucket is filled.
- [x] 6.2 End-to-end: a relay with two owners and three correspondents runs the onboarding, request, accept (owner and node), write, cancel and offboarding flows over TSP.
  - **Spec:** design "Evidence".
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza-relay --test e2e` → ok.

## 7. API and bindings

- [x] 7.1 Expose onboarding, relationship request, approve, decline, cancel and block, and offboarding through the `credenza` facade; regenerate the bindings and the API manifest.
  - **Spec:** [[openspec:language-bindings#Same API in every language]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `scripts/ci.sh --bindings` → `ci: all gates passed`.

## 8. Annotations

- [x] 8.1 Annotate the code implementing each `relay-host` requirement with `@tg: implements:: [[openspec:relay-host#<Requirement>]]`, and each scenario's test with `@tg: verifies:: [[openspec:relay-host#<Requirement>#<Scenario>]]`.
  - **Spec:** the 16 carved `relay-host` requirements.
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg trace relay-host --gaps` → no gap for this change's 16 requirements.
- [x] 8.2 Annotate the code implementing each `relationships` requirement with `@tg: implements:: [[openspec:relationships#<Requirement>]]`, and each scenario's test with `@tg: verifies:: [[openspec:relationships#<Requirement>#<Scenario>]]`.
  - **Spec:** the 14 carved `relationships` requirements.
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg trace relationships --gaps` → no gap for this change's 14 requirements.
- [x] 8.3 Annotate the code implementing each `policy-records` requirement with `@tg: implements:: [[openspec:policy-records#<Requirement>]]`, and each scenario's test with `@tg: verifies:: [[openspec:policy-records#<Requirement>#<Scenario>]]`.
  - **Spec:** the 2 carved `policy-records` requirements.
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg trace policy-records --gaps` → no gap for this change's 2 requirements.

## 9. Docs and typed graph

- [x] 9.1 Record D1–D17 as `type: Decision` sections in a new `tg.md/decisions-relay.md`, with D7's `-contradicts:: [[constraints#Right to erasure]]` edge, and add the `relay-host` and `relationships` sections to `tg.md/architecture.md`.
  - **Spec:** design "Decisions".
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg check` → all checks passed; `tg ontology check` → agree.

## 10. Final gate

- [x] 10.1 `openspec validate m2-relay-relationships --strict` and `scripts/carve-check m2-relay-relationships` pass.
  - **Spec:** product-spec task 3.5.
  - **Proof:** n/a (ordinary).
  - **Verify:** both exit 0, with `0 problem(s)`.
- [x] 10.2 `lake exe policy-check --change m2-relay-relationships --strict` passes, with every relationships theorem proven.
  - **Spec:** design D17.
  - **Proof:** all 21 theorems.
  - **Verify:** exit 0 with no pending relationships entry.
- [x] 10.3 `scripts/ci.sh` is green on macOS arm64 and Linux x86_64, and the GitHub `ci` run on the final commit succeeds.
  - **Spec:** [[openspec:build-toolchain#Single CI entry point]].
  - **Proof:** n/a (ordinary).
  - **Verify:** local `ci: all gates passed`; GitHub `ci` → `success`.
