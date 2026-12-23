## 1. Prerequisites

- [x] 1.1 Confirm `m0-authz-model` is archived and `Credenza.Authz.visible`, `chainOfGrant` and `revokedBy` are as in its design.
  - **Spec:** design "Pins".
  - **Proof:** n/a.
  - **Verify:** `ls -d openspec/changes/archive/*-m0-authz-model` → one directory.
- [x] 1.2 Before the Rust tasks (group 5): confirm `m1-storage-ingest` and `m1-protocols-grants-policy` are archived, or that their crates are complete on main.
  - **Spec:** design D10.
  - **Proof:** n/a.
  - **Verify:** `ls -d openspec/changes/archive/*-m1-storage-ingest openspec/changes/archive/*-m1-protocols-grants-policy` → two directories, or both changes report their crate tasks complete.

## 2. Lean model (`Credenza.Query`)

- [x] 2.1 `lean/src/Credenza/Query/Types.lean`: every type of design D9 (`Entry`, `QState`, `Principal`, `QFilter`, `Key`, `Request`, `Req`, `Limit`, `Err`, `Page`, `Response`, `Ev`, `Out`, `Term`, `NamedQuery`) with `DecidableEq`, plus `Ord` on `Key`.
  - **Spec:** design D9.
  - **Proof:** n/a (definitions). Evidence: `lake build Credenza`.
  - **Verify:** `(cd lean && lake build Credenza)` → success.
- [x] 2.2 `Credenza/Query/View.lean`: `presentAt`, `canSee`, `keyOf`, `viewSet`, `validAt`, `matchesQ`.
  - **Spec:** design D1, D9.
  - **Proof:** n/a (definitions).
  - **Verify:** `(cd lean && lake build Credenza)` → success.
- [x] 2.3 `Credenza/Query/Respond.lean`: `validate`, `gateNamed` (every named request answers `unknownQuery`), `opaque evalNamed`, `eval`, `respond`, `allPages`, `resume`.
  - **Spec:** design D2, D3, D9.
  - **Proof:** n/a (definitions).
  - **Verify:** `(cd lean && lake build Credenza)` → success.
- [x] 2.4 `Credenza/Query/Subscribe.lean`: `subscribe` over an `Ev` trace.
  - **Spec:** design D6, D9.
  - **Proof:** n/a (definitions).
  - **Verify:** `(cd lean && lake build Credenza)` → success.
- [x] 2.5 Add `Credenza.Query` to `lean/policy/verified-modules.txt`, and add one `#guard` test to `CredenzaTests` for each non-`Machine-checked`, non-`Differential` scenario.
  - **Spec:** design D9; [[openspec:proof-policy#Verified modules are designated and total]].
  - **Proof:** n/a. Evidence: the `#guard` tests.
  - **Verify:** `(cd lean && lake build CredenzaTests && lake exe policy-check)` → `0 violation(s)`.
- [x] 2.6 Add the twelve `[[requirement]]` entries for `record-queries` to `lean/policy/theorem-index.toml`, naming the theorems of design D9.
  - **Spec:** design D12.
  - **Proof:** n/a (index).
  - **Verify:** `(cd lean && lake exe policy-check --change m1-records-api)` → `0 violation(s)`, with every theorem listed as pending.

## 3. Proofs (`CredenzaProofs.Query`)

- [x] 3.1 Prove `query_sound`, `read_sound`.
  - **Spec:** [[openspec:record-queries#Query results are visible to the caller]] (its `Machine-checked` scenario).
  - **Proof:** `query_sound`, `read_sound`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m1-records-api)` → no pending theorem for this requirement.
- [x] 3.2 Prove `query_complete`, `pages_partition`.
  - **Spec:** [[openspec:record-queries#Every visible match is returned]] (its `Machine-checked` scenario).
  - **Proof:** `query_complete`, `pages_partition`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m1-records-api)` → no pending theorem for this requirement.
- [x] 3.3 Prove `owner_view_all`.
  - **Spec:** [[openspec:record-queries#Owner queries see every present record]] (its `Machine-checked` scenario).
  - **Proof:** `owner_view_all`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m1-records-api)` → no pending theorem for this requirement.
- [x] 3.4 Prove `read_notfound_indistinguishable`.
  - **Spec:** [[openspec:record-queries#Read hides existence]] (its `Machine-checked` scenario).
  - **Proof:** `read_notfound_indistinguishable`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m1-records-api)` → no pending theorem for this requirement.
- [x] 3.5 Prove `respond_factors`, `query_noninterference`.
  - **Spec:** [[openspec:record-queries#Responses depend only on the grantee view]] (its `Machine-checked` scenario).
  - **Proof:** `respond_factors`, `query_noninterference`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m1-records-api)` → no pending theorem for this requirement.
- [x] 3.6 Prove `order_total`, `cursor_append_stable`.
  - **Spec:** [[openspec:record-queries#Pagination is stable under appends]] (its `Machine-checked` scenario).
  - **Proof:** `order_total`, `cursor_append_stable`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m1-records-api)` → no pending theorem for this requirement.
- [x] 3.7 Prove `asof_filter`.
  - **Spec:** [[openspec:record-queries#Valid time selects with asOf]] (its `Machine-checked` scenario).
  - **Proof:** `asof_filter`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m1-records-api)` → no pending theorem for this requirement.
- [x] 3.8 Prove `asat_no_revival`.
  - **Spec:** [[openspec:record-queries#Transaction-time travel never revives access]] (its `Machine-checked` scenario).
  - **Proof:** `asat_no_revival`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m1-records-api)` → no pending theorem for this requirement.
- [x] 3.9 Prove `query_clipped`.
  - **Spec:** [[openspec:record-queries#Grant start clips query results]] (its `Machine-checked` scenario).
  - **Proof:** `query_clipped`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m1-records-api)` → no pending theorem for this requirement.
- [x] 3.10 Prove `query_after_revoke_empty`, `query_before_revoke_stable`.
  - **Spec:** [[openspec:record-queries#Revocation ends query access]] (its `Machine-checked` scenario).
  - **Proof:** `query_after_revoke_empty`, `query_before_revoke_stable`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m1-records-api)` → no pending theorem for this requirement.
- [x] 3.11 Prove `subscribe_sound`, `subscribe_complete`, `subscribe_ends_on_revoke`.
  - **Spec:** [[openspec:record-queries#Subscriptions deliver exactly the visible admissions]] (its `Machine-checked` scenario).
  - **Proof:** `subscribe_sound`, `subscribe_complete`, `subscribe_ends_on_revoke`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m1-records-api)` → no pending theorem for this requirement.
- [x] 3.12 Prove `invalid_independent`.
  - **Spec:** [[openspec:record-queries#Invalid requests are rejected before evaluation]] (its `Machine-checked` scenario).
  - **Proof:** `invalid_independent`, axioms within the proof policy.
  - **Verify:** `(cd lean && lake build CredenzaProofs && lake exe policy-check --change m1-records-api)` → no pending theorem for this requirement.

## 4. Oracle (Lean side)

- [x] 4.1 Register the kinds `query-view`, `query-noninterference` and `query-subscribe` in `lean/oracle/kinds.toml`, with coverage buckets for each filter constructor, owner vs grantee, `asOf`/`asAt` bounds, revocations and cursors.
  - **Spec:** design "Capability model"; [[openspec:differential-oracle#Shared case format]].
  - **Proof:** n/a.
  - **Verify:** `(cd lean && lake exe cz-oracle --self-test)` → ok.
- [x] 4.2 Add the Lean evaluators for the three kinds to `cz-oracle`, and a hand-written corpus in `lean/oracle/cases/query/*.jsonl` with at least one case per scenario.
  - **Spec:** design "Capability model".
  - **Proof:** the cases are checked by the model functions proven in group 3.
  - **Verify:** `(cd lean && lake exe cz-oracle --check oracle/cases/query)` → every case passes.

## 5. Rust (`cz-query`)

- [x] 5.1 Create the crate `cz-query`: `view::GranteeView::build` over the owner store's named-graph allowlist; `records::{query, read}`; `respond` as the only entry point; `disallowed_types` forbids `OwnerFile` in `records` and `subscribe`.
  - **Spec:** design D1, D10, "Rust shape".
  - **Proof:** refines `viewSet` and `respond` (design D9).
  - **Verify:** `cargo clippy --locked -p cz-query -- -D warnings` → clean; `cargo test --locked -p cz-query` → ok.
- [x] 5.2 Key cursors `(addedAt, id)` and paging (`limit` 1..1000), and `asOf`/`asAt` selection.
  - **Spec:** design D3; [[openspec:record-queries#Pagination is stable under appends]], [[openspec:record-queries#Valid time selects with asOf]].
  - **Proof:** refines `allPages` and `resume`.
  - **Verify:** `cargo test --locked -p cz-query paging` → ok.
- [x] 5.3 Uniform `NotFound` for `read`, byte-identical JCS across missing, invisible, retracted and out-of-window records.
  - **Spec:** design D2; [[openspec:record-queries#Read hides existence]].
  - **Proof:** refines `read_notfound_indistinguishable`.
  - **Verify:** `cargo test --locked -p cz-query read_notfound` → ok.
- [x] 5.4 `subscribe::Subscription` over the ingest admission stream, ending with `ended { reason: "grant-revoked" }`.
  - **Spec:** design D6; [[openspec:record-queries#Subscriptions deliver exactly the visible admissions]].
  - **Proof:** refines `subscribe`.
  - **Verify:** `cargo test --locked -p cz-query subscribe` → ok.
- [x] 5.4a Add a test that a grantee's open subscription under `g1` ends with `ended { reason: "grant-revoked" }` when `g1` is revoked through ingest, and that no event committed after `tr` is delivered under it; annotate it `@tg: verifies:: [[openspec:grant-lifecycle#Revocation removes read access immediately#Open subscription]]`.
  - **Spec:** [[openspec:grant-lifecycle#Revocation removes read access immediately]] (its `Open subscription` scenario, deferred here by `m1-protocols-grants-policy` notes N8, because subscriptions are built in this change).
  - **Proof:** refines `subscribe_ends_on_revoke` (task 3.11).
  - **Verify:** `cargo test --locked -p cz-query subscription_ends_on_grant_revocation` → ok; `tg trace grant-lifecycle --gaps` → 15/15 implemented and verified.
- [x] 5.5 Run `respond` under `cz-core::watchdog`, which answers `InternalError { incident }` and raises an operator incident.
  - **Spec:** design D4, D11.
  - **Proof:** n/a (outside the model).
  - **Verify:** `cargo test --locked -p cz-query watchdog` → a forced overrun yields `InternalError` and one incident.

## 6. Differential and noninterference

- [x] 6.1 Add the Rust side of `query-view`, `query-noninterference` and `query-subscribe` to `cz-oracle`, with the proptest generators of design "Capability model" and boundary values on every interval bound.
  - **Spec:** each `Differential` scenario of the specs.
  - **Proof:** agreement with the proven model.
  - **Verify:** `cargo test --locked -p cz-oracle --test query` → every generated case agrees and every bucket is filled.
- [x] 6.2 Run the same query suite on wasm32 against an OPFS-backed store (headless browser), comparing with the native results.
  - **Spec:** [[openspec:owner-storage#Same storage behaviour on native and wasm32]].
  - **Proof:** n/a.
  - **Verify:** `scripts/ci.sh --wasm-query` → identical JCS responses.

## 7. Records API and bindings

- [x] 7.1 Expose write, read, query and subscribe through the `credenza` facade; regenerate the bindings and the API manifest; add a smoke test per language that writes, queries and subscribes.
  - **Spec:** [[openspec:language-bindings#Same API in every language]].
  - **Proof:** n/a.
  - **Verify:** `scripts/ci.sh --bindings` → `ci: all gates passed`.

## 8. Annotations

- [x] 8.1 Annotate the code implementing each `record-queries` requirement with `@tg: implements:: [[openspec:record-queries#<Requirement>]]`, and each scenario's test with `@tg: verifies:: [[openspec:record-queries#<Requirement>#<Scenario>]]`.
  - **Spec:** the 12 requirements and their scenarios.
  - **Proof:** n/a.
  - **Verify:** `tg trace record-queries --gaps` → 12/12 implemented and verified.
  - **As built:** 12/12 implemented; every scenario verified except `Remote subscribers`, which the proposal places in `m2-mailbox` (notes N4).

## 9. Docs and typed graph

- [x] 9.1 Record D1–D12 as `type: Decision` sections in a new `tg.md/decisions-queries.md`, with options and `motivated_by::` edges, and add a `record-queries` section to `tg.md/architecture.md`.
  - **Spec:** design "Decisions".
  - **Proof:** n/a.
  - **Verify:** `tg check` → all checks passed; `tg ontology check` → agree.

## 10. Final gate

- [x] 10.1 `openspec validate m1-records-api --strict` and `scripts/carve-check m1-records-api` pass.
  - **Spec:** product-spec task 3.3.
  - **Proof:** n/a.
  - **Verify:** both exit 0, with `0 problem(s)`.
- [x] 10.2 `lake exe policy-check --change m1-records-api --strict` passes: every carved theorem is proven, with no pending entry.
  - **Spec:** design D12.
  - **Proof:** all 19 theorems of design D9.
  - **Verify:** exit 0 with `0 pending` for record-queries.
  - **As built:** 0 violations; the three pending record-queries entries are product-spec's named-query and budget requirements (carved to `m3-named-queries`), none of this change's.
- [ ] 10.3 `scripts/ci.sh` is green on macOS arm64 and Linux x86_64, and the GitHub `ci` run on the final commit succeeds.
  - **Spec:** [[openspec:build-toolchain#Single CI entry point]].
  - **Proof:** n/a.
  - **Verify:** local `ci: all gates passed`; GitHub `ci` → `success`.
