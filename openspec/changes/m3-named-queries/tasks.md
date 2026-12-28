# Tasks

## 1. Prerequisites

- [ ] 1.1 Confirm `m1-records-api` and `m1-protocols-grants-policy` are archived; the Lean tasks extend `Credenza.Query` and the Rust tasks extend `cz-query` and `cz-protocol`.
  - **Spec:** proposal "M3 sequence".
  - **Proof:** n/a (ordinary).
  - **Verify:** `ls -d openspec/changes/archive/*-m1-records-api openspec/changes/archive/*-m1-protocols-grants-policy` → two directories.

## 2. Lean model (`Credenza.Query`, named part)

- [ ] 2.1 `lean/src/Credenza/Query/Named.lean`: the template AST, `parse` for the SPARQL subset of design D1, and `evalNamed` with the step and binding counters of D5 (replacing the opaque from `m1-records-api`), plus `stepsUsed`.
  - **Spec:** design D1, D3, D5.
  - **Proof:** n/a (definitions).
  - **Verify:** `(cd lean && lake build Credenza)` → success.

- [ ] 2.2 `gateNamed` in `Respond.lean`: declared, approved by `(protocol, id, hash)` and the `query` action, answering `UnknownQuery` or `NoAuthority` as the requirement says. `Req`, `Response` and every `m1-records-api` proof stay unchanged.
  - **Spec:** design D2; [[openspec:record-queries#Named queries require approval and the query action]].
  - **Proof:** n/a (definitions).
  - **Verify:** `(cd lean && lake build Credenza CredenzaProofs)` → success, with the existing theorems still proven.

- [ ] 2.3 Add the four requirements' `#guard` tests to `CredenzaTests` for each scenario that is neither `Machine-checked` nor `Differential`, and the three `record-queries` entries to `lean/policy/theorem-index.toml` under their exact requirement names.
  - **Spec:** [[openspec:proof-policy#Theorem index for proven requirements]].
  - **Proof:** n/a (index).
  - **Verify:** `(cd lean && lake build CredenzaTests && lake exe policy-check --change m3-named-queries)` → `0 violation(s)`, with the six theorems pending.

## 3. Proofs (`CredenzaProofs.Query.Named`)

- [ ] 3.1 `named_needs_approval` and `named_needs_query_action`.
  - **Spec:** [[openspec:record-queries#Named queries require approval and the query action]].
  - **Proof:** both theorems.
  - **Verify:** `(cd lean && lake build CredenzaProofs)` → success.

- [ ] 3.2 `named_dataset_restricted` and `named_noninterference`.
  - **Spec:** [[openspec:record-queries#Named queries see only the grantee view]].
  - **Proof:** both theorems.
  - **Verify:** as 3.1.

- [ ] 3.3 `budget_respected` and `budget_deterministic`.
  - **Spec:** [[openspec:record-queries#Query budgets are deterministic]].
  - **Proof:** both theorems.
  - **Verify:** as 3.1; `(cd lean && lake exe policy-check --change m3-named-queries --strict)` → every named theorem proven, no pending entry of this change.

## 4. Oracle kind `query-named`

- [ ] 4.1 Register `query-named` in `lean/oracle/kinds.toml` with its buckets, add its JSON codecs and the shell case runner in `lean/tools/Oracle`, and write the 30 hand-written queries as a fixed corpus.
  - **Spec:** design "Capability model", Oracle.
  - **Proof:** n/a (oracle).
  - **Verify:** `(cd lean && lake exe cz-oracle < lean/oracle/cases/query/named-smoke.jsonl)` → one JCS response per case.

## 5. Rust

- [ ] 5.1 The template parser in `cz-protocol`, registered in `fuzz/parsers.toml` with a cargo-fuzz target, and its output type equal to the Lean `NamedQuery`.
  - **Spec:** design D1, Risks.
  - **Proof:** n/a (ordinary).
  - **Verify:** `scripts/parser-coverage` → `0 problem(s)`; parser tests reject every construct outside the subset.

- [ ] 5.2 Install validation: missing or over-ceiling budget (D4), `LIMIT` above `maxRows` (D3), and a template that reads outside the protocol's types, each `InvalidProtocol` naming the template.
  - **Spec:** [[openspec:protocol-definitions#Named queries are declared with budgets]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test -p cz-protocol named` → the two scenarios and the D3 and D4 checks pass.

- [ ] 5.3 The `named` module of `cz-query`: the evaluator over `&GranteeView` with the D5 counters, and `respond` for `Req::named`.
  - **Spec:** design D5; [[openspec:record-queries#Query budgets are deterministic]].
  - **Proof:** refines tasks 2.1 and 3.3.
  - **Verify:** `cargo test -p cz-query named` → the budget and shared-IRI scenarios pass.

- [ ] 5.4 The owner's approval of a query, keyed by `(protocol, id, hash)`, and the gate over it. Settle the open question of the design (record in `credenza:policy` or a dedicated statement) before writing code, and record the decision in `tg.md`.
  - **Spec:** design D2, Open Questions.
  - **Proof:** refines task 2.2.
  - **Verify:** `cargo test -p cz-query gate` → an unapproved hash, a changed body and a grant without `query` each get the response the scenario names.

- [ ] 5.5 Differential run: `query-named` through the oracle, with budgets at cost − 1, cost and cost + 1 and paired states sharing IRIs; add the lean-oracle test to the `ci.sh` oracle step.
  - **Spec:** the `Differential` scenarios of the three `record-queries` requirements.
  - **Proof:** refinement: Rust and the Lean model agree on every generated and recorded case.
  - **Verify:** `cargo test -p cz-query --locked lean_oracle` → 0 disagreements.

## 6. Docs

- [ ] 6.1 `tg.md/decisions-named-queries.md` for D1–D6 with typed edges, `tg.md/glossary.md` (`Named query`, `Query budget`) and the `tg.md/decisions-queries.md` note that the language is now built here.
  - **Spec:** proposal "Impact".
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg check` and `tg ontology check` → clean.

## 7. Gates

- [ ] 7.1 `openspec validate m3-named-queries --strict`, `scripts/carve-check m3-named-queries` and `scripts/spec-lean-consistency m3-named-queries` pass.
  - **Spec:** product-spec task 3.8.
  - **Proof:** n/a (ordinary).
  - **Verify:** each exits 0 with `0 problem(s)` / `missing=0`.

- [ ] 7.2 `lake exe policy-check --change m3-named-queries --strict` passes, and `tg trace record-queries --gaps` shows no gap for the three requirements.
  - **Spec:** design D6.
  - **Proof:** all six theorems.
  - **Verify:** exit 0 with no pending entry of this change.

- [ ] 7.3 `scripts/ci.sh` is green and the GitHub `ci` run on the final commit succeeds.
  - **Spec:** [[openspec:build-toolchain#Single CI entry point]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `scripts/ci.sh` → `ci: all gates passed`; the GitHub run is green.

## Workflow follow-up

- Archive `m3-named-queries`, syncing `record-queries` and `protocol-definitions` into `openspec/specs/`; then product-spec task 3.8 stays done and `m3-mcp` can list `named_query`.
