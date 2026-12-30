# Tasks

## 1. Prerequisites

- [x] 1.1 Confirm `m1-records-api` and `m1-protocols-grants-policy` are archived; the Lean tasks extend `Credenza.Query` and the Rust tasks extend `cz-query` and `cz-protocol`.
  - **Spec:** proposal "M3 sequence".
  - **Proof:** n/a (ordinary).
  - **Verify:** `ls -d openspec/changes/archive/*-m1-records-api openspec/changes/archive/*-m1-protocols-grants-policy` → two directories.
  - **As built (2026-12-28):** both are archived (2026-12-23).

## 2. Lean model (`Credenza.Query`, named part)

- [x] 2.1 `lean/src/Credenza/Query/Named.lean`: the template AST, `parse` for the SPARQL subset of design D1, and `evalNamed` with the step and binding counters of D5 (replacing the opaque from `m1-records-api`), plus `stepsUsed`.
  - **Spec:** design D1, D3, D5.
  - **Proof:** n/a (definitions).
  - **Verify:** `(cd lean && lake build Credenza)` → success.
  - **As built (2026-12-28):** `parse` takes the declaration's `hash`, `protocol` and `budget` as arguments, because the template text carries none of them; an absent `LIMIT` is `rows + 1`, so an oversized result is `BudgetExceeded rows` and never silently cut (D3). Steps are charged per pattern (`bindings × dataset` before the join) and the bindings limit is checked after each join, so the first limit reached is the one reported: steps, then bindings, then rows. The helper is `rowLe`, not `keyLe`, which `CredenzaProofs` already uses.

- [x] 2.2 `gateNamed` in `Respond.lean`: declared, approved by `(protocol, id, hash)` and the `query` action, answering `UnknownQuery` or `NoAuthority` as the requirement says. `Req`, `Response` and every `m1-records-api` proof stay unchanged.
  - **Spec:** design D2; [[openspec:record-queries#Named queries require approval and the query action]].
  - **Proof:** n/a (definitions).
  - **Verify:** `(cd lean && lake build Credenza CredenzaProofs)` → success, with the existing theorems still proven.
  - **As built (2026-12-28):** the leaf scope is the grant's own `scope` (no `leafScope` function exists), and `approved` holds query hashes. The gate also checks that the arguments name exactly the declared parameters (`InvalidQuery "args"`), after the authority check. The owner passes the declared-and-approved check. All 82 jobs build.

- [x] 2.3 Add the four requirements' `#guard` tests to `CredenzaTests` for each scenario that is neither `Machine-checked` nor `Differential`, and the three `record-queries` entries to `lean/policy/theorem-index.toml` under their exact requirement names.
  - **Spec:** [[openspec:proof-policy#Theorem index for proven requirements]].
  - **Proof:** n/a (index).
  - **Verify:** `(cd lean && lake build CredenzaTests && lake exe policy-check --change m3-named-queries)` → `0 violation(s)`, with the six theorems pending.
  - **As built (2026-12-28):** `lean/CredenzaTests/Query/NamedTest.lean` has a guard for each of the three scenarios that are neither `Machine-checked` nor `Differential` (protocol update, shared IRI, step limit hit at cost − 1, cost and cost + 1), plus guards for the rows and bindings limits, the gate (`NoAuthority`, wrong protocol, wrong arguments) and the parser's rejections. `policy-check`: 0 violations, 66 indexed, the six named theorems pending. A guard caught a model bug: an absent `LIMIT` was the rows budget, so an oversized result was cut silently; it is now `rows + 1` (D3).

## 3. Proofs (`CredenzaProofs.Query.Named`)

- [x] 3.1 `named_needs_approval` and `named_needs_query_action`.
  - **Spec:** [[openspec:record-queries#Named queries require approval and the query action]].
  - **Proof:** both theorems.
  - **Verify:** `(cd lean && lake build CredenzaProofs)` → success.
  - **As built (2026-12-28):** `lean/CredenzaProofs/Query/Named.lean`. `named_needs_approval` concludes that the protocol declares a query with that hash and the hash is approved (`∃ nq, (pr, nq) ∈ s.namedQueries ∧ nq.hash = qid`), not a `declaredIds` helper. `named_needs_query_action` is stated on the grant's own `scope`.

- [x] 3.2 `named_dataset_restricted` and `named_noninterference`.
  - **Spec:** [[openspec:record-queries#Named queries see only the grantee view]].
  - **Proof:** both theorems.
  - **Verify:** as 3.1.
  - **As built (2026-12-28):** both are in `CredenzaProofs/Query/Named.lean`. `named_noninterference` is stated for named requests only: for `query` and `read` the response depends on the view's entries, not just its dataset, so the design's version over any `r` was false. `named_dataset_restricted` is in fact stronger than stated: a binding never holds a parameter value, only components of dataset triples, which the lemma `evalNamed_vals` proves.

- [x] 3.3 `budget_respected` and `budget_deterministic`.
  - **Spec:** [[openspec:record-queries#Query budgets are deterministic]].
  - **Proof:** both theorems.
  - **Verify:** as 3.1; `(cd lean && lake exe policy-check --change m3-named-queries --strict)` → every named theorem proven, no pending entry of this change.
  - **As built (2026-12-28):** `budget_respected` rests on `joinAll_steps` (a successful join charged at most `maxSteps`) and the rows check; `budget_deterministic` is stated for named requests, like `named_noninterference`, and follows from it. The strict policy check is below.

## 4. Oracle kind `query-named`

- [x] 4.1 Register `query-named` in `lean/oracle/kinds.toml` with its buckets, add its JSON codecs and the shell case runner in `lean/tools/Oracle`, and write the 30 hand-written queries as a fixed corpus.
  - **Spec:** design "Capability model", Oracle.
  - **Proof:** n/a (oracle).
  - **Verify:** `(cd lean && lake exe cz-oracle < lean/oracle/cases/query/named-smoke.jsonl)` → one JCS response per case.
  - **As built (2026-12-28):** kind `query-named` is `Case.queryNamed` with an optional second state (`stateB`), which gives the paired noninterference cases; its buckets are `gate`, `limit`, `dataset` and `budget` (below, at, above the cost). `lean/tools/Oracle/NamedScenarios.lean` holds the 30 queries over one contact graph, each with a result worked out by hand; `cz-oracle --self-test` confirms the model gives all 30 (327 scenarios in all), and `--emit-corpus named-queries` writes `lean/oracle/cases/query/named-smoke.jsonl` (`--check` passes 82/82). **Rust is red until 5.5:** `cz-oracle`'s `kinds_registry_has_buckets` and `corpus_all_pass` reject the unknown kind, so commit this task together with the Rust side.

## 5. Rust

- [x] 5.1 The template parser in `cz-protocol`, registered in `fuzz/parsers.toml` with a cargo-fuzz target, and its output type equal to the Lean `NamedQuery`.
  - **Spec:** design D1, Risks.
  - **Proof:** n/a (ordinary).
  - **Verify:** `scripts/parser-coverage` → `0 problem(s)`; parser tests reject every construct outside the subset.
  - **As built (2026-12-29):** `cz_protocol::named::parse_named_query(hash, protocol, budget, text)` mirrors `Credenza.Query.parse` construct for construct (same tokens, same checks in the same order, params in order of first use, absent `LIMIT` = `rows + 1`) and returns `cz_model::query::NamedQuery`. One deliberate difference: a `LIMIT` beyond `u64` saturates, where the model's `Nat` is unbounded; install (5.2) refuses it either way. Registered in `fuzz/parsers.toml` as `fuzz_named_query` (never panics; an accepted query has bound projection and ordering variables and distinct parameters). 8 unit tests under `cargo test -p cz-protocol named`, including 21 rejected constructs. `scripts/parser-coverage` → 0 problems; clippy clean. The fuzz crate itself does not build here: `cz-tsp` fails to compile in `fuzz/` with the locked dependencies, for every target, before this change; not touched.

- [x] 5.2 Install validation: missing or over-ceiling budget (D4), `LIMIT` above `maxRows` (D3), and a template that reads outside the protocol's types, each `InvalidProtocol` naming the template.
  - **Spec:** [[openspec:protocol-definitions#Named queries are declared with budgets]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test -p cz-protocol named` → the two scenarios and the D3 and D4 checks pass.
  - **As built (2026-12-29):** the document gains an optional `queries` member (`{id: {template, params?, maxRows, maxSteps, maxBindings}}`, closed, at most 64) parsed into `ProtocolDoc.queries`; `named::check_queries` runs in `validate_with`. It refuses, each as `InvalidProtocol` at `/queries/<id>/<member>` naming the query: a missing budget, a budget over 10,000 / 1,000,000 / 100,000, a template outside the subset, an explicit `LIMIT` above `maxRows` (an absent `LIMIT` is fine), `params` that are not exactly the template's parameters, a constant predicate that no shape of the protocol declares, and an `rdf:type` class that no shape declares. "The protocol's types" is read as the vocabulary of its own shapes (`sh:path`, `sh:class`, `sh:targetClass`); a variable predicate is allowed because the dataset is already the protocol's own. The spec says "typed parameters": the model carries parameter names only, so types are not declared in this change. `cargo test -p cz-protocol --test named` → 8 pass; the whole crate passes; clippy clean.

- [x] 5.3 The `named` module of `cz-query`: the evaluator over `&GranteeView` with the D5 counters, and `respond` for `Req::named`.
  - **Spec:** design D5; [[openspec:record-queries#Query budgets are deterministic]].
  - **Proof:** refines tasks 2.1 and 3.3.
  - **Verify:** `cargo test -p cz-query named` → the budget and shared-IRI scenarios pass.
  - **As built (2026-12-29):** `cz_query::named::run_named` (steps charged, result) and `eval_named` mirror `Credenza.Query.run`: patterns joined left to right from the empty binding, `bindings × |dataset|` steps charged before each join, the binding set checked after it, then filters, projection, a stable `ORDER BY`, `LIMIT`, and the rows check at the end. `respond` already routes `Req::Named` through `eval_named(dataset_of(view), …)`; the gate stays the placeholder until 5.4. The evaluator takes the view's dataset, not the owner file, so the `disallowed_types` rule still holds. `tests/named.rs` (8 tests, `cz-protocol` as a dev-dependency to parse the templates) uses the Lean scenarios' contact graph: the join costs 40 steps and fails at 39 with 40 charged, the pairs query peaks at 9 bindings, the names query returns 3 rows, and the first limit reached wins. Clippy clean; the crate's other tests pass.

- [x] 5.4 The owner's approval of a query, keyed by `(protocol, id, hash)`, and the gate over it. Settle the open question of the design (record in `credenza:policy` or a dedicated statement) before writing code, and record the decision in `tg.md`.
  - **Spec:** design D2, Open Questions.
  - **Proof:** refines task 2.2.
  - **Verify:** `cargo test -p cz-query gate` → an unapproved hash, a changed body and a grant without `query` each get the response the scenario names.
  - **As built (2026-12-29):** settled with the user: a dedicated record type. `credenza:protocols` gains an owner-only `queryApproval` type (JSON data `{protocol, id, hash}`, custody node); its release hash is now `zQmRAPLUUBHYDGUBqndoRLB86984aNVXiTcBfHUnQ9kbJFE`, so a store created before this change must be re-created (pre-release). Creating one is refused (`invalid-protocol`) unless a current installed protocol declares that id with that hash; the ingest layer `urn:cz:p:approvedQuery` makes it a statement; deleting the record withdraws it (`cz_protocol::approved_queries`). The query hash is `z…` over the JCS of `{protocol: <URI>, id, params, template, budget}` (`named::query_hash`): the URI, not the protocol hash, so an unchanged query keeps its approval across a protocol update and two protocols never share a hash. `Compiled.queries` carries each protocol's declared queries. `cz_query::request::gate_named(approved, declared, principal, req)` mirrors `Credenza.Query.gateNamed` (unknown before authority before argument check); `store::named_inputs` reads both lists from the store for `load_file` and the store-backed `respond`. Tests: `cz-protocol/tests/approval.rs` (5, including the gate reading what the store holds) and the gate cases in `cz-query/tests/named.rs` (11 in all). Clippy clean on the workspace. With the uncommitted oracle corpus in the tree, `cz-core`, `cz-ingest` and `cz-oracle` corpus tests fail on `unknown variant query-named` until 5.5 adds the kind (the committed tree passes).

- [x] 5.5 Differential run: `query-named` through the oracle, with budgets at cost − 1, cost and cost + 1 and paired states sharing IRIs; add the lean-oracle test to the `ci.sh` oracle step.
  - **Spec:** the `Differential` scenarios of the three `record-queries` requirements.
  - **Proof:** refinement: Rust and the Lean model agree on every generated and recorded case.
  - **Verify:** `cargo test -p cz-query --locked lean_oracle` → 0 disagreements.
  - **As built (2026-12-29):** `CaseBody::QueryNamed` (`state`, optional `stateB`, `principal`, `protocol`, `queryId`, `args`, `at`) in `cz-model`; `cz-oracle` runs it through `respond_under` (one state gives a `Response`, two give `Responses`) with `query_buckets::named` for the registry's buckets. `cz-query/tests/model.rs`: `named_matches_recorded_corpus` (the 30 recorded cases) and `named_budgets_agree_lean_oracle` (steps and rows budgets at cost − 1, cost, cost + 1 over each case and its paired state, Rust against `lake exe cz-oracle`). `ci.sh` already runs `lean_oracle` tests of `cz-query` in the oracle step, so no new step was needed. The bindings budget is not varied by the generated run; the recorded cases cover 8, 9 and 10 against a peak of 9. Clippy clean.

## 6. Docs

- [x] 6.1 `tg.md/decisions-named-queries.md` for D1–D6 with typed edges, `tg.md/glossary.md` (`Named query`, `Query budget`) and the `tg.md/decisions-queries.md` note that the language is now built here.
  - **Spec:** proposal "Impact".
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg check` and `tg ontology check` → clean.

## 7. Gates

- [x] 7.1 `openspec validate m3-named-queries --strict`, `scripts/carve-check m3-named-queries` and `scripts/spec-lean-consistency m3-named-queries` pass.
  - **Spec:** product-spec task 3.8.
  - **Proof:** n/a (ordinary).
  - **Verify:** each exits 0 with `0 problem(s)` / `missing=0`.

- [x] 7.2 `lake exe policy-check --change m3-named-queries --strict` passes, and `tg trace record-queries --gaps` shows no gap for the three requirements.
  - **Spec:** design D6.
  - **Proof:** all six theorems.
  - **Verify:** exit 0 with no pending entry of this change.

- [ ] 7.3 `scripts/ci.sh` is green and the GitHub `ci` run on the final commit succeeds.
  - **Spec:** [[openspec:build-toolchain#Single CI entry point]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `scripts/ci.sh` → `ci: all gates passed`; the GitHub run is green.

## Workflow follow-up

- Archive `m3-named-queries`, syncing `record-queries` and `protocol-definitions` into `openspec/specs/`; then product-spec task 3.8 stays done and `m3-mcp` can list `named_query`.
