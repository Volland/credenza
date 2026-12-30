# Design

## Context

A protocol author can foresee questions a remote party will ask ("contacts by city") that fixed record queries answer badly. Named queries let the protocol declare them. The owner approves each one by hash, a grantee with the `query` action runs it, and it sees only the grantee view. `m1-records-api` fixed the types (`Req.named`, `NamedQuery`, `gateNamed`, an opaque `evalNamed`) and D5 fixed the shape of the language, so this change adds bodies and proofs, not new types. It carries four requirements unchanged from `product-spec` and is on the critical path (adr:0017).

## Goals / Non-Goals

**Goals**
- A small query language the protocol compiler parses and the Lean model evaluates with a step counter.
- A gate that needs declaration, owner approval of the exact query hash, and the `query` action.
- Evaluation over the grantee view's dataset only, with budgets counted by the model.

**Non-Goals**
- Full SPARQL, scoped raw queries, aggregates, `OPTIONAL`, negation, property paths.
- Any change to `Req`, `Response` or an `m1-records-api` proof.
- Agent tooling (`m3-mcp`) and sync (`m3-sync`).

## Decisions

### D1. The template is a SPARQL text subset

A query template is a restricted `SELECT` string: a basic graph pattern over `?variables` and `$parameters`, equality `FILTER`s, a projection, `ORDER BY` over projected variables and `LIMIT`. The protocol compiler parses it and install fails with `InvalidProtocol` for anything else. Settled with the owner on 2026-12-28.

<option id="sparql-subset" outcome="chosen">

SPARQL text subset. Familiar to protocol authors, and it matches the shape D5 of `m1-records-api` already fixed.

</option>

<option id="json-patterns" outcome="rejected">

A JSON pattern language. It avoids a SPARQL parser, but it is a new language to document and teach.

</option>

### D2. Approval binds to the hash of the query alone

The owner approves a query by the hash of its canonical form: id, parameters, template and budget. A protocol update that leaves a query unchanged keeps its approval, and changing any part of it makes the new hash `UnknownQuery` until the owner approves it. Settled on 2026-12-28.

<option id="query-hash" outcome="chosen">

Hash of the query alone. Re-approval is needed only for what changed.

</option>

<option id="protocol-hash" outcome="rejected">

Hash of the whole protocol. Any update would invalidate every approval, including for unchanged queries.

</option>

### D3. Rows over the budget are an error, and LIMIT must fit

A result with more rows than `maxRows` returns `BudgetExceeded { limit: "rows" }`, as the requirement says. A template's own `LIMIT` is allowed but install fails with `InvalidProtocol` when it exceeds `maxRows`, so a query bounded by `LIMIT` never fails on rows. Settled on 2026-12-28.

<option id="error-limit-fits" outcome="chosen">

Error on overflow, with `LIMIT ≤ maxRows` checked at install.

</option>

<option id="truncate" outcome="rejected">

Truncate at `maxRows` with a flag. It changes the stated `BudgetExceeded` behaviour for rows.

</option>

### D4. Budget ceilings are fixed by the protocol rules

Install enforces `maxRows ≤ 10,000`, `maxSteps ≤ 1,000,000` and `maxBindings ≤ 100,000`. They are constants of the model, not node settings, so the install result never depends on the host. The wall-clock watchdog of `m1-records-api` D4 is 10× the worst case the step ceiling allows. Settled on 2026-12-28.

<option id="fixed-ceilings" outcome="chosen">

Fixed ceilings in the requirement set.

</option>

<option id="host-ceilings" outcome="rejected">

Ceilings as relay or owner settings. More flexible, but an install would succeed on one host and fail on another.

</option>

### D5. The cost model is part of the Lean model

The model counts one step per triple examined while joining a pattern against the dataset, and `bindings` is the size of the largest intermediate binding set. Both are functions of the dataset, query and arguments, so `evalNamed` takes no clock and `BudgetExceeded` cannot depend on load. The Rust evaluator increments the same counters at the same points, and the oracle checks success or the reported limit at cost − 1, cost and cost + 1.

### D6. Lean first

The tasks put the language and `evalNamed` body, the six theorems and the `query-named` oracle kind before any Rust, as `m1-records-api` did. `lake exe policy-check --change m3-named-queries --strict` is the final gate.

## Rust shape

- **Parser and install validation:** the template parser and the budget, `LIMIT` and own-types checks live in the protocol compiler (`cz-protocol`), because install is where `InvalidProtocol` is raised. The parser output is the Lean `NamedQuery`.
- **Evaluator:** the `named` module of `cz-query`, with a step counter. It takes `&GranteeView`, never `&OwnerFile`, like every other evaluation function there.
- **Gate and approval:** `respond` gains the declared, approved and `query`-action checks in `gateNamed`'s image. The approval is stored in the owner file as a statement keyed by query hash (see Open Questions).

## Evidence

Each requirement is covered by its `Machine-checked` and `Differential` scenarios, except install validation (ordinary tests). The seeded failures: an unapproved hash, a changed body, a grant without `query`, a shared IRI between a visible and an invisible graph, and budgets one below, at and one above the cost. The grantee-view tests of `m1-records-api` stay unchanged and must keep passing.

## Capability model

### record-queries

#### Lean model

```lean
namespace Credenza.Query

-- Types are fixed by m1-records-api (D9). This change gives these bodies.
def parse (hash protocol : Hash) (budget : (rows : Nat) × (steps : Nat) × Nat) (text : String) : Except ParseError NamedQuery  -- the SPARQL subset (D1)
def gateNamed (s : QState) (p : Principal) : Req → Except Err (Option (NamedQuery × List (String × String)))
def evalNamed (ds : List (String × String × String)) (q : NamedQuery) (args : List (String × String))
  : Except Limit (List (List (String × String)))            -- fuel = q.budget.steps (D5)
def stepsUsed (ds : List (String × String × String)) (q : NamedQuery) (args : List (String × String)) : Nat

-- Theorems (CredenzaProofs.Query.Named)
theorem named_needs_approval : respond s p (.named pr qid args) t ≠ .error .unknownQuery →
  (∃ nq, (pr, nq) ∈ s.namedQueries ∧ nq.hash = qid) ∧ qid ∈ s.approved
theorem named_needs_query_action : respond s (.grantee g) (.named pr qid args) t = .bindings bs →
  .query ∈ g.scope.actions ∧ g.scope.protocol = pr
theorem named_dataset_restricted : respond s p (.named pr qid args) t = .bindings bs → b ∈ bs →
  ∀ v ∈ b.map (·.2), (∃ tr ∈ datasetOf (viewSet s p t t), v = tr.1 ∨ v = tr.2.1 ∨ v = tr.2.2) ∨ v ∈ args.map (·.2)
theorem named_noninterference : datasetOf (viewSet s p t t) = datasetOf (viewSet s' p t t) →
  gateNamed s p (.named pr qid args) = gateNamed s' p (.named pr qid args) →
  respond s p (.named pr qid args) t = respond s' p (.named pr qid args) t
theorem budget_deterministic : datasetOf (viewSet s p t t) = datasetOf (viewSet s' p t t) →
  gateNamed s p (.named pr qid args) = gateNamed s' p (.named pr qid args) →
  respond s p (.named pr qid args) t = .error (.budgetExceeded l) →
  respond s' p (.named pr qid args) t = .error (.budgetExceeded l)
theorem budget_respected : evalNamed ds q args = .ok bs → bs.length ≤ q.budget.1 ∧ stepsUsed ds q args ≤ q.budget.2.1

end Credenza.Query
```

The model is the `m1-records-api` model with `evalNamed` and `gateNamed` given bodies. `budget_deterministic` is a corollary of `named_noninterference` plus `evalNamed` being a total function of the dataset, query and arguments. Since `evalNamed` takes no clock, wall-clock time cannot enter. The ceilings of D4 are checked at install, not by `evalNamed`.

#### Oracle

- `query-named`: `{state, principal, protocol, queryId, args, at}` → JCS `Response`, including the `budgetExceeded` limit. Registered in `lean/oracle/kinds.toml`. Buckets: `gate:unknown|no-authority|ok`, `limit:rows|steps|bindings|none` and `dataset:shared-iri|disjoint`.

Generators: 30 hand-written queries and generated parameter bindings, with budgets at cost − 1, cost and cost + 1. Paired states differ only in invisible graphs, some of which reuse IRIs of visible ones, and must give identical responses. The corpus is `lean/oracle/cases/query/named-*.jsonl`.

### protocol-definitions

Ordinary. Install validation of named queries has no Lean model: its tests are the scenarios of "Named queries are declared with budgets", plus the D3 and D4 checks.

## Pins

- No new external crates and no new Lean packages. The toolchain stays at `lean/lean-toolchain`.
- tiramemsu stays at the workspace pin: the evaluator reads a `GranteeView`, which `m1-records-api` already builds.

## Risks / Trade-offs

- **A parser is attack surface:** a SPARQL-subset parser takes protocol text from other parties → it is registered in `fuzz/parsers.toml` with a cargo-fuzz target, as the parser-coverage gate requires.
- **Step counts must match across languages:** a one-off difference in where Rust counts a step shows as a differing `BudgetExceeded` → the oracle cases sit at cost − 1, cost and cost + 1 for all 30 queries.
- **Approval by query hash:** two protocols declaring the same query text share one hash → the gate also needs the protocol and id, so approval is keyed by `(protocol, id, hash)`.

## Migration Plan

Additive. Before this change no protocol could declare a named query and `gateNamed` answered every named request with `UnknownQuery`. Existing protocols are unaffected, and `Req`, `Response` and the stored `NamedQuery` type do not change. Rollback: restore `gateNamed` to the constant `UnknownQuery`.

## Open Questions

- **Settled in task 5.4 (2026-12-29).** The owner approves a query with a `queryApproval` record of `credenza:protocols` (owner-only), keyed by `(protocol, id, hash)`; a policy record was rejected because policy is deny-only.
