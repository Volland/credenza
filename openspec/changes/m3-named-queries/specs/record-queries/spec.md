## ADDED Requirements

### Requirement: Named queries require approval and the query action

A named query SHALL run only if it is declared in the protocol the grant names, the owner approved that exact query version (hash), and the grant's leaf scope includes the `query` action for the protocol; otherwise the response SHALL be `UnknownQuery` when it is not declared or not approved, and `NoAuthority` when the grant lacks `query`. Milestone: M3.

#### Scenario: Machine-checked named-query gate
- **WHEN** the proofs library builds
- **THEN** theorems `named_needs_approval` and `named_needs_query_action` hold with axioms satisfying the proof policy

#### Scenario: Differential named-query gate
- **WHEN** the oracle runs kind `query-named` cases with unapproved queries, changed query hashes and grants with and without `query`
- **THEN** Rust and the Lean model agree on the response

#### Scenario: Protocol update changes the query
- **WHEN** a protocol update changes the body of `contacts.byCity`, so its hash changes, and the owner has not yet approved the new version
- **THEN** calling `contacts.byCity` returns `UnknownQuery`

### Requirement: Named queries see only the grantee view

A named query SHALL be evaluated over the dataset made of the named graphs of the records in the grantee view, with parameters bound as literals; the default graph, system statements (grants, policy, receipts, relationships) and graphs of invisible records SHALL NOT be part of the dataset. Milestone: M3.

#### Scenario: Machine-checked restricted dataset
- **WHEN** the proofs library builds
- **THEN** theorems `named_dataset_restricted` and `named_noninterference` hold with axioms satisfying the proof policy: every binding of a result is drawn from triples of `datasetOf (viewSet s p t)`

#### Scenario: Differential restricted dataset
- **WHEN** the oracle runs kind `query-named` cases including paired states that share IRIs (such as the same `did:` IRI) between visible and invisible graphs
- **THEN** Rust and the Lean model agree on the rows, and the paired states give identical responses

#### Scenario: Shared IRI across graphs
- **WHEN** a visible graph and an invisible graph both mention `did:web:alice.example`, and a named query joins on that IRI
- **THEN** the join uses only triples from the visible graph

### Requirement: Query budgets are deterministic

Every named query SHALL declare a budget of rows, evaluation steps and intermediate bindings; exceeding any limit SHALL return `BudgetExceeded { limit: "rows" | "steps" | "bindings" }`, determined by the query, its parameters and the grantee view only, never by wall-clock time or load. Milestone: M3.

#### Scenario: Machine-checked deterministic budgets
- **WHEN** the proofs library builds
- **THEN** theorems `budget_deterministic` and `budget_respected` hold with axioms satisfying the proof policy: evaluation never returns more rows or uses more steps than the budget, and `BudgetExceeded` is a function of `viewSet` and the request

#### Scenario: Differential budgets
- **WHEN** the oracle runs kind `query-named` cases with budgets at, one below and one above the exact cost of each query
- **THEN** Rust and the Lean model agree on success or the reported limit

#### Scenario: Step limit hit
- **WHEN** a query with `steps: 10000` would need 10001 steps over the grantee view
- **THEN** the response is `BudgetExceeded { limit: "steps" }` every time it is run on that view
