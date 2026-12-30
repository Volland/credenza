# record-queries Specification

## Purpose

Defines how reads, queries and subscriptions answer an owner or a grantee: every answer is computed over the grantee view alone, so it is visible to the caller, complete, and the same across states with the same view; reads hide existence, pages are stable under appends, and revocation ends access and open subscriptions.

## Requirements

### Requirement: Query results are visible to the caller

Every record returned by `query`, `read`, `subscribe` or a named query for a grantee SHALL satisfy `visible s g r t` (from `authorization-model`), where `t` is the node time at which the request is evaluated and `g` is the grant the request names; `respond` SHALL compute the grantee view `viewSet` first and evaluate only over it. Milestone: M1.

#### Scenario: Machine-checked soundness
- **WHEN** the proofs library builds
- **THEN** theorems `query_sound` and `read_sound` hold with axioms satisfying the proof policy: every row of a successful response for principal `grantee g` at node time `t` is a record `r` with `visible s g r t = true`

#### Scenario: Differential soundness
- **WHEN** the oracle runs kind `query-view` cases (generated states with grant chains, filters, windows and revocations, plus the corpus)
- **THEN** Rust `cz-query::respond` and the Lean `Credenza.Query.respond` agree on the JCS-canonical response, including every returned record id

#### Scenario: Record outside the grant's path
- **WHEN** grantee `did:peer:2.Bob` holds a grant with `read` on protocol `P`, path `["album"]`, and queries path `["album","photo"]` and path `["diary"]`
- **THEN** the first query returns only records under `["album"]` and the second returns zero rows, with no error

### Requirement: Every visible match is returned

For a well-formed request, the concatenation of all pages of a `query` SHALL equal the list of records in the grantee view at node time `t` that match the request's filters, in the response order, each exactly once. Milestone: M1.

#### Scenario: Machine-checked completeness
- **WHEN** the proofs library builds
- **THEN** theorems `query_complete` and `pages_partition` hold with axioms satisfying the proof policy: a record visible at `t` that matches the filters appears in exactly one page, and no row appears twice

#### Scenario: Differential completeness
- **WHEN** the oracle runs kind `query-view` cases that page with `limit` from 1 to 7 over views of 0 to 40 records
- **THEN** Rust and the Lean model agree on every page and on the `next` cursor of each page

#### Scenario: Empty view
- **WHEN** a grantee's view contains no record matching the filters
- **THEN** the response is `{rows: [], total: 0, next: null}`, never an error

### Requirement: Owner queries see every present record

A request whose principal is the owner VID (authenticated as the owner by the local keystore or, remotely, by `decide`'s `owner` witness) SHALL be evaluated over every record present at the requested transaction time, regardless of grants, custody or policy. Milestone: M1.

#### Scenario: Machine-checked owner view
- **WHEN** the proofs library builds
- **THEN** theorem `owner_view_all` holds with axioms satisfying the proof policy: `viewSet s .owner t asAt` is exactly the records present at `asAt`

#### Scenario: Differential owner view
- **WHEN** the oracle runs kind `query-view` cases with principal `owner`
- **THEN** Rust and the Lean model agree on the response for every case

### Requirement: Read hides existence

`read(id)` for a grantee SHALL return the error `NotFound` with an identical response body whether the record does not exist, is not visible, was retracted, or lies outside the grant's window or filters; responses SHALL carry no field, timing class or error detail that distinguishes these cases. Milestone: M1.

#### Scenario: Machine-checked indistinguishable not-found
- **WHEN** the proofs library builds
- **THEN** theorem `read_notfound_indistinguishable` holds with axioms satisfying the proof policy: if `id` is not in the grantee view at `t`, `respond s (.grantee g) (.read id) t` equals `.error .notFound`, the same value returned for an `id` absent from the store

#### Scenario: Differential not-found shape
- **WHEN** the oracle runs kind `query-noninterference` cases pairing a state holding an invisible record `id` with the same state without it
- **THEN** Rust returns byte-identical JCS responses for `read(id)` in both states, and both equal the Lean model's response

#### Scenario: Invisible versus nonexistent
- **WHEN** a grantee reads `bafy…A` (exists, owner-only) and `bafy…Z` (never existed)
- **THEN** both responses are `{"error":"NotFound"}` with no other field

### Requirement: Responses depend only on the grantee view

Rows, `total` counts, order, pagination cursors, `NotFound` and `BudgetExceeded` results SHALL be functions of the request and the grantee view alone: two states whose grantee views at `t` are equal SHALL give identical responses to every request. Records outside the view SHALL NOT influence any observable. Milestone: M1.

#### Scenario: Machine-checked noninterference
- **WHEN** the proofs library builds
- **THEN** theorems `respond_factors` and `query_noninterference` hold with axioms satisfying the proof policy: `respond s p q t = eval (viewSet s p t) q`, so `viewSet s p t = viewSet s' p t → respond s p q t = respond s' p q t`

#### Scenario: Differential noninterference
- **WHEN** the oracle runs kind `query-noninterference` cases: pairs of states that differ only in records, grants and graphs outside the grantee's view (generated by adding up to 20 invisible records to a base state)
- **THEN** Rust returns identical JCS responses for both states of each pair, and both equal the Lean model's response

#### Scenario: Count does not leak
- **WHEN** an owner adds 1000 owner-custody records to a protocol a grantee can partly read
- **THEN** the grantee's `total` for every query is unchanged

### Requirement: Pagination is stable under appends

Results SHALL be ordered by `(addedAt, id)` ascending (node time, then record id bytewise), and a cursor SHALL encode only the order key of the last returned row. Resuming with a cursor after new admissions SHALL return every remaining row once; new records appear only after rows already returned. Milestone: M1.

#### Scenario: Machine-checked cursor stability
- **WHEN** the proofs library builds
- **THEN** theorems `order_total` and `cursor_append_stable` hold with axioms satisfying the proof policy: if `s'` extends `s` by admissions at node times greater than every `addedAt` in `s`, resuming the same cursor on `s'` returns the rows of `s` not yet returned, followed by visible new rows

#### Scenario: Differential pagination under appends
- **WHEN** the oracle runs kind `query-view` traces that interleave paging with up to 10 admissions
- **THEN** Rust and the Lean model agree on every page

#### Scenario: Tampered cursor
- **WHEN** a client sends a cursor that does not decode to an order key
- **THEN** the response is `InvalidQuery { field: "cursor" }`, decided before any record is read

### Requirement: Valid time selects with asOf

A `query` with `asOf: v` SHALL return only records whose valid interval contains `v` (`validFrom ≤ v < validUntil`, an absent bound unbounded), where valid time comes from the content (`validFrom`/`validUntil`), never from node time; without `asOf`, no valid-time filter applies. Milestone: M1.

#### Scenario: Machine-checked valid-time filter
- **WHEN** the proofs library builds
- **THEN** theorem `asof_filter` holds with axioms satisfying the proof policy: a row of a response with `asOf v` has `validAt r v = true`, and every visible matching record with `validAt r v` is returned

#### Scenario: Differential valid-time filter
- **WHEN** the oracle runs kind `query-view` cases with `asOf` values on, before and after interval bounds
- **THEN** Rust and the Lean model agree on the rows

#### Scenario: Credential valid on a date
- **WHEN** a credential has `validFrom 2026-01-01T00:00:00Z`, `validUntil 2027-01-01T00:00:00Z` and a grantee queries with `asOf 2026-12-31T23:59:59Z` and again with `asOf 2027-01-01T00:00:00Z`
- **THEN** the first query returns it and the second does not

### Requirement: Transaction-time travel never revives access

A request with `asAt: t'` (t' ≤ t) SHALL return records present at node time `t'` (added at or before `t'` and not retracted at or before `t'`), with visibility still judged at the evaluation node time `t`; a request with `t' > t` SHALL fail with `InvalidQuery { field: "asAt" }`. Milestone: M1.

#### Scenario: Machine-checked no revival
- **WHEN** the proofs library builds
- **THEN** theorem `asat_no_revival` holds with axioms satisfying the proof policy: `r ∈ rows (respond s (.grantee g) q t)` with `q.asAt = some t'` implies `visible s g r t = true`, even when `visible s g r t' = true` held at `t'`

#### Scenario: Differential transaction-time travel
- **WHEN** the oracle runs kind `query-view` cases with retractions, revocations and `asAt` values before and after them
- **THEN** Rust and the Lean model agree on the rows

#### Scenario: Revoked grantee looks into the past
- **WHEN** a grant revoked at node time 500 is used at node time 600 with `asAt 400`
- **THEN** the response has zero rows

### Requirement: Grant start clips query results

For a grant without `history: true`, query, read and subscribe results SHALL exclude every record whose `addedAt` is earlier than the grant window's start in node time; with `history: true`, they SHALL include them. Milestone: M1.

#### Scenario: Machine-checked clipping
- **WHEN** the proofs library builds
- **THEN** theorem `query_clipped` holds with axioms satisfying the proof policy, derived from `view_clipped` of `[[openspec:authorization-model#Grantee view is clipped to grant start]]`

#### Scenario: Differential clipping
- **WHEN** the oracle runs kind `query-view` cases with records added before, at and after the grant start, with and without `history`
- **THEN** Rust and the Lean model agree on the rows

### Requirement: Revocation ends query access

A request evaluated at node time `t` under a grant whose chain has a link revoked at node time `tr ≤ t` SHALL return no rows and `NotFound` for every `read`; requests evaluated before `tr` SHALL be unaffected by the revocation. Milestone: M1.

#### Scenario: Machine-checked revocation
- **WHEN** the proofs library builds
- **THEN** theorems `query_after_revoke_empty` and `query_before_revoke_stable` hold with axioms satisfying the proof policy, derived from `view_chain_revoked` and `revoke_later_stable`

#### Scenario: Differential revocation
- **WHEN** the oracle runs kind `query-view` cases that revoke the leaf, a middle link or the root of a chain at node times before, at and after the query
- **THEN** Rust and the Lean model agree on every response

#### Scenario: Parent revoked
- **WHEN** an owner revokes grant `G1` at node time 100 and `G2` was delegated from `G1`
- **THEN** a query under `G2` at node time 100 returns zero rows

### Requirement: Subscriptions deliver exactly the visible admissions

A subscription opened at node time `t0` under grant `g` SHALL deliver, in admission order and once each, every record admitted after `t0` that is visible under `g` at its admission node time and matches the filters, and nothing else; it SHALL end with event `ended { reason: "grant-revoked" }` at the first revocation of a chain link. Milestone: M1.

#### Scenario: Machine-checked subscription
- **WHEN** the proofs library builds
- **THEN** theorems `subscribe_sound`, `subscribe_complete` and `subscribe_ends_on_revoke` hold with axioms satisfying the proof policy

#### Scenario: Differential subscription
- **WHEN** the oracle runs kind `query-subscribe` traces of admissions, retractions and revocations
- **THEN** Rust and the Lean model agree on the delivered event list

#### Scenario: Revocation closes the stream
- **WHEN** a subscription is open and the owner revokes its grant at node time 900, and a matching record is admitted at node time 901
- **THEN** the subscriber receives `ended { reason: "grant-revoked" }` and not the record

#### Scenario: Remote subscribers
- **WHEN** the subscriber is a remote party
- **THEN** events are delivered as mailbox messages over TSP (mailbox capability), with the same event list

### Requirement: Invalid requests are rejected before evaluation

A malformed request (unknown field, bad filter, cursor or `asAt`, parameter of the wrong type, `limit` outside 1–1000) SHALL fail with `InvalidQuery { field }` decided from the request alone, before the grantee view is computed, so its outcome does not depend on stored records. Milestone: M1.

#### Scenario: Machine-checked request validation
- **WHEN** the proofs library builds
- **THEN** theorem `invalid_independent` holds with axioms satisfying the proof policy: `validate q = .error e → respond s p q t = .error e` for every `s`, `p`, `t`

#### Scenario: Differential request validation
- **WHEN** the oracle runs kind `query-view` cases with generated malformed requests
- **THEN** Rust and the Lean model agree on the `InvalidQuery` field

#### Scenario: Limit out of range
- **WHEN** a client sends `limit: 0` or `limit: 1001`
- **THEN** the response is `InvalidQuery { field: "limit" }`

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
