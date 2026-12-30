---
type: Decision
status: accepted
date: 2026-12-28
openspec: [record-queries, protocol-definitions]
---
# M3 named-query decisions

Decisions of the `m3-named-queries` change, settled with the owner on 2026-12-28 before the four requirements moved from `product-spec`: the template language, what approval binds to, the row limit and the budget ceilings.

## Named queries use a SPARQL text subset

D1: a template is a restricted `SELECT` string that the protocol compiler parses; anything outside the subset fails install with `InvalidProtocol`.

- motivated_by:: [[decisions-queries#A small named-query language]] {weight: primary}
- motivated_by:: [[decisions#Layered protocols]]

<option id="sparql-subset" outcome="chosen">

SPARQL text subset: familiar to protocol authors and the shape `m1-records-api` D5 already fixed.

</option>

<option id="json-patterns" outcome="rejected">

A JSON pattern language: no SPARQL parser, but a new language to document.

</option>

## Approval binds to the hash of the query alone

D2: the owner approves the hash of the canonical query (id, parameters, template, budget), so an unchanged query keeps its approval across a protocol update and a changed one is `UnknownQuery` until re-approved.

- motivated_by:: [[decisions#Tiered queries]] {weight: primary}

<option id="query-hash" outcome="chosen">

Hash of the query alone, keyed by `(protocol, id, hash)`.

</option>

<option id="protocol-hash" outcome="rejected">

Hash of the whole protocol: every update would invalidate every approval.

</option>

## Rows over the budget are an error and LIMIT must fit

D3: more rows than `maxRows` is `BudgetExceeded { limit: "rows" }`, and install rejects a template whose `LIMIT` exceeds `maxRows`, so a `LIMIT`-bounded query never fails on rows.

- motivated_by:: [[decisions#Tiered queries]]

<option id="error-limit-fits" outcome="chosen">

Error on overflow, with `LIMIT ≤ maxRows` checked at install.

</option>

<option id="truncate" outcome="rejected">

Truncate at `maxRows` with a flag: it changes the stated `BudgetExceeded` behaviour for rows.

</option>

## Budget ceilings are fixed by the protocol rules

D4: install enforces at most 10,000 rows, 1,000,000 steps and 100,000 bindings. They are constants of the model, so an install gives the same answer on every host.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}

<option id="fixed-ceilings" outcome="chosen">

Fixed ceilings written into the model.

</option>

<option id="host-ceilings" outcome="rejected">

Ceilings as relay or owner settings: an install could succeed on one host and fail on another.

</option>

## The cost model is part of the Lean model

D5: one step per triple examined while joining a pattern, and `bindings` is the size of the largest intermediate binding set, so `evalNamed` takes no clock and the Rust evaluator increments the same counters at the same points.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}

## Where limits are checked in the Lean model

Built for tasks 2.1 and 2.2: steps are charged per pattern before the join and bindings are checked after it, so the first limit reached (steps, then bindings, then rows) is the one reported, and the Rust evaluator must check at the same points.

`gateNamed` answers `UnknownQuery` for an undeclared or unapproved hash, `NoAuthority` for a grant without `query` on the protocol, and `InvalidQuery "args"` when the arguments do not name exactly the declared parameters.

- motivated_by:: [[decisions-named-queries#The cost model is part of the Lean model]]
- motivated_by:: [[decisions#Lean-guided specification]] {weight: secondary}

A template without `LIMIT` takes `rows + 1` as its limit, the least value that still shows an oversized result as `BudgetExceeded rows` instead of cutting it (D3); the Rust parser must produce the same `limit`.

The oracle kind `query-named` takes one state or two (`stateB`, equal datasets) and answers a `Response` or both. Its 30 hand-written queries run over one contact graph whose invisible entry reuses the visible IRI `c1`, with budgets at cost − 1, cost and cost + 1; the expected results were worked out by hand and the model reproduces all of them.

## The Rust template parser mirrors the Lean parser

Built for task 5.1: `cz_protocol::named::parse_named_query` tokenizes and parses the same subset in the same order as `Credenza.Query.parse` and returns the model's `NamedQuery`, so the differential run compares parsed queries, not text.

The one deliberate difference is a `LIMIT` beyond `u64`, which saturates where the model's `Nat` is unbounded; install refuses both. The parser is registered in the fuzz registry as `fuzz_named_query`.

- motivated_by:: [[decisions-named-queries#Named queries use a SPARQL text subset]]
- motivated_by:: [[decisions-m0#M0 toolchain decisions#Parser-fuzzing registry]]

## Install checks a protocol's named queries

Built for task 5.2: a protocol may carry a `queries` member, and install refuses a missing or over-ceiling budget, a `LIMIT` above `maxRows`, wrong `params`, and any predicate or class outside its own shapes.

Each refusal is an `InvalidProtocol` at `/queries/<id>/<member>` naming the query. "The protocol's types" means the shapes' `sh:path`, `sh:class` and `sh:targetClass` terms; a variable predicate is allowed because the dataset is already the protocol's own. Parameters carry names only, because the model has no parameter types.

- motivated_by:: [[decisions-named-queries#Rows over the budget are an error and LIMIT must fit]]
- motivated_by:: [[decisions-named-queries#Budget ceilings are fixed by the protocol rules]]

## The Rust evaluator counts at the model's points

Built for task 5.3: `cz_query::named::run_named` charges `bindings × |dataset|` steps before each pattern's join, checks the binding set after it and the rows at the end, so the first limit reached is the one the Lean model reports.

It sees only the grantee view's dataset, never the owner file, and reads no clock. Sorting is stable and bytewise, the same order as the model's string comparison.

- motivated_by:: [[decisions-named-queries#Where limits are checked in the Lean model]]
- motivated_by:: [[decisions-named-queries#The cost model is part of the Lean model]]

## Approval is an owner-only record of credenza:protocols

Built for task 5.4: the owner approves a named query with a `queryApproval` record, created only for a query that a current installed protocol declares, and withdraws it by deleting that record.

A policy record was rejected because policy is deny-only and compiled by `cz-policy`, and an approval is an allow. The query hash is taken over the protocol's URI, not its hash, so an unchanged query keeps its approval across a protocol update; this changed the release hash of `credenza:protocols`.

- motivated_by:: [[decisions-named-queries#Approval binds to the hash of the query alone]] {weight: primary}
- motivated_by:: [[decisions-protocols#M1 protocol, grant and policy decisions#Install is an owner-signed record]]

## The Rust side runs query-named through the oracle

Built for task 5.5: `CaseBody::QueryNamed` carries one state, or two with equal datasets, and `cz-oracle` answers it through the real `respond_under`, so the gate, evaluator and budgets are the code under test.

`cz-query`'s `named_budgets_agree_lean_oracle` sets the steps and rows budgets of every recorded case to cost − 1, cost and cost + 1, and Rust and Lean agree on all of them. The buckets are computed from the case; the bindings budget is only checked by the recorded cases, not varied.

- motivated_by:: [[decisions-named-queries#The Rust evaluator counts at the model's points]]
