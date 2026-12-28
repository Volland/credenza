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
