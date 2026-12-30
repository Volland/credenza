# Proposal

## Why

`m1-records-api` lets owners and grantees run fixed record queries, but a remote party still cannot ask a question the protocol author foresaw, such as "contacts by city", without being given raw read access to every record. Named queries close that gap: a protocol declares a parameterized query, the owner approves that exact query, and a grantee runs it over the grantee view only, under a budget the model counts. This change builds the language, its evaluator and its install-time validation. Its types were fixed by `m1-records-api` (D9), so no proof of that change is touched.

## What Changes

- **record-queries (critical path), tier 2:**
  - A named query runs only if it is declared in the protocol the grant names, the owner approved that exact query hash, and the grant's leaf scope has the `query` action. Otherwise the response is `UnknownQuery` (not declared or not approved) or `NoAuthority` (no `query`).
  - It is evaluated over the dataset of the named graphs of the records in the grantee view, with parameters bound as literals. The default graph, system statements and graphs of invisible records are never in the dataset, even when an IRI is shared.
  - Every named query declares a budget of rows, steps and bindings, all counted by the model. Exceeding one returns `BudgetExceeded { limit }`, a function of the view and the request only.
- **protocol-definitions:** a protocol may declare named queries with id, typed parameters, a template over its own types' graphs and a budget. Install fails with `InvalidProtocol` when a budget is missing or over the ceiling, or when a template reads outside the protocol's types.
- **The template language** is a SPARQL text subset: basic graph patterns with variables and parameters, equality filters, projection, `ORDER BY` over projected variables with `(addedAt, id)` as the tiebreak, and `LIMIT`. The protocol compiler parses it and rejects anything else.

The four open questions were settled with the owner on 2026-12-28 (design D1–D4; D5 is the cost model). All four requirements moved to this change unchanged (`scripts/carve-check m3-named-queries`).

## M3 sequence

One of the three M3 changes, next to `m3-sync` and `m3-mcp`. It has no outside prerequisite: it builds on the `Credenza.Query` model and `cz-query` crate of the archived `m1-records-api`, and on the protocol compiler of `m1-protocols-grants-policy`. `m3-mcp`'s `named_query` tool calls what this change provides.

## Capabilities

### Modified Capabilities

- `record-queries` (3 requirements added: "Named queries require approval and the query action", "Named queries see only the grantee view", "Query budgets are deterministic"). **Critical path** (adr:0017): each has a `Machine-checked` scenario naming its theorems (6 in all, design "Capability model") and a `Differential` scenario run by `cz-oracle` through kind `query-named`.
- `protocol-definitions` (1 requirement added: "Named queries are declared with budgets"). Ordinary: install validation tests.

## Non-goals

- Scoped raw queries (a later tier) and full SPARQL: property paths, `SERVICE`, aggregates, `OPTIONAL` and negation stay out of the language.
- Agent tools (`m3-mcp`) and syncing (`m3-sync`). This change provides the request the tool will send.
- Changing `Req`, `Response` or any proof of `m1-records-api`: types stay fixed, only `gateNamed` and `evalNamed` gain bodies.

## Impact

**ADRs realized:** adr:0008 (read-only leakage bounds: named queries see the grantee view only), adr:0005 (layered protocols: named queries as a bounded language) and adr:0017 (Lean-guided specification). None is amended.

**Bound by:**
- `[[decisions#Tiered queries]]`, `[[decisions#Layered protocols]]` and `[[decisions#Lean-guided specification]]`.
- `[[decisions-queries#A small named-query language]]`: the shape this change specifies.
- `m1-records-api` D4: budgets are counted by the model, never by wall-clock time.

**Docs touched:** a new `tg.md/decisions-named-queries.md` for D1–D5, and a pointer to it from `tg.md/decisions-queries.md`. The glossary entries `Named query` and `Query budget` already describe this behaviour.

**Requirements added:** `[[openspec:record-queries#Named queries require approval and the query action]]`, `[[openspec:record-queries#Named queries see only the grantee view]]`, `[[openspec:record-queries#Query budgets are deterministic]]`, `[[openspec:protocol-definitions#Named queries are declared with budgets]]`.

**Code:**
- Lean: `lean/src/Credenza/Query/Named.lean` (the language and `evalNamed`), `gateNamed` in `Respond.lean`, `lean/CredenzaProofs/Query/Named.lean`, oracle kind `query-named` and its corpus.
- Rust: the `named` module of `cz-query`, the template parser and install validation in the protocol compiler, and the owner's approval record.

**Prerequisites outside this repository:** none.
