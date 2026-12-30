---
type: Decision
status: accepted
date: 2026-12-23
openspec: [record-queries]
---
# M1 record query decisions

Design decisions D1–D12 of the `m1-records-api` change: how grantee views, reads, queries, cursors, budgets and subscriptions are defined, proven and built.

## The view is computed first, and evaluation only ever sees it

`respond` builds the grantee view (`viewSet`), then evaluates the request over that view alone.

- motivated_by:: [[decisions#Tiered queries]] {weight: primary}
- motivated_by:: [[decisions#Grants as VCs]]

In Rust, query evaluation takes a `GranteeView` handle that has no path back to the owner file, so evaluation code cannot read an invisible record.

<option id="view-first" outcome="chosen">

Factor `respond = eval ∘ viewSet`. Noninterference (counts, order, cursors, errors) then follows from the factoring, both in Lean (`respond_factors`) and in Rust, by construction of the type.

</option>

<option id="filter-after" outcome="rejected">

Evaluate over the whole owner file and filter the rows afterwards. Counts, budgets, joins and timing would all depend on invisible records.

</option>

## Uniform not-found

Reading an invisible record and reading a nonexistent one give the same `NotFound`.

- motivated_by:: [[decisions#Tiered queries]]

<option id="uniform-notfound" outcome="chosen">

One error for missing, invisible, retracted and out-of-window records.

</option>

<option id="forbidden-vs-notfound" outcome="rejected">

Return `Forbidden` for invisible records. That leaks existence, which is the very leak ADR 0008 decides away at design time.

</option>

## Order key (addedAt, id) and key cursors

Node time increases within an owner file, so records admitted later always sort after every existing row.

- motivated_by:: [[decisions#File per owner VID]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

A cursor is the order key of the last row, encoded as unpadded base64url of JCS `{"a":addedAt,"i":id}`. It reveals only a row the caller has already seen.

<option id="key-cursor" outcome="chosen">

Stable under appends (`cursor_append_stable`), and the server keeps no state.

</option>

<option id="offset-cursor" outcome="rejected">

Offset cursors. They shift when records are added and depend on the size of the whole set.

</option>

<option id="sealed-cursor" outcome="rejected">

Server-sealed opaque cursors. They need a node secret, and they protect nothing: the key a cursor would hide belongs to a row the caller already holds.

</option>

## Deterministic budgets

Budgets count rows, evaluation steps and intermediate bindings.

- motivated_by:: [[decisions#Tiered queries]]
- motivated_by:: [[decisions#Lean-guided specification]]

All three are counted by the model, so `BudgetExceeded` depends only on the view and the request. A wall-clock watchdog stays outside the model as an operator safety net. It is set to 10× the worst case the step budget allows. When it fires, the caller gets `InternalError { incident }` with an opaque incident id and the operator gets an incident: a fired watchdog means the step budget is wrong, so it is not dressed up as a modelled `BudgetExceeded`. Settled with the owner on 2026-12-22.

<option id="step-budget" outcome="chosen">

Budgets in steps, rows and bindings: deterministic and provable.

</option>

<option id="time-budget" outcome="rejected">

Wall-clock budgets. Whether they trip depends on load, and that is a timing channel.

</option>

## A small named-query language

Carried for context: this change fixed only the types (D9). The language is now specified and built by `m3-named-queries`: Lean model, Rust parser, install checks and evaluator. The surface syntax and the cost model are decided in [[decisions-named-queries#Named queries use a SPARQL text subset]].

Named queries are basic graph patterns with variables and parameters, equality filters, projection, `ORDER BY` over projected variables with `(addedAt, id)` as the tiebreak, and `LIMIT`. This is a SPARQL subset that is small enough to model in Lean (ADR 0005 risk). The protocol compiler rejects anything outside it.

- motivated_by:: [[decisions#Layered protocols]]
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="bgp-subset" outcome="chosen">

BGP plus equality filters, projection, order and limit.

</option>

<option id="full-sparql" outcome="rejected">

Full SPARQL 1.1. Property paths, `SERVICE` and aggregates cannot be modelled in Lean in v1, and they make budgets hard to bound.

</option>

## Subscriptions

Local subscriptions (in-process, through the bindings) are in this change. Remote subscribers get the same event list, delivered as mailbox messages over TSP and carved with `m2-mailbox`. The model is the same for both.

- motivated_by:: [[decisions#Mailbox delivery]]
- motivated_by:: [[decisions#TSP only]]

## Timing is out of scope for v1

Responses are value-equal across states with the same grantee view, and that is what is proven.

- motivated_by:: [[decisions#Tiered queries]]

Response time may still vary with the size of the owner file through tiramemsu index lookups; a constant-shape read path is not built in v1. An owner file is single-tenant, so index timing reveals at most roughly how large the file is. Settled with the owner on 2026-12-22.

<option id="timing-out-of-scope" outcome="chosen">

State it as a non-goal and revisit it if a threat model needs it.

</option>

<option id="constant-shape" outcome="rejected">

Every read touches the index and decrypts a dummy blob when hidden. Costs a lookup and a decryption per hidden read and is hard to test reliably.

</option>

<option id="latency-floor" outcome="rejected">

Pad responses to a fixed minimum latency. Slows every read and still leaks above the floor.

</option>

## No includeRetracted flag

Owners reach retracted records through transaction-time travel (`asAt` before the retraction) and provenance queries, which already return the retraction statements.

- motivated_by:: [[decisions#Record plus projection]]

A flag can be added later without breaking anything. Settled with the owner on 2026-12-22.

## The Lean model, verified module Credenza.Query

The model is the product-spec record-queries model.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}

Its types are fixed in this change, including the `named` request and `NamedQuery`, so that `m3-named-queries` extends `gateNamed` and `evalNamed` without changing `Req` or any proof that cases on it. In this change no protocol can declare a named query, so `gateNamed` answers every named request with `unknownQuery`. `evalNamed` is an `@[irreducible] def` placeholder that `gateNamed` never lets a request reach, because the proof policy forbids `opaque` in verified modules; its body and the named-query theorems belong to `m3-named-queries`.

The model and its theorems are in the change's design, section "Capability model".

The theorems live in `CredenzaProofs.Query`. Each `Machine-checked` scenario of the specs names theorems from this list: `query_sound`, `read_sound`, `query_complete`, `pages_partition`, `owner_view_all`, `read_notfound_indistinguishable`, `respond_factors`, `query_noninterference`, `order_total`, `cursor_append_stable`, `asof_filter`, `asat_no_revival`, `query_clipped`, `query_after_revoke_empty`, `query_before_revoke_stable`, `subscribe_sound`, `subscribe_complete`, `subscribe_ends_on_revoke`, `invalid_independent`. They go into `lean/policy/theorem-index.toml` with their requirement, and the module prefix `Credenza.Query` goes into `lean/policy/verified-modules.txt`.

<option id="types-fixed-now" outcome="chosen">

Fix the request type, named constructor included, in this change. Later changes refine functions, not types.

</option>

<option id="types-grow-later" outcome="rejected">

Leave `named` out until `m3-named-queries`. Adding a constructor then breaks every proof that cases on `Req`.

</option>

## Built on the two earlier M1 changes

`GranteeView::build` reads the owner store of `m1-storage-ingest` and the grants and revocations of `m1-protocols-grants-policy`; `Entry.attrs` and `Entry.graph` come from the projection of `m1-storage-ingest`.

- motivated_by:: [[decisions#Record plus projection]] {weight: primary}

`visible` is the M0 `cz-authz` function, unchanged.

## Watchdog outside the model in M1 too

Every `respond` call, not only named queries, runs under the wall-clock watchdog (10× the worst case the request's `limit` allows).

- motivated_by:: [[decisions#Tiered queries]]

A firing returns `InternalError { incident }` (D4) and is never compared by the oracle, which treats it as a harness failure.

## Lean first

The tasks put the model, the proofs and the oracle kinds before any `cz-query` code. `lake exe policy-check --change m1-records-api` lists the carved theorems as pending until the proofs land; the final gate runs it with `--strict`.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}
