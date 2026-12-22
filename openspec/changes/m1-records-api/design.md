# Design

## Context

This change implements tier 1 of record queries: `query`, `read` and local `subscribe` over an owner store, for the owner and for grantees. It is on the critical path: every response to a grantee must contain exactly what the proven authorization model makes visible, and must reveal nothing about anything else. Its twelve requirements were carved unchanged from `product-spec`. Its decisions are the product-spec record-queries decisions (D1–D8), including the three settled with the owner on 2026-12-22, plus the decisions the carve needed (D9–D12).

## Goals / Non-Goals

**Goals:**
- `respond = eval ∘ viewSet`, proven in Lean (soundness, completeness, noninterference, cursor stability, valid and transaction time, clipping, revocation, subscriptions) before the Rust code is written.
- Rust `cz-query` agrees with the Lean model on every oracle case, and cannot read outside the grantee view by construction of its types.
- The records API (write, read, query, subscribe) is exposed through the `credenza` facade and every binding.

**Non-Goals:**
- Named queries, their budgets and the wall-clock watchdog's budget role: `m3-named-queries`.
- Remote subscriptions over TSP: `m2-mailbox`.
- Timing side channels (D7): responses are value-equal, not time-equal.

## Decisions

### D1. The view is computed first, and evaluation only ever sees it

`respond` builds the grantee view (`viewSet`), then evaluates the request over that view alone. In Rust, query evaluation takes a `GranteeView` handle that has no path back to the owner file, so evaluation code cannot read an invisible record.

- motivated_by:: [[decisions#Tiered queries]] {weight: primary}
- motivated_by:: [[decisions#Grants as VCs]]

<option id="view-first" outcome="chosen">

Factor `respond = eval ∘ viewSet`. Noninterference (counts, order, cursors, errors) then follows from the factoring, both in Lean (`respond_factors`) and in Rust, by construction of the type.

</option>

<option id="filter-after" outcome="rejected">

Evaluate over the whole owner file and filter the rows afterwards. Counts, budgets, joins and timing would all depend on invisible records.

</option>

### D2. Uniform not-found

Reading an invisible record and reading a nonexistent one give the same `NotFound`.

- motivated_by:: [[decisions#Tiered queries]]

<option id="uniform-notfound" outcome="chosen">

One error for missing, invisible, retracted and out-of-window records.

</option>

<option id="forbidden-vs-notfound" outcome="rejected">

Return `Forbidden` for invisible records. That leaks existence, which is the very leak ADR 0008 decides away at design time.

</option>

### D3. Order key `(addedAt, id)` and key cursors

Node time increases within an owner file, so records admitted later always sort after every existing row. A cursor is the order key of the last row, encoded as unpadded base64url of JCS `{"a":addedAt,"i":id}`. It reveals only a row the caller has already seen.

- motivated_by:: [[decisions#File per owner VID]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="key-cursor" outcome="chosen">

Stable under appends (`cursor_append_stable`), and the server keeps no state.

</option>

<option id="offset-cursor" outcome="rejected">

Offset cursors. They shift when records are added and depend on the size of the whole set.

</option>

<option id="sealed-cursor" outcome="rejected">

Server-sealed opaque cursors. They need a node secret, and they protect nothing: the key a cursor would hide belongs to a row the caller already holds.

</option>

### D4. Deterministic budgets

Budgets count rows, evaluation steps and intermediate bindings. All three are counted by the model, so `BudgetExceeded` depends only on the view and the request. A wall-clock watchdog stays outside the model as an operator safety net. It is set to 10× the worst case the step budget allows. When it fires, the caller gets `InternalError { incident }` with an opaque incident id and the operator gets an incident: a fired watchdog means the step budget is wrong, so it is not dressed up as a modelled `BudgetExceeded`. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Tiered queries]]
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="step-budget" outcome="chosen">

Budgets in steps, rows and bindings: deterministic and provable.

</option>

<option id="time-budget" outcome="rejected">

Wall-clock budgets. Whether they trip depends on load, and that is a timing channel.

</option>

### D5. A small named-query language

Carried for context: the language itself is specified and built by `m3-named-queries`; this change fixes only its types (D9).

Named queries are basic graph patterns with variables and parameters, equality filters, projection, `ORDER BY` over projected variables with `(addedAt, id)` as the tiebreak, and `LIMIT`. This is a SPARQL subset that is small enough to model in Lean (ADR 0005 risk). The protocol compiler rejects anything outside it.

- motivated_by:: [[decisions#Layered protocols]]
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="bgp-subset" outcome="chosen">

BGP plus equality filters, projection, order and limit.

</option>

<option id="full-sparql" outcome="rejected">

Full SPARQL 1.1. Property paths, `SERVICE` and aggregates cannot be modelled in Lean in v1, and they make budgets hard to bound.

</option>

### D6. Subscriptions

Local subscriptions (in-process, through the bindings) are in this change. Remote subscribers get the same event list, delivered as mailbox messages over TSP and carved with `m2-mailbox`. The model is the same for both.

- motivated_by:: [[decisions#Mailbox delivery]]
- motivated_by:: [[decisions#TSP only]]

### D7. Timing is out of scope for v1

Responses are value-equal across states with the same grantee view, and that is what is proven. Response time may still vary with the size of the owner file through tiramemsu index lookups; a constant-shape read path is not built in v1. An owner file is single-tenant, so index timing reveals at most roughly how large the file is. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Tiered queries]]

<option id="timing-out-of-scope" outcome="chosen">

State it as a non-goal and revisit it if a threat model needs it.

</option>

<option id="constant-shape" outcome="rejected">

Every read touches the index and decrypts a dummy blob when hidden. Costs a lookup and a decryption per hidden read and is hard to test reliably.

</option>

<option id="latency-floor" outcome="rejected">

Pad responses to a fixed minimum latency. Slows every read and still leaks above the floor.

</option>

### D8. No `includeRetracted` flag

Owners reach retracted records through transaction-time travel (`asAt` before the retraction) and provenance queries, which already return the retraction statements. A flag can be added later without breaking anything. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Record plus projection]]

### D9. The Lean model (verified module `Credenza.Query`)

The model is the product-spec record-queries model. Its types are fixed in this change, including the `named` request and `NamedQuery`, so that `m3-named-queries` extends `gateNamed` and `evalNamed` without changing `Req` or any proof that cases on it. In this change no protocol can declare a named query, so `gateNamed` answers every named request with `unknownQuery`. `evalNamed` is `opaque`: it introduces no axiom, and its body and the named-query theorems belong to `m3-named-queries`.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}

The model and its theorems are in "Capability model" below.


The theorems live in `CredenzaProofs.Query`. Each `Machine-checked` scenario of the specs names theorems from this list: `query_sound`, `read_sound`, `query_complete`, `pages_partition`, `owner_view_all`, `read_notfound_indistinguishable`, `respond_factors`, `query_noninterference`, `order_total`, `cursor_append_stable`, `asof_filter`, `asat_no_revival`, `query_clipped`, `query_after_revoke_empty`, `query_before_revoke_stable`, `subscribe_sound`, `subscribe_complete`, `subscribe_ends_on_revoke`, `invalid_independent`. They go into `lean/policy/theorem-index.toml` with their requirement, and the module prefix `Credenza.Query` goes into `lean/policy/verified-modules.txt`.

<option id="types-fixed-now" outcome="chosen">

Fix the request type, named constructor included, in this change. Later changes refine functions, not types.

</option>

<option id="types-grow-later" outcome="rejected">

Leave `named` out until `m3-named-queries`. Adding a constructor then breaks every proof that cases on `Req`.

</option>

### D10. Built on the two earlier M1 changes

`GranteeView::build` reads the owner store of `m1-storage-ingest` and the grants and revocations of `m1-protocols-grants-policy`; `Entry.attrs` and `Entry.graph` come from the projection of `m1-storage-ingest`. `visible` is the M0 `cz-authz` function, unchanged.

- motivated_by:: [[decisions#Record plus projection]] {weight: primary}

### D11. Watchdog outside the model in M1 too

Every `respond` call, not only named queries, runs under the wall-clock watchdog (10× the worst case the request's `limit` allows). A firing returns `InternalError { incident }` (D4) and is never compared by the oracle, which treats it as a harness failure.

- motivated_by:: [[decisions#Tiered queries]]

### D12. Lean first

The tasks put the model, the proofs and the oracle kinds before any `cz-query` code. `lake exe policy-check --change m1-records-api` lists the carved theorems as pending until the proofs land; the final gate runs it with `--strict`.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}

## Rust shape

- **Crate.** `cz-query` (depends on `cz-model`, `cz-authz`). The crate has four modules:
  - `view`: `GranteeView`, built by `GranteeView::build(&OwnerFile, &Principal, NodeTime, as_at)`. It holds only visible entries and their graphs.
  - `records`: `query`, `read`.
  - `subscribe`: `Subscription`, which consumes the admission stream.
  - `named`: the compiled `NamedQuery`, plus `eval` with a step counter.
- **Public API.** `pub fn respond(file: &OwnerFile, p: &Principal, req: &Req, now: NodeTime) -> Response`. This is the only entry point. Every evaluation function takes `&GranteeView`, never `&OwnerFile`; a `deny(clippy::disallowed_types)` rule forbids `OwnerFile` in `records`, `named` and `subscribe`.
- **Mapping to the Lean model.** `Entry` ↔ `cz_model::RecordView`. `QFilter` ↔ `cz_query::Filter`. `Key` ↔ `(NodeTime, RecordId)`. The JSON encoding is the oracle case format.
- **Storage.** `GranteeView::build` runs over tiramemsu with a named-graph allowlist, so the default graph and system graphs are never in the allowlist. Its result must equal the model's `viewSet`, and the differential suite checks that.
- **Watchdog.** `cz-query::respond` runs under `cz-core::watchdog` (D11); `InternalError { incident }` is the only response not produced by the model.

## Capability model

### record-queries

#### Lean model

```lean
namespace Credenza.Query
open Credenza.Authz

abbrev ValidTime := Nat                      -- valid time (content), seconds since epoch
structure Entry where                        -- a record as seen by queries
  rec : Record                               -- Authz.Record (id, protocol, path, author, recipient, parent, addedAt)
  retractedAt : Option Time                  -- node time of retraction
  validFrom : Option ValidTime
  validUntil : Option ValidTime              -- [validFrom, validUntil)
  attrs : List (String × String)             -- filterable projected attributes
  graph : List (String × String × String)    -- the record's named graph (projected triples)

structure QState where authz : State; entries : List Entry; approved : List Hash
                       namedQueries : List (Hash × NamedQuery)   -- declared, by protocol hash

inductive Principal | owner | grantee (g : Grant)

inductive QFilter | any | protocolIs (h : Hash) | pathUnder (p : List String)
  | authorIn (vs : List Vid) | recipientIn (vs : List Vid) | attrEq (k v : String)
  | not (f : QFilter) | and (a b : QFilter) | or (a b : QFilter)

structure Key where addedAt : Time; id : Hash  deriving Ord, DecidableEq   -- lexicographic
structure Request where
  filter : QFilter; asOf : Option ValidTime; asAt : Option Time
  limit : Nat; cursor : Option Key
inductive Req | query (q : Request) | read (id : Hash) | named (proto qid : Hash) (args : List (String × String))

inductive Limit | rows | steps | bindings
inductive Err | notFound | invalidQuery (field : String) | budgetExceeded (l : Limit)
              | unknownQuery | noAuthority
structure Page where rows : List Entry; total : Nat; next : Option Key
inductive Response | page (p : Page) | row (e : Entry) | bindings (bs : List (List (String × String))) | error (e : Err)

def presentAt (e : Entry) (t : Time) : Bool :=
  e.rec.addedAt ≤ t && (match e.retractedAt with | none => true | some tr => t < tr)
def canSee (s : QState) : Principal → Entry → Time → Bool
  | .owner, _, _ => true
  | .grantee g, e, t => visible s.authz g e.rec t
-- the grantee view: entries present at `asAt`, visibility judged at evaluation time `t`
def viewSet (s : QState) (p : Principal) (t : Time) (asAt : Time) : List Entry :=
  (s.entries.filter (fun e => presentAt e asAt && canSee s p e t)).mergeSort (fun a b => keyOf a ≤ keyOf b)

def validate : Req → Time → Except Err Unit                     -- syntax only: limit 1..1000, asAt ≤ t, cursor, params
def eval (view : List Entry) (named : Option (NamedQuery × List (String × String))) : Req → Response
def respond (s : QState) (p : Principal) (r : Req) (t : Time) : Response  -- validate; gate named; eval (viewSet …)

-- subscriptions: a trace of admissions (record, node time) and revocations
inductive Ev | admit (e : Entry) | revoke (gid : Hash) (tr : Time)
inductive Out | deliver (id : Hash) | ended (reason : String)
def subscribe (s : QState) (g : Grant) (t0 : Time) (f : QFilter) : List Ev → List Out

-- named queries
inductive Term | var (x : String) | param (x : String) | iri (v : String) | lit (v : String)
structure NamedQuery where
  hash : Hash; protocol : Hash; params : List String
  pattern : List (Term × Term × Term); filters : List (Term × Term)   -- equality filters
  project : List String; orderBy : List String; limit : Nat
  budget : (rows : Nat) × (steps : Nat) × Nat                          -- rows, steps, bindings
def datasetOf (view : List Entry) : List (String × String × String) := view.flatMap (·.graph)
opaque evalNamed (ds : List (String × String × String)) (q : NamedQuery) (args : List (String × String))
  : Except Limit (List (List (String × String)))                       -- body and theorems: m3-named-queries

-- Theorems (CredenzaProofs.Query)
theorem query_sound : respond s (.grantee g) (.query q) t = .page pg → e ∈ pg.rows →
  visible s.authz g e.rec t = true
theorem read_sound : respond s (.grantee g) (.read id) t = .row e → visible s.authz g e.rec t = true
theorem query_complete : validate (.query q) t = .ok () → e ∈ viewSet s p t (q.asAt.getD t) → matchesQ q e →
  e ∈ allPages s p q t
theorem pages_partition : validate (.query q) t = .ok () → (allPages s p q t).Nodup ∧
  allPages s p q t = (viewSet s p t (q.asAt.getD t)).filter (matchesQ q)
theorem owner_view_all : viewSet s .owner t a = (s.entries.filter (presentAt · a)).mergeSort (keyOf · ≤ keyOf ·)
theorem read_notfound_indistinguishable : validate (.read id) t = .ok () →
  id ∉ (viewSet s (.grantee g) t t).map (·.rec.id) → respond s (.grantee g) (.read id) t = .error .notFound
theorem respond_factors : validate r t = .ok () → gateNamed s p r = .ok nq →
  respond s p r t = eval (viewSet s p t (asAtOf r t)) nq r
theorem query_noninterference : viewSet s p t a = viewSet s' p t a → gateNamed s p r = gateNamed s' p r →
  asAtOf r t = a → respond s p r t = respond s' p r t
theorem order_total : ∀ a b : Entry, a.rec.id ≠ b.rec.id → keyOf a ≠ keyOf b
theorem cursor_append_stable : Extends s s' → (∀ e ∈ newEntries s s', ∀ e' ∈ s.entries, e'.rec.addedAt < e.rec.addedAt) →
  resume s' p q c t' = resume s p q c t ++ (newVisible s s' p q t')
theorem asof_filter : respond s p (.query q) t = .page pg → q.asOf = some v →
  (∀ e ∈ pg.rows, validAt e v = true) ∧ (∀ e ∈ viewSet s p t (q.asAt.getD t), matchesQ q e → validAt e v → e ∈ allPages s p q t)
theorem asat_no_revival : respond s (.grantee g) (.query q) t = .page pg → q.asAt = some t' → e ∈ pg.rows →
  visible s.authz g e.rec t = true
theorem query_clipped : ¬ g.scope.history → e.rec.addedAt < g.scope.window.start →
  e ∉ viewSet s (.grantee g) t a
theorem query_after_revoke_empty : (∃ l ∈ chainOfGrant s.authz g, revokedBy s.authz l.id t) →
  viewSet s (.grantee g) t a = []
theorem query_before_revoke_stable : t < tr → respond (s.revoke gid tr) p r t = respond s p r t
theorem subscribe_sound : .deliver id ∈ subscribe s g t0 f evs →
  ∃ e tA, .admit e ∈ evs ∧ e.rec.id = id ∧ t0 < e.rec.addedAt ∧ visibleAfter s g evs e = true ∧ matches f e
theorem subscribe_complete : NoRevokeBefore evs e → .admit e ∈ evs → t0 < e.rec.addedAt →
  visibleAfter s g evs e = true → matches f e → (subscribe s g t0 f evs).count (.deliver e.rec.id) = 1
theorem subscribe_ends_on_revoke : .revoke gid tr ∈ evs → gid ∈ (chainOfGrant s.authz g).map (·.id) →
  (subscribe s g t0 f evs).getLast? = some (.ended "grant-revoked") ∧ noDeliverAfter (subscribe s g t0 f evs) tr
theorem invalid_independent : validate r t = .error e → respond s p r t = .error e
end Credenza.Query
```

#### Oracle

Kinds are registered in `lean/oracle/kinds.toml`:

| Kind | Input | Output compared |
|---|---|---|
| `query-view` | `{state, principal, request, at}` | JCS `Response` |
| `query-noninterference` | `{stateA, stateB, principal, request, at}`, where `viewSet` is equal by construction | both responses, and that they are equal |
| `query-subscribe` | `{state, grant, t0, filter, events}` | the `Out` list |

**Generators.**
- `query-view` uses proptest strategies mirrored by Lean fixed corpora. They generate:
  - states of 0–40 entries over 1–3 protocols;
  - chains of depth 0–3, with revocations and windows;
  - filters of depth up to 4;
  - `asOf`/`asAt` values drawn on, and one either side of, every interval bound.
- `query-noninterference` takes a base state and adds 1–20 entries outside the view: other protocols, owner-only paths, records before the grant start, invisible graphs that reuse IRIs from visible ones, and extra grants for other grantees.
- The corpus lives in `lean/oracle/cases/query/*.jsonl`. Counterexamples go to `lean/oracle/cases/regressions/`.

`query-named` is registered by `m3-named-queries`.

## Pins

- **M0 model:** `Credenza.Authz` (`visible`, `chainOfGrant`, `revokedBy`), as archived in `m0-authz-model`; this change only imports it.
- **Lean toolchain** and Mathlib: as pinned in `lean/lean-toolchain` and `lean/lake-manifest.json`.

## Risks / Trade-offs

- **Proof effort.** `cursor_append_stable` and `subscribe_complete` reason about sorted merges and traces; they are the likeliest to take long. Mitigation: `#guard` tests for each scenario first, and the generators of the Oracle section of "Capability model", before the proofs.
- **`viewSet` sorting by `mergeSort`** ties the proofs to Lean's `List.mergeSort` lemmas; the Rust side sorts by the same key and the differential suite checks the order.
- **Timing** (D7) is a known, documented gap.

## Migration Plan

Greenfield. The record-queries types become the stable API for later changes (D9).

## Open Questions

None. The three questions of this change were settled on 2026-12-22.
