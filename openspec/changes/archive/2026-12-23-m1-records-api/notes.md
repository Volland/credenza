# m1-records-api notes

Decisions made while implementing this change, and deviations from its design.

## N1. Built on the two archived M1 changes (task 1.2)

`m1-storage-ingest` and `m1-protocols-grants-policy` are archived
(`openspec/changes/archive/2026-12-23-*`), so `cz-query` builds on the owner store, the composed
production inputs (`cz_core::with_inputs`) and cz-grants' `visible`-based reads as they are on main.
This change also carries the `Open subscription` scenario of `grant-lifecycle` (task 5.4a), deferred
from `m1-protocols-grants-policy` (its notes N8) because subscriptions are built here.

## N2. The Lean model and proofs as built (tasks 1.1, 2.1–4.2)

All 19 theorems are proved with no `sorry` and no new axioms (at most `propext`,
`Classical.choice`, `Quot.sound`). Signatures differ from the design as follows, each kept under
the spec's theorem name:

- `Entry.rec` is `Entry.record`: a structure field named `rec` clashes with the recursor.
- `query_complete`, `pages_partition` and `asof_filter` assume `s.idsUnique` (record ids unique in
  `s.entries`). Without it they are false: two entries with the same key and `limit 1` make the
  cursor after page 1 skip the second.
- `cursor_append_stable` evaluates both states at one node time `t` (a grant expiring between two
  times changes the old rows), and assumes `s'.idsUnique`, a valid query (with `limit 0` no page
  ever shows the new rows), and a cursor that is `none` or the key of an entry of `s`.
- `subscribe_sound` drops an unused, uninferable binder `∃ e tA`; `matches f e` is written
  `f.matches e = true` because `matches` is a Lean keyword.
- `subscribe_ends_on_revoke` states `noDeliverAfter outs evs gid tr`: for every split
  `evs = pre ++ revoke gid tr :: post`, every delivered id comes from an admission in `pre`.
  `Out.deliver` carries only an id, so the design's `noDeliverAfter outs tr` could not be stated.
- `evalNamed` is an `@[irreducible] def` placeholder, not `opaque`, because the proof policy forbids
  `opaque` in verified modules; `gateNamed` never lets a request reach it.

Model choices: `validate` checks `limit` in 1..1000, then `asAt ≤ t`; read and named requests are
always valid here. A tampered cursor is the wire decoder's error (`Request.cursor` is a decoded
key); the oracle writes it `{"invalid": token}` and expects `InvalidQuery cursor`. `total` counts
every matching row of the view whatever the cursor and limit; `next` is the last row's key only when
more rows follow. `subscribe` delivers each id at most once. `QState.approved` is unused so far.
`Ev` has no retraction event (the design fixes the type), so the Differential subscription
scenario's "retractions" are not expressible.

Oracle: `cursor` and `next` are key objects `{"addedAt","id"}` (base64url tokens belong to the API);
triples are 3-element arrays; `budget` is `{rows, steps, bindings}`; noninterference results carry
`viewEqual`. The corpus (52 cases covering all 35 scenarios) is written in
`lean/tools/Oracle/QueryScenarios.lean` and emitted with `cz-oracle --emit-corpus record-queries`.

## N3. cz-query, the query oracle and the records API as built (tasks 5.1–7.1)

- `cz-query` answers through `respond(file, req, t)` and `respond_under(.., clock, sink)`, which
  return `Result<Response, InternalError>`. The query mirror types live in `cz_model::query`;
  `OwnerFile` is an alias of `QState`, and `QState` is a clippy-disallowed type outside that alias.
  `cz_query::store` builds the file from the owner store under the composed inputs (`authz_state`,
  `load_file`, `view`, `query_json`, `read_json`, `StoreSubscription`).
- Store view rules: delete records are not entries, and an update retracts the record it
  supersedes; grant, revocation and policy records are entries visible to the owner; valid time is
  the content's top-level `validFrom`/`validUntil`; the graph is the admitted one (history view),
  with literal handles resolved and attributes deduplicated; content and graphs are loaded only for
  the visible records selected.
- The watchdog (task 5.5) lives in `cz-core` with an injected clock. Its limit is
  10 × (1 s + limit × 1 ms); it also fires on a success that arrives late; on wasm32 it uses
  `NoClock` and never fires.
- Cursor tokens at the API are unpadded base64url of JCS `{"a","i"}` (D3); the oracle uses key objects.
- Store subscriptions: revocations that already exist when a subscription opens are not events,
  and at equal node times revocations are processed before admissions.
- The facade's subscriptions are pull-based, so no callbacks or threads cross the FFI:
  `Store.subscribe(filter, grant, inputs, now)` returns an opaque `Subscription`, and
  `Store.poll(subscription, inputs, now)` returns the JSON events since the last poll
  (`deliver`, `ended { reason: "grant-revoked" }`). An unknown grant answers `NoAuthority` once,
  as a result rather than an error. The facade also gained `write_record`, `query` and `read`.
- Oracle: `lean/oracle/schema.json` covers the query kinds; `corpus::recorded_files` reads every
  subdirectory; the binding conformance corpus stays the four binding kinds (`BINDING_KINDS`, per
  language-bindings), so the bindings still run 570 lines. The noninterference generator drops
  additions that would enter the view; paging traces clamp `limit` to 1–3.
- 6.2 runs the store query suite natively and on wasm32 over OPFS (`scripts/ci.sh --wasm-query`)
  and compares the JCS of all 44 answers.
- Workspace tests need the `cz-jsonld` submodules (`git submodule update --init`).

## N4. The "Remote subscribers" scenario belongs to m2-mailbox

record-queries "Subscriptions deliver exactly the visible admissions" has a `Remote subscribers`
scenario: events reach a remote party as mailbox messages over TSP. The proposal places remote
subscriptions in `m2-mailbox` (D6), which `product-spec` task 3.6 has yet to carve. Local
subscriptions, the model (`subscribe_*` theorems) and the oracle kind `query-subscribe` cover the
event list that remote delivery will carry. Task 8.1 is ticked with 12/12 requirements implemented
and every scenario verified except that one; the trace keeps it visible until `m2-mailbox` lands.
The named-query and budget requirements that the trace also lists are `product-spec`'s, carved to
`m3-named-queries`.
