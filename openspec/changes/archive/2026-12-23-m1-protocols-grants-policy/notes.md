# m1-protocols-grants-policy: implementation notes

Decisions taken while implementing, with their reasons.

## N1. SHACL cases vendored by subset (task 1.2)

`crates/cz-protocol/tests/shacl/` holds 23 core cases of `w3c/data-shapes` at commit
`81ce3541fe862689146945a6b65abb50f60f2b00`: every case of `data-shapes-test-suite/tests/core` whose
shapes use only the closed subset, plus cases that pick focus nodes with `sh:targetNode`. Only the
test harness understands `sh:targetNode`; install still refuses it as `UnsupportedShape`, because
the subset targets by class. Sequence and other complex paths, and every other constraint, are
left out. The W3C Software and Document License is vendored beside them.

## N2. Built on the archived m1-storage-ingest (task 1.1)

`m1-storage-ingest` is archived as `2026-12-23-m1-storage-ingest`. Its as-built notes (archive
`notes.md` N4–N10) fix the APIs this change builds on: `cz_ingest::CompiledInputs` and the JSON
`Inputs` of the facade are what task 5.13 replaces.

## N3. cz-policy and cz-core as built (tasks 1.3 policy part, 5.1–5.12)

- `compile(doc, cat) -> CompiledPolicy { policy, post, settings, trusted_issuers, blocked, limits }`;
  `compile_with(.., &dyn RetentionLookup)` adds the `retention-lengthened` check. Errors are
  `{rule, reason, detail}` with reasons duplicate-id, unknown-predicate, unknown-stage,
  not-envelope-observable, allow-not-supported, unsupported-effect, retention-lengthened and
  `malformed` (structural errors, an addition).
- Post rules are `{id, stage: "post", when, effect}` with effects `notify` or `retention`; in the
  M0 `Policy` they are post rules that never refuse. A failed post effect writes one receipt at
  stage `post`, rule `post-effect-failed`.
- Rust `wf` is stricter than Lean's `Policy.wf`: envelope rules may name only envelope-stage
  catalogue predicates. No Lean change (D26). The catalogue is a Rust constant kept equal to
  `crates/cz-policy/catalogue.toml` by a test (version 1, 8 predicates).
- Policy records: protocol `credenza:policy`, path `["policy"]`, author the owner. The version in
  force at t is the last with `receivedAt <= t`; a delete means the empty policy. A second create or
  a document that does not compile is `policy-invalid`; a non-owner author is `policy-owner-only`.
- Two-phase decide: admission rules naming payload predicates are left out of the first `decide`;
  after issuer proofs the payload facts are computed and `decide` runs again with everything.
  Because rules only restrict, the result equals one decide over all facts. A predicate that cannot
  be evaluated refuses with the first rule naming it, error `predicate-error`.
- cz-ingest hooks: `CompiledInputs` gained default methods `envelope_facts`, `payload_predicates`,
  `payload_facts`, `check_record`, `post_admission`; `ProofCheck` gained `document`.
  `OwnerStore::shorten_retention` applies only shortening overrides.
- Envelope predicates (`blocked`, `size-exceeded`, `rate-exceeded`, `quota-exceeded`) are evaluated
  in the core in M1 from the policy's `blocked` and `limits`; D28 moves stage 1 to the relay with
  TSP in M2. The rate window counts the sender's items with `receivedAt` in `(at-w, at]`.
- `PolicyInputs::at(store, inner, at)` wraps any `CompiledInputs` under the policy in force; it is
  what task 5.13 composes with the protocol and grant inputs. `PolicyInputs` takes `maxDepth` from
  the policy (default 3).
- CI: tests that need the Lean runner are named `*lean_oracle*`; `scripts/ci.sh` skips them in the
  test step and runs them in the oracle step after `lake build`.

## N4. Open: a policy can lock out the owner's own policy updates

An admission rule that matches everything (`deny always`) also refuses the owner's later writes to
`credenza:policy`, so a bad policy cannot be replaced through ingest. Exempting owner policy writes
in Rust alone would diverge from the Lean `decide` that the oracle replays, so it is not done here.
Follow-up: either a compile-time refusal of policies whose admission rules can match an
owner-authored `credenza:policy` write, or an owner exemption added to the Lean model first (a
model change, with its own theorem). Until then the owner recovers by restoring a backup from
before the policy.

## N5. cz-grants as built (tasks 1.3 grants part, 4.1–4.15)

- An inline presentation travels as `SignedMessage.presentation` (`with_presentation`); the signed
  wire form is unchanged.
- cz-ingest gained a `grants` module with the `GrantHooks` trait: `present` before `decide`,
  `admit` after it, and `relay_may_project`. cz-grants decides; ingest still does every write.
  `CompiledInputs::grant_hooks()` defaults to `None`. Grant refusals use rule strings at stage
  `admission`; no `RefusalRule` variants were added, because the receipts test matches that enum
  exhaustively.
- Storage: each grant gets a node `urn:cz:grant:<id>` (grantId, grantRecord, kind, issuer, grantee,
  parent, proofOk, revokedAt, revokedBy). A presented grant becomes its own `credenza:grants` record
  (author the issuer, `presentedIn` the message). Revocation retracts the grant record's projected
  graph, writes `revokedAt`/`revokedBy` for the whole subtree in one transaction (skipping grants
  already revoked, so revocation stays permanent) and flags records admitted under a revoked id.
- The `credenza:grants` protocol hash is a parameter (`GrantInputs::with_protocol`); task 5.13
  passes the release hash cz-protocol fixes.
- Conditions and filters use the M0 `Cond`/`Filter` JSON encoding; `validFrom` is required; the
  request TTL field is `requestTtl`, because VC 2.0 protects `ttl`.
- `check_write(&State, &Grant, max_depth)` allows chains of at most `max_depth + 1` grants, the same
  fuel as `resolve`; proofs and revocation are left to `decide`.
- Node delegation is one grant per protocol (a model scope holds one protocol), with history.
- Not implemented: the "Open subscription" scenario, because subscriptions do not exist yet. Request
  timeouts refuse late approvals with `request-timed-out`; the `timedOut` statement is written by
  the protocol side (N6).
- `read_under` reads through `visible` so the read scenarios can be tested on one store.
- A relay-grant presentation whose holder is not the sender, whose holder proof fails, or whose
  grant names another grantee or issuer is `relay-holder-mismatch`; a delegation chain presented by
  someone other than the author is `grant-presentation-invalid`.

## N6. cz-protocol as built (tasks 1.3 protocol part, 2.1–2.12, 3.1)

- The store glue (`install`, `Installed`, `ProtocolInputs`, timeouts) is native-only; the pure part
  (documents, identity, validation, compiler, shapes, predicates, versions, system protocols) builds
  for wasm32 too, and compiling is byte-identical on both (frozen digest test).
- `InvalidProtocol` pointers are RFC 6901 pointers into the document (`/structure/post`).
- System protocols are compiled into the release (`crates/cz-protocol/builtin/*.jsonld`, hashes in
  `system.rs`) and always listed by `Installed::load`, rather than written as records on store
  creation; each has `custody: node` and no `$actions`, so only the owner writes them. Changing a
  built-in document changes its hash, which the `system` tests catch.
- cz-ingest hooks: `CompiledInputs::shapes(protocol, path)` and `write_check()`. The write check runs
  right after `decide`/`route`, on an admission or on an admission refusal for `unknown-protocol`,
  `unknown-path` or `no-authority`; it may refuse or replace that refusal but never admits, and
  returns layers written with the record. `cz_ingest::record_timeouts` writes `timedOut` (it lives in
  cz-ingest because of the single-write-path test); something must call it periodically.
- Updates and deletes of `credenza:protocols` records are `invalid-protocol`; new versions go through
  `supersedes`, and uninstalling is not supported. Retired versions stay in `State.protocols` so
  records admitted under them remain readable; writes under them are `protocol-retired`.
- `ProtocolInputs::relay(owner, node, now)` turns node-custody types into owner custody unless an
  owner-to-node delegation grant covers the protocol and path with `process`.
- Named predicates run over the quads of current verified credentials; only DID subjects become
  facts; a predicate out of budget contributes no facts (fails closed).
- Shapes: node shapes need an `id`; the prefixes `sh:`, `xsd:`, `rdf:`, `rdfs:` and `schema:` are
  expanded. The shape-violation scenario uses a plain `application/ld+json` document, because
  unverified credentials are not projected.
- Limits: retention TTL PT1M–P100Y; response TTL PT1S–P30D; 256 types, depth 8, 256 KiB; 32
  predicates (union of at most 8 patterns of at most 8 atoms); 64 shapes, 64 properties, nesting 4,
  `sh:in` at most 256; budgets 2,000,000 shape steps and 1,000,000 predicate steps.
- 3.1: 3,000 generated protocol documents plus three fixture corpora replayed as `decide` cases; Rust
  and Lean agree on every one.

## N7. Merging the three crates' ingest hooks

All three crates extended `cz-ingest`'s admission step. The merged order is: envelope facts, grant
presentation (presented grants join `State.grants`), the first `decide` (policy payload rules
deferred), the protocol write check, the relay's node-delegation check, issuer proofs, payload
facts, the second `decide` when rules were deferred (its witness and layers win), the record check,
shapes, commit. The grant `admit` hook runs on the first decision's witness.

## N8. The "Open subscription" scenario is verified by m1-records-api

grant-lifecycle "Revocation removes read access immediately" has two scenarios. "Read after
revocation" is verified here (`read_loss_read_after_revocation`, through `visible`). "Open
subscription" needs subscriptions, which `m1-records-api` builds (`cz-query` `subscribe`, Lean
theorem `subscribe_ends_on_revoke`). A subscription mechanism built here would be replaced there, so
the scenario's test is task 5.4a of `m1-records-api`, which also closes this capability's trace.
Task 6.2 is ticked with `tg trace grant-lifecycle --gaps` at 15/15 implemented and 14/15 verified;
the remaining verification is that task.

## N9. Composed production inputs and facade (tasks 5.13–5.14)

- `cz_core::with_inputs(store, base, node, now, |inputs| ..)` builds three layers fresh for each
  ingest: `ProtocolInputs` over the installed protocols (plus `.relay` on a relay), `GrantInputs`
  with the release `GRANTS_HASH` and the policy's `maxDepth`, then `PolicyInputs` under the policy
  in force. It takes a closure because each layer borrows the one beneath. `cz_core::Base` holds
  what M1 does not compile from the store: relationships, facts, host role, contexts and pins.
- `GrantInputs` and `PolicyInputs` now forward the hooks of the layer beneath (`shapes`,
  `write_check`, `grant_hooks`, the fact and record hooks); layering had silently dropped them.
- The grants and policy system protocols now carry their real type layouts, so `GRANTS_HASH` and
  `POLICY_HASH` changed (`system.rs` constants; the tests compute hashes from the documents). The
  built-in grants document stays owner-only (`$actions: []`); the effective `credenza:grants` rules
  are cz-grants' own (anyone may create, then its write rule runs), because `GrantInputs` replaces
  that protocol at the release hash.
- Facade (same in every language): `Store.ingest(signed, inputs?, now)` always decides under the
  composition; `install_protocol`, `issue_grant` (delegation grants only), `revoke_grant`,
  `write_policy` (create or update; no delete) and `protocol_hash`. The JSON `Inputs` stays as an
  optional base beneath the composition, because relationships are not compiled from the store
  until `m2-relay-relationships`; it now refuses a non-empty `policy` or a `maxDepth` other than 3,
  so no host believes a JSON policy applies.
- Not exposed yet: relay grants, grant requests and approvals, a `Notifier` for policy `notify`
  effects, and the relay custody view (the facade passes no node VID; M2). N4's owner lock-out
  still applies. A stored policy that no longer compiles maps to `StoreFailed`.
- System protocols are compiled into the release rather than written at store creation (N6), which
  D25's wording describes differently; the behaviour is the same for decisions.
