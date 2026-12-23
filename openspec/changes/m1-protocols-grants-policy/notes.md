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
