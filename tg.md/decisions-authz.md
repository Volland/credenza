---
type: Decision
status: accepted
date: 2026-12-20
---
# M0 authorization decisions

Design decisions D1–D5 of the `m0-authz-model` change: the Lean model of authorization, its Rust refinement and the oracle between them.

## Lean authorization model

The authorization rules are total functions in the verified Lean modules `Credenza.Authz.*`; requirements are theorems about `decide`, `route` and `visible`, the same functions the oracle runs.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}
- motivated_by:: [[decisions#Grants as VCs]]
- motivated_by:: [[decisions#Restrict-only policy]]
- motivated_by:: [[decisions#Relay grants]]

The vocabulary is first-order so it serializes to JSON one-to-one: closed `Cond` and `Filter` languages, grants with an explicit scope (protocol, path, actions, window, depth, `history`, condition, filter), and a fixed evaluation order: relationship, envelope rules, author signature, author binding, protocol, path, witness, admission rules.

<option id="decide-theorems" outcome="chosen">

Theorems about `decide` itself, one per requirement clause, including priority (`witness_priority`) and first-rule (`envelope_first_rule`) clauses.

</option>

<option id="relational-spec" outcome="deferred">

A relational spec `Admits s m w` with `decide` proven sound and complete against it: cleaner, but it doubles the proof surface in M0.

</option>

<option id="lean-functions-as-policy" outcome="rejected">

Policy as arbitrary Lean functions: not serializable, so it cannot be checked against Rust.

</option>

## Node time and timestamped revocation

One clock in the model, node time; revocations carry the node time they were recorded, so earlier admissions stay valid and a revoked grantee loses read access from then on.

- motivated_by:: [[constraints#Tiramemsu never forgets]] {weight: primary, note: "revoked writes are kept and flagged"}
- motivated_by:: [[decisions#Grants as VCs]]

<option id="node-time-timed-revoke" outcome="chosen">

Node time for everything, revocations timestamped: one axis, and the one a client cannot forge.

</option>

<option id="two-axes" outcome="rejected">

Transaction time and valid time separately: every theorem would quantify over both clocks, and M0 has no consumer of valid time.

</option>

<option id="timeless-revoke" outcome="rejected">

`revoked : List Hash`: re-deciding an earlier admission after a revocation would refuse it, contradicting "kept and flagged".

</option>

## Relay routing on the envelope

`Message.sealedTo` comes from the TSP envelope's receiver VID; on the relay, messages sealed to the owner or naming an owner-custody path are decided from the envelope alone and kept as receipts.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}
- motivated_by:: [[constraints#TSP wire protocol]]

<option id="sealed-to-field" outcome="chosen">

One field on `Message`; `relay_owner_custody` covers both the ciphertext case and an owner-custody path sealed to the node.

</option>

<option id="envelope-record" outcome="rejected">

Split `Message` into an envelope and optional plaintext: it restructures every function and case for no extra guarantee in M0.

</option>

## Rust refinement of the model

`cz-model` mirrors every Lean type with serde and the same JSON names and `t` tags; `cz-authz` follows the Lean functions line by line, with the same fuel and list order and no `HashMap`, floats or clock.

- motivated_by:: [[decisions#Rust engineering baseline]]

<option id="hand-mirrored" outcome="chosen">

Hand-mirrored serde types; the oracle catches any mismatch.

</option>

<option id="generated-from-lean" outcome="deferred">

Generate `cz-model` from the Lean structures with a metaprogram, once the vocabulary settles after M1.

</option>

## Differential oracle

Rust generates cases with proptest, runs `cz-authz` in process and pipes the same JSON lines to `lake exe cz-oracle`; results must be equal as JCS, with coverage buckets, a scenario corpus, regression files and expiring deviations.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}

<option id="rust-generates" outcome="chosen">

Rust owns generation, because Rust is the side that has to be exercised.

</option>

<option id="extract" outcome="rejected">

Extract one implementation from the other: no mature path, and it would hide the second implementation that makes the oracle meaningful.

</option>
