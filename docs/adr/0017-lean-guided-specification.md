---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# Lean 4 models and proofs guide the critical path; Rust refines them under a differential oracle

## Context and Problem Statement

Credenza's security rests on a small decision core:
- protocol `$actions`
- grant attenuation and chains
- revocation cascade
- restrict-only policy
- custody routing
- view clipping
- author/sender binding
- composite signature acceptance

Bugs there leak data or admit forged writes, and tests alone don't show the invariants hold for every input. `../lean-tiramemsu` already runs a proof policy, a theorem index and a differential oracle.

## Considered Options

<option id="tests-only" outcome="rejected">

Rust property tests only. The invariants are checked by sampling, never proven.

</option>

<option id="verify-rust" outcome="rejected">

Verify the Rust code directly (Aeneas, Verus, Creusot). It's still immature for the crates we depend on, and it couples proofs to implementation details.

</option>

<option id="lean-model-plus-oracle" outcome="chosen">

Each critical-path capability is first written as an executable Lean 4 model in verified modules: total, no `partial`, no `sorry`, no axioms beyond `propext`, `Classical.choice` and `Quot.sound`, and no `native_decide`. The invariants are proven as theorems about those same definitions. The Rust implementation is then checked against the model by a differential oracle (`cz-oracle` Lean exe and Rust harness) on generated and recorded cases.

</option>

## Decision Outcome

Chosen option: "lean-model-plus-oracle", with these rules:

- **Proven.** A requirement is proven exactly when it has a `Machine-checked` scenario, mapped in `lean/policy/theorem-index.toml`.
- **Refined.** A requirement is refined exactly when it has a `Differential` scenario run by the oracle.
- **Deviations.** Accepted differences live in `lean/oracle/deviations.toml`, each with a reason and an expiry.
- **Order of work.** The Lean model is written before the Rust code for the same requirement (`openspec/config.yaml`).

### Consequences

<consequence kind="good">

The security invariants are theorems. The Rust code is tied to them by the oracle, not by hope.

</consequence>

<consequence kind="bad">

Two implementations of the decision core must be kept in step, and every case format change touches both.

</consequence>

<consequence kind="risk">

The proofs cover the model, not cryptography or parsing. Those rely on test vectors, fuzzing and audited crates (ADR 0018).

</consequence>
