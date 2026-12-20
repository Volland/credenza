---
type: Concept
openspec: [build-toolchain, proof-policy]
---
# Architecture

How the repository is built and checked. One section per capability; each says where it lives and which decisions it realizes.

## Build toolchain

A Rust workspace (`crates/`, Rust 1.91.1, edition 2024) and a Lean project (`lean/`, v4.34.0 with pinned Mathlib), gated by one script, `scripts/ci.sh`.

- cites:: [[decisions-m0#Repository layout]] {intent: usesMethodIn}
- cites:: [[decisions-m0#Lint and safety baseline]] {intent: usesMethodIn}
- cites:: [[decisions-m0#Supply chain and pins]] {intent: usesMethodIn}
- cites:: [[decisions-m0#Parser-fuzzing registry]] {intent: usesMethodIn}
- cites:: [[decisions#Rust engineering baseline]] {intent: citesAsAuthority}

The gates, in the order `scripts/ci.sh` runs them: `scripts/pin-check` (lockfile, lint inheritance, `forbid(unsafe_code)` outside `generated-unsafe` crates, exact Lake revisions, advisory-ignore expiries) with its seeded self-test; `cargo fmt`; clippy with `-D warnings`; `cargo test`; `cargo deny`; `scripts/parser-coverage` against `fuzz/parsers.toml`; `scripts/feature-check` against `scripts/feature-denylist.txt`; the wasm32 build and tests of the four core crates; `lake build`; `policy-check` and its self-test; the oracle once it exists. The CI workflow runs the same script on macOS arm64 and Linux x86_64; the nightly workflow fuzzes every registered parser.

## Proof policy

`lean/tools/Policy` (`lake exe policy-check`) decides when a Lean proof counts: no `sorry`, no project axioms, only `propext`, `Classical.choice` and `Quot.sound`, total verified modules, and a theorem index tied to the specs.

- cites:: [[decisions-m0#Proof policy]] {intent: usesMethodIn}
- cites:: [[decisions#Lean-guided specification]] {intent: citesAsAuthority}

A requirement is proven exactly when it has a `Machine-checked` scenario and `lean/policy/theorem-index.toml` maps it to theorems of `CredenzaProofs` that pass the axiom rule and mention a constant of a verified module (`index-mentions-model`). The index is strict for `openspec/specs`, report-only for open changes, and strict for one change with `--change <name> --strict` before it is archived. The rules and their fixtures are listed in `lean/tools/Policy/README.md`.
