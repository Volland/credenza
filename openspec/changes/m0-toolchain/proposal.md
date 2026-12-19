# Proposal

## Why

ADR 0015 makes M0 the milestone that lays Credenza's foundations. ADR 0017 requires the critical path to be modelled and proven in Lean before Rust implements it, and ADR 0018 fixes a panic-free, unsafe-free Rust baseline whose core crates build for wasm32. Nothing in the other M0 changes can be checked until these toolchains, gates and the proof policy exist. Today a proof could depend on `sorry`, a theorem could claim a requirement without saying anything about the model the oracle runs, and a library could `unwrap` or reach the network, and nothing would fail.

## What Changes

- **Toolchain.** A Rust workspace (`crates/`, pinned 1.91.1, edition 2024) and a Lean 4 project (`lean/`, pinned v4.34.0 with the Mathlib commit `../lean-tiramemsu` uses), sharing one CI entry point, `scripts/ci.sh`. Core crates build for `wasm32-unknown-unknown`.
- **Safety and supply chain.** Workspace lints (`forbid(unsafe_code)`, no `unwrap`/`expect`/`panic`/indexing in libraries), `cargo deny` with expiring ignores, a fuzzing registry for parsers.
- **Proof policy.** A Lean proof-policy checker adapted from `../lean-tiramemsu`: no `sorry`, axioms, `native_decide` or trusted-compiler axioms; verified modules are total; a theorem index maps every `Machine-checked` scenario to theorems that mention the verified model.

## M0 sequence

M0 is split into six changes so each can be archived as soon as it is done, and external prerequisites block only the change that needs them:

| Order | Change | Capabilities | Depends on |
|---|---|---|---|
| 1 | `m0-toolchain` (this) | build-toolchain, proof-policy | — |
| 2 | `m0-authz-model` | authorization-model, differential-oracle | m0-toolchain |
| 3 | `m0-hybrid-crypto` | hybrid-signatures; spikes S2, S3 | m0-toolchain, m0-authz-model (oracle) |
| 3 | `m0-pinned-jsonld` | pinned-jsonld; spike S1 | m0-toolchain |
| 4 | `m0-tiramemsu-contract` | tiramemsu-contract | m0-toolchain, m0-hybrid-crypto, P1, P2 |
| 4 | `m0-bindings` | language-bindings (Swift, Kotlin, Python via UniFFI; Node via napi-rs) | m0-authz-model, m0-hybrid-crypto, m0-pinned-jsonld |

## Capabilities

### New Capabilities

- `build-toolchain`: pinned Rust and Lean toolchains, workspace and Lake layout, lint and safety baseline, the wasm32 build, the parser-fuzzing registry and the single CI entry point. Ordinary capability: it is tooling, checked by CI itself.
- `proof-policy`: CI-enforced rules that make a Lean proof cover exactly the definitions the oracle runs, plus the theorem index of proven requirements. Ordinary (tooling) capability: its own correctness is checked by a seeded self-test, not by proofs.

### Modified Capabilities

None. This is the first change in the repository.

## Impact

**ADRs realized:**
- adr:0018 (Rust baseline): fully.
- adr:0017 (Lean-guided specification): the proof policy and theorem index; the model itself comes in `m0-authz-model`.
- adr:0021 (bindings, proposed in `m0-bindings`): the `generated-unsafe` exemption mechanism, with an empty list until `m0-bindings` adds `credenza-ffi` and `credenza-node`.

The change contradicts no accepted ADR.

**Docs (tg.md):**
- `[[decisions#Lean-guided specification]]`, `[[decisions#Rust engineering baseline]]`.
- Creates `tg.md/architecture.md` with sections for `build-toolchain` and `proof-policy`, listed in its `openspec:` frontmatter.

**Binding constraints:**
- `[[constraints#WebAssembly host limits]]`

**Requirements added:**
- `[[openspec:build-toolchain#Pinned toolchains]]`, `[[openspec:build-toolchain#Safety baseline in every crate]]`, `[[openspec:build-toolchain#Core crates are portable and effect-free]]`, `[[openspec:build-toolchain#Supply-chain gate]]`, `[[openspec:build-toolchain#Parsers are fuzzed]]`, `[[openspec:build-toolchain#Single CI entry point]]`
- `[[openspec:proof-policy#No unfinished proofs or user axioms]]`, `[[openspec:proof-policy#Verified modules are designated and total]]`, `[[openspec:proof-policy#Overrides need an equality theorem]]`, `[[openspec:proof-policy#No native evaluation in proofs]]`, `[[openspec:proof-policy#Axiom set of every theorem]]`, `[[openspec:proof-policy#Theorem index for proven requirements]]`, `[[openspec:proof-policy#Gates are self-tested]]`

**Code:**
- New: workspace `Cargo.toml`, `rust-toolchain.toml`, `clippy.toml`, `rustfmt.toml`, `deny.toml`, `fuzz/parsers.toml`, empty crates `cz-model`, `cz-authz`, `cz-crypto`, `cz-jsonld`, `cz-oracle`.
- `lean/` with libraries `Credenza`, `CredenzaProofs` and exe `policy-check`.
- `scripts/ci.sh` and the CI workflow.

**Prerequisites outside this repository:**

| # | What | Owner | Proof of landing |
|---|---|---|---|
| P4 | Lean v4.34.0 + Mathlib `5ed2965256430c3649e86755f9576b54eca72435` | shared with `../lean-tiramemsu` | `lean/lean-toolchain` and `lake-manifest.json` committed |
| P6 | `../lean-tiramemsu/tools/Policy` at a pinned commit, the source of the ported checker | lean-tiramemsu maintainer (Volodymyr Pavlyshyn) | commit recorded in `lean/tools/Policy/README.md` |

**Dependencies:** `cargo-deny`, `cargo-fuzz`, `proptest` 1.11 (pinned in this change, used by later ones).

**Rollback:** greenfield; revert the change.

## Non-goals

- Any model, proof or Rust logic: `m0-authz-model` onward.
- The differential oracle: `m0-authz-model`.
- Deferred to later milestones (adr:0015): M1 storage and ingest, M2 TSP and relay, M3 MCP and sync.
- Verifying the Rust code directly (Aeneas, Verus).
