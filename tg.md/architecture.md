---
type: Concept
openspec: [build-toolchain, proof-policy, authorization-model, differential-oracle, hybrid-signatures, pinned-jsonld, language-bindings]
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

The gates, in the order `scripts/ci.sh` runs them: `scripts/pin-check` (lockfile, lint inheritance, `forbid(unsafe_code)` outside `generated-unsafe` crates, exact Lake revisions, advisory-ignore expiries) with its seeded self-test; `cargo fmt`; clippy with `-D warnings`; `cargo test`; `cargo deny`; `scripts/parser-coverage` against `fuzz/parsers.toml`; `scripts/feature-check` against `scripts/feature-denylist.txt`; the wasm32 build and tests of the four core crates; `lake build`; `policy-check` and its self-test; `scripts/spec-lean-consistency` over every open change (critical-path requirements name theorems and oracle kinds their design declares, and every cross-cutting invariant names requirements that exist) with its seeded fixtures; `scripts/carve-check --all` (each product-spec requirement moves to its carving change unchanged and exactly once, against `carving-baseline.json`) and its self-test; the differential oracle (100,000 generated cases) and its seeded-bug self-test. The CI workflow runs the same script on macOS arm64 and Linux x86_64; the nightly workflow fuzzes every registered parser and runs the oracle at 10,000,000 cases.

## Proof policy

`lean/tools/Policy` (`lake exe policy-check`) decides when a Lean proof counts: no `sorry`, no project axioms, only `propext`, `Classical.choice` and `Quot.sound`, total verified modules, and a theorem index tied to the specs.

- cites:: [[decisions-m0#Proof policy]] {intent: usesMethodIn}
- cites:: [[decisions#Lean-guided specification]] {intent: citesAsAuthority}

A requirement is proven exactly when it has a `Machine-checked` scenario and `lean/policy/theorem-index.toml` maps it to theorems of `CredenzaProofs` that pass the axiom rule and mention a constant of a verified module (`index-mentions-model`). The index is strict for `openspec/specs`, report-only for open changes, and strict for one change with `--change <name> --strict` before it is archived. The rules and their fixtures are listed in `lean/tools/Policy/README.md`.

## Authorization model

`lean/src/Credenza/Authz` defines `decide`, `route` and `visible` as total functions; `lean/CredenzaProofs/Authz` proves each requirement about them; `crates/cz-authz` is their Rust refinement.

- cites:: [[decisions-authz#Lean authorization model]] {intent: usesMethodIn}
- cites:: [[decisions-authz#Node time and timestamped revocation]] {intent: usesMethodIn}
- cites:: [[decisions-authz#Relay routing on the envelope]] {intent: usesMethodIn}
- cites:: [[decisions-authz#Rust refinement of the model]] {intent: usesMethodIn}
- cites:: [[decisions#Lean-guided specification]] {intent: citesAsAuthority}
- cites:: [[decisions#Relay grants]] {intent: citesAsAuthority}
- cites:: [[decisions#Node VID and custody]] {intent: citesAsAuthority}

The model trusts the inputs the node supplies (node time, `sealedTo`, `sender`, `authorSigOk`, `proofOk`, facts); `lean/README.md` lists them. The 18 requirements of `openspec:authorization-model` are indexed in `lean/policy/theorem-index.toml`. Each hand-written scenario is a `#guard` in `lean/CredenzaTests/Authz` and a Rust test in `crates/cz-authz/tests/scenarios.rs`, both on the case recorded in `lean/oracle/cases/authorization-model.jsonl`.

## Differential oracle

`crates/cz-oracle` runs every case through `cz-authz` and through the Lean runner `lake exe cz-oracle` (`lean/tools/Oracle`), and fails on any difference of their JCS results.

- cites:: [[decisions-authz#Differential oracle]] {intent: usesMethodIn}
- cites:: [[decisions#Lean-guided specification]] {intent: citesAsAuthority}

Case kinds and their coverage buckets are registered in `lean/oracle/kinds.toml` and described by `lean/oracle/schema.json`. A run covers the recorded corpus (`lean/oracle/cases`, one case per scenario, and `cases/regressions`), `ORACLE_CASES` generated cases with every bucket non-empty, one focused suite per Differential scenario and the metamorphic suites (restrict-only, revocation, custody, envelope observability). A disagreement is shrunk and written to `cases/regressions/<hash>.jsonl`; accepted differences live in `lean/oracle/deviations.toml` and fail the run once expired.

## Hybrid signatures

`crates/cz-crypto` signs with composite Ed25519 plus ML-DSA-65, seals with X-Wing and canonicalizes with JCS; `lean/src/Credenza/Crypto` decides acceptance and `lean/CredenzaProofs/Crypto` proves it.

- cites:: [[decisions-crypto#Lean acceptance model]] {intent: usesMethodIn}
- cites:: [[decisions-crypto#Composite signature encoding]] {intent: usesMethodIn}
- cites:: [[decisions-crypto#X-Wing seal]] {intent: usesMethodIn}
- cites:: [[decisions-crypto#Pinned JCS crate]] {intent: usesMethodIn}
- cites:: [[decisions#Hybrid post-quantum crypto]] {intent: citesAsAuthority}

The library takes randomness from its caller and never serializes a private key. Known-answer vectors (NIST ACVP, X-Wing draft-06, RFC 8032, RFC 8785, RFC 10073) and Credenza's frozen composite vectors live in `crates/cz-crypto/tests/vectors` with their sources and run natively and on wasm32. The oracle's `accept` kind compares `cz-crypto::accept` with the Lean functions over `lean/oracle/cases/hybrid-signatures.jsonl` and generated cases.

Its four parsers are fuzzed (`fuzz/fuzz_targets/{composite_sig,composite_key,jcs,seal_public_key}.rs`): none may panic, accepted keys and signatures re-encode to their input, and JCS output canonicalizes to itself.

- cites:: [[decisions-m0#Parser-fuzzing registry]] {intent: usesMethodIn}

## Pinned JSON-LD

`crates/cz-jsonld` expands JSON-LD with pinned contexts only and canonicalizes the dataset with RDFC-1.0, bounded throughout and identical on native and wasm32.

- cites:: [[decisions#Record plus projection]] {intent: usesMethodIn}
- cites:: [[decisions-jsonld#Pin manifest separate from the context store]] {intent: usesMethodIn}
- cites:: [[decisions-jsonld#JSON-LD limits]] {intent: usesMethodIn}
- cites:: [[decisions-jsonld#JSON-LD and RDFC crates]] {intent: usesMethodIn}
- cites:: [[decisions-jsonld#Patched json-ld dependencies]] {intent: usesMethodIn}

`expand` parses under `Limits`, refuses the `#t0131` construct, and runs `json-ld`'s expansion with a loader that serves only contexts whose bytes match the `PinManifest`; `to_dataset` labels blank nodes in document order; `canonicalize` runs `rdf-canon` with the HNDQ bound and SHA-256 or SHA-384. Conformance runs against the W3C suites pinned as submodules in `crates/cz-jsonld/tests/suites` (`PINS`, checked by `scripts/ci.sh`): 378 expansion tests, 86 RDFC-1.0 tests and the `eddsa-rdfc-2022` example of the EdDSA Cryptosuites Recommendation. A frozen corpus of 556 documents (`tests/vectors/corpus.json`) gives the same canonical N-Quads or error natively and on wasm32. The pinning and limit tests also run with networking denied.

Its two parsers are fuzzed (`fuzz/fuzz_targets/jsonld_{parse_document,decode_context}.rs`).

- cites:: [[decisions-m0#Parser-fuzzing registry]] {intent: usesMethodIn}

## Language bindings

`crates/credenza` is the one facade over the core; `crates/credenza-ffi` (UniFFI) and `crates/credenza-node` (napi-rs) expose it to Swift, Kotlin, Python and Node, with no network API.

- cites:: [[adr:0020]] {intent: citesAsSourceDocument}
- cites:: [[adr:0021]] {intent: citesAsSourceDocument}
- cites:: [[constraints#Mobile platforms]] {intent: citesAsAuthority}
- cites:: [[decisions-bindings#One facade for every binding]] {intent: usesMethodIn}
- cites:: [[decisions-bindings#Generated bindings from two generators]] {intent: usesMethodIn}
- cites:: [[decisions-bindings#Binding properties checked mechanically]] {intent: usesMethodIn}
- cites:: [[decisions-bindings#Conformance through every binding]] {intent: usesMethodIn}
- cites:: [[decisions-bindings#Panics become InternalError]] {intent: usesMethodIn}

Artifacts: a Python wheel (maturin, `py3-none`), a Node addon (`bindings/node`), a Swift package over `Credenza.xcframework` (`scripts/build-xcframework`) and an Android AAR (`bindings/kotlin`, cargo-ndk). The generated sources live in `bindings/*/generated/` and `bindings/node/index.{js,d.ts}`, checked by `scripts/regen-check`. `scripts/ci.sh --bindings` runs the API-manifest, secret-surface, dependency and conformance checks (`ran=570 mismatches=0` in each language) and the smoke tests; `.github/workflows/bindings.yml` runs it on macOS arm64 and Linux x86_64, builds the wheels (macOS arm64, manylinux_2_28 x86_64 and aarch64) and Node prebuilds with `scripts/build-artifacts` and smoke-tests each on a clean runner with `scripts/artifact-smoke` (see [[decisions-bindings#Linux artifacts built for glibc 2.28]]); the nightly workflow runs the Android emulator smoke test. `bindings/README.md` is the user guide.

