# build-toolchain Specification

## Purpose

Defines the pinned Rust and Lean toolchains, the workspace and Lake layout, the safety and lint baseline, the wasm32 build of core crates and the single CI entry point that every other capability relies on (adr:0018, adr:0017).

## Requirements

### Requirement: Pinned toolchains
The Rust toolchain SHALL be pinned to 1.91.1 in `rust-toolchain.toml`, and the Lean toolchain to `leanprover/lean4:v4.34.0` in `lean/lean-toolchain` with Mathlib at commit `5ed2965256430c3649e86755f9576b54eca72435`; every Lake manifest entry SHALL have an exact revision and `Cargo.lock` SHALL be committed.

#### Scenario: Floating Lake dependency
- **WHEN** a Lake manifest entry has no exact revision
- **THEN** the pin check in `scripts/ci.sh` fails and names the entry

#### Scenario: Lockfile missing
- **WHEN** `Cargo.lock` is absent or out of date with the workspace manifests
- **THEN** the pin check fails before any build step runs

### Requirement: Safety baseline in every crate
Every crate SHALL declare `#![forbid(unsafe_code)]` except the binding crates listed under `[workspace.metadata.credenza] generated-unsafe` (adr:0021), which SHALL contain no hand-written `unsafe` and only code expanded from the pinned binding generators; library code SHALL fail clippy with `-D warnings` on `unwrap_used`, `expect_used`, `panic`, `indexing_slicing` and `print_stdout`, with exceptions only in test code.

#### Scenario: unwrap in library code
- **WHEN** a library function calls `.unwrap()`
- **THEN** the clippy step of CI fails

#### Scenario: unsafe block
- **WHEN** a crate not listed as `generated-unsafe` contains an `unsafe` block
- **THEN** compilation fails because of `forbid(unsafe_code)`

#### Scenario: Hand-written unsafe in a binding crate
- **WHEN** a crate listed as `generated-unsafe` contains an `unsafe` token in its own source files
- **THEN** the pin check fails and names the file and line

### Requirement: Core crates are portable and effect-free
The crates `cz-model`, `cz-authz`, `cz-crypto` and `cz-jsonld` SHALL build for `wasm32-unknown-unknown` with default features off, and SHALL NOT depend on filesystem, network, process or system-clock APIs; time, randomness and context documents SHALL be injected.

#### Scenario: Network dependency slips in
- **WHEN** a dependency of `cz-jsonld` enables an HTTP client feature
- **THEN** the dependency-feature check in CI fails and names the crate and feature

#### Scenario: wasm32 build
- **WHEN** CI builds the core crates for `wasm32-unknown-unknown`
- **THEN** the build succeeds with no default features

### Requirement: Supply-chain gate
`cargo deny check` SHALL pass on every commit with advisories denied, licenses limited to an allowlist compatible with MIT OR Apache-2.0, and unknown registries and git sources denied except pinned revisions listed in `deny.toml`. Every ignored advisory SHALL carry a reason and an expiry date, and the pin check SHALL fail when the CI run's UTC date is past an expiry.

#### Scenario: Advisory published
- **WHEN** a RustSec advisory affects a locked dependency
- **THEN** CI fails until the dependency is updated or the advisory is ignored with a reason and an expiry

#### Scenario: Expired advisory ignore
- **WHEN** the CI run's UTC date is past the expiry of an ignored advisory
- **THEN** the pin check fails and names the advisory

### Requirement: Parsers are fuzzed
Every parser of untrusted input in M0 SHALL be listed in `fuzz/parsers.toml` with a cargo-fuzz target that runs for a bounded time nightly; a CI check SHALL fail when a public function of a core crate whose name starts with `parse_`, `decode_` or `from_bytes` is not listed, or a listed parser has no target.

#### Scenario: Fuzz target missing
- **WHEN** a public function `decode_composite_key` is added to `cz-crypto` without an entry in `fuzz/parsers.toml`
- **THEN** the parser-coverage check fails and names the function

### Requirement: Single CI entry point
`scripts/ci.sh` SHALL run, in order, the pin check, `cargo fmt --check`, clippy, `cargo test`, `cargo deny check`, the parser-coverage check, the wasm32 build, `lake build`, `lake exe policy-check` with its self-test, and the oracle when the oracle crate exists, on macOS arm64 and Linux x86_64, and SHALL exit non-zero on the first failure.

#### Scenario: Lean proof broken
- **WHEN** a theorem in `CredenzaProofs` no longer compiles
- **THEN** `scripts/ci.sh` exits non-zero at the `lake build` step
