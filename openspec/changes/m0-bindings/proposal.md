# Proposal

## Why

Credenza's embedded core must run inside iOS and Android apps, Python services and Node applications as well as native Rust and wasm32 (adr:0021). Each binding is a place where behaviour can drift from the proven core, where a secret key can leak into a garbage-collected host language, where `unsafe` enters a workspace that forbids it (adr:0018), and where someone could add a convenient HTTP API that bypasses the TSP envelope, relationship gating and the proven `decide` (adr:0020). If the binding shape is settled only in M1, the facade API will be shaped by whatever M1 needs first and then retrofitted to four languages. M0 is the cheapest moment to prove the core binds everywhere with the same results.

## What Changes

- **`credenza` facade crate.** A small, stable Rust API over the M0 core: `decide`, `route`, `visible`, `Policy.wf`; composite key generation (opaque handles), sign and verify; X-Wing seal and open; inbound proof acceptance; pinned JSON-LD expansion and canonicalization; key persistence through the host keystore (`KeyEncryptionKey.wrap`/`unwrap` of a per-key data-encryption key). Model types cross as opaque objects built with `from_json` and read with `to_json`.
- **`credenza-ffi`** (UniFFI): Swift (XCFramework), Kotlin (AAR) and Python (abi3 wheels via maturin) bindings generated from one interface.
- **`credenza-node`** (napi-rs): Node bindings over the same facade, with TypeScript types.
- **Checks:**
  - an API-manifest diff between UniFFI and napi-rs;
  - a secret-surface scan;
  - a binding-dependency check;
  - a regeneration check;
  - the differential-oracle and pinned-jsonld corpora run through every binding;
  - per-target smoke tests in CI.
- **ADR 0020** (TSP is the only protocol between parties) and **ADR 0021** (bindings), both `proposed` in this change.

## M0 sequence

Order 4 of the M0 sequence, in parallel with `m0-tiramemsu-contract`: `m0-toolchain` → `m0-authz-model` → `m0-hybrid-crypto` / `m0-pinned-jsonld` → **`m0-bindings`** / `m0-tiramemsu-contract`. Depends on `m0-authz-model`, `m0-hybrid-crypto` and `m0-pinned-jsonld`, because the facade exposes them and their corpora are the conformance suite.

## Trust assumption

- **In-process, not communication.** A host app calling the bindings calls the core in its own process; that is not party-to-party communication (adr:0020).
- **No owner authority by default.** A host app holds owner authority only if it holds the owner keystore. Every other app or agent is a party with its own VID and reaches a store over TSP (adr:0014, adr:0020). The TSP operations of the facade arrive in M2.
- **Key custody.** Private keys never leave the core as bytes. The host's keystore wraps a per-key data-encryption key with a non-exportable platform key; the host persists only the sealed key blob and the wrapped data-encryption key.

## Capabilities

### New Capabilities

- `language-bindings`: the facade's exposure to Swift, Kotlin, Python and Node:
  - one API in every language;
  - results identical to the core;
  - typed errors and no panics across the boundary;
  - no secret bytes across the boundary;
  - thin binding crates with generated `unsafe` only;
  - no transport other than TSP;
  - builds on every target;
  - reproducible generation.

  This is an ordinary capability. Bindings add no decision logic; their correctness is refinement of the core, shown by running the oracle corpora through each binding rather than by new proofs.

### Modified Capabilities

None. `build-toolchain` (from `m0-toolchain`) already carries the `generated-unsafe` exemption mechanism with an empty list; this change adds the two binding crates to that list in `Cargo.toml` metadata, which is data, not a requirement change.

## Impact

**ADRs realized:** adr:0021 (fully, for M0's API surface), adr:0020 (the "no second API" rule for the facade and bindings). adr:0021 `amends:: adr:0018`; adr:0020 `amends:: adr:0011`, `amends:: adr:0014`.

**Docs (tg.md):**
- `[[decisions#Language bindings]]`, `[[decisions#TSP only]]`, `[[decisions#Agents as delegated VIDs]]`, `[[decisions#Rust engineering baseline]]`.
- New `language-bindings` section in `tg.md/architecture.md`.

**Binding constraints:**
- `[[constraints#Mobile platforms]]`
- `[[constraints#TSP wire protocol]]`
- `[[constraints#WebAssembly host limits]]`

**Requirements added:**
- `[[openspec:language-bindings#Same API in every language]]`
- `[[openspec:language-bindings#Bindings return what the core returns]]`
- `[[openspec:language-bindings#Errors are typed and panics do not cross]]`
- `[[openspec:language-bindings#Secret key bytes never cross the boundary]]`
- `[[openspec:language-bindings#Binding crates are thin and unsafe only by generation]]`
- `[[openspec:language-bindings#No transport in bindings]]`
- `[[openspec:language-bindings#Every target platform builds and passes a smoke test]]`
- `[[openspec:language-bindings#Generated bindings are reproducible]]`

**Code:**
- New: `crates/credenza` (facade), `crates/credenza-ffi`, `crates/credenza-node`, `bindings/swift`, `bindings/kotlin`, `bindings/python`, `bindings/node` (generated sources, conformance suites, smoke apps), `scripts/api-manifest`, `scripts/secret-surface`, `scripts/regen-check`.
- CI jobs for iOS, Android, Python and Node.

**Prerequisites outside this repository:**

| # | What | Owner | Proof of landing |
|---|---|---|---|
| P8 | UniFFI, napi-rs, maturin and cargo-ndk versions that support the pinned Rust 1.91.1 | upstream (Mozilla UniFFI, napi-rs, PyO3/maturin) | exact versions pinned in `Cargo.toml` and `bindings/*/` lockfiles. Resolved 2026-12-21: uniffi =0.33.0, napi =3.17.0, napi-derive =3.8.0, napi-build =2.7.0 (`Cargo.toml`); maturin 1.15.0, cargo-ndk 4.1.2, @napi-rs/cli 3.12.0, AGP 9.5.3, Gradle 9.9.4 (`bindings/tools.toml`) |
| P9 | CI runners: macOS arm64 with Xcode, Linux x86_64 with Android SDK/NDK and emulator, Linux aarch64 for wheels | CI owner (Volodymyr Pavlyshyn) | workflow run links recorded in tasks 7.x |

**Dependencies:** `uniffi` (exact), `napi`/`napi-derive` (exact), `serde_json`; host side: Xcode toolchain, Android NDK r27+, Python ≥ 3.9 (abi3), Node ≥ 20 LTS.

**Rollback:** greenfield; revert the change. ADRs 0020 and 0021 stay `proposed` until archive.

## Non-goals

- TSP operations in the facade (send, receive, relationship handshake): M2, exposed through the same bindings then.
- Storage, records and queries in the facade: M1.
- React Native, Flutter, .NET, Go or browser bindings. wasm32 core builds already exist (`build-toolchain`); a browser package is later.
- Publishing packages to npm, PyPI, Maven Central or CocoaPods/SwiftPM registries: release work after M3.
- `credenza-mcp`: M3, as an agent VID over TSP (adr:0020).
