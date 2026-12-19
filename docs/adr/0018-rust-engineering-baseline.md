---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# Rust engineering baseline for a security-critical, wasm-capable workspace

## Context and Problem Statement

Credenza handles keys, credentials and other people's messages, and its core must run natively and as wasm32. The workspace needs rules that hold from the first commit.

## Considered Options

<option id="strict-baseline" outcome="chosen">

- **Toolchain.** Pinned stable in `rust-toolchain.toml`, edition 2024, one Cargo workspace under `crates/` with the `cz-` prefix.
- **Safety.** `#![forbid(unsafe_code)]`. No `unwrap`, `expect`, `panic!` or panicking indexing in library code (clippy denies). `thiserror` error enums.
- **Secrets.** `zeroize` and `secrecy` for secrets, `subtle` for constant-time comparison.
- **Crypto.** Audited pure-Rust crates (RustCrypto `ml-kem`, `ml-dsa`, `sha2`, `aes-siv`; `ed25519-dalek`, `x25519-dalek`), each with known-answer vectors.
- **Portability.** Core crates are `no I/O`: clock, randomness, context store and blob store are injected traits, and the crates build for `wasm32-unknown-unknown`.
- **Testing.** proptest for properties, cargo-fuzz for every parser.
- **Supply chain.** cargo-deny (advisories, licenses MIT/Apache-2.0 compatible, bans, sources).
- **CI.** A single `scripts/ci.sh` CI entry point on macOS arm64 and Linux x86_64.

</option>

<option id="defaults" outcome="rejected">

Cargo and clippy defaults, tightened later. Retrofitting no-panic and no-I/O rules is expensive, and wasm breakage is found late.

</option>

## Decision Outcome

Chosen option: "strict-baseline".

### Consequences

<consequence kind="good">

The core is portable and panic-free by construction, and supply-chain drift fails CI.

</consequence>

<consequence kind="bad">

Ergonomics: every fallible path needs a typed error, and every effect goes through a trait.

</consequence>
