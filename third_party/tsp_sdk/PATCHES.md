# tsp_sdk 0.16.0, patched for Credenza

A copy of the crates.io package `tsp_sdk` 0.16.0 (https://github.com/openwallet-foundation-labs/tsp,
crates.io checksum `da5261d84ddcbf9b47ee8ed0dfd13ea5b7dbfffbc1d0d15122e245b6823e791c`, the pin in
`crates/cz-tsp/PINS`), used through `[patch.crates-io]` in the workspace `Cargo.toml`
(m2-tsp-identity task 5.1, notes N9).

**Why.** `tsp_sdk` enables `chrono`'s `clock` feature unconditionally. The `credenza` facade now
depends on `cz-tsp`, and `scripts/feature-check` forbids `chrono/clock` in the facade and the
binding crates (the core takes node time from the host). The clock serves only `now` and
`now_after` in `src/vid/did/webvh.rs`, which is compiled under the SDK's `resolve` feature only;
Credenza builds the SDK with `pq` alone.

**Change.** `chrono` with `default-features = false, features = ["std"]`, and `resolve` adds
`chrono/clock`, so every feature set still builds. `src/lib.rs` starts with `#![allow(warnings)]`:
cargo treats a patched path dependency as local and would print upstream's lint warnings in every
Credenza build. `uv.lock`, `pyproject.toml` and `Cargo.lock` of the published package are not
copied (Python tooling and a lock file a dependency's build ignores). No other change.

**Leaving the fork.** Remove it, and its `[patch.crates-io]` line, when an upstream release puts the
clock behind `resolve` (or another feature).
