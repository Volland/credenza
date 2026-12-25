# Draft issue for openwallet-foundation-labs/tsp: make chrono's `clock` feature optional

Draft for the owner to file (m2-tsp-identity notes N10). Not submitted.

## Title

`tsp_sdk`: enable `chrono/clock` only with the `resolve` feature

## Body

`tsp_sdk` 0.16.0 depends on `chrono` with `features = ["std", "clock"]` unconditionally. The
system clock is used only by `now` and `now_after` in `src/vid/did/webvh.rs`, which is compiled
only with the `resolve` feature. A build with `default-features = false, features = ["pq"]`
never calls it, yet it still links `chrono`'s clock.

Embedders that take time from their host, for determinism, testing or sandboxed targets, check
that no wall-clock access reaches their core crates. The unconditional feature makes that
impossible without patching the crate.

Proposed change (no code change, manifest only):

```toml
[dependencies.chrono]
version = "0.4"
default-features = false
features = ["std"]

[features]
resolve = [
    # ... existing entries ...
    "chrono/clock",
]
```

Every existing feature set keeps building: `resolve` still has the clock. We have carried exactly this
change as a patched copy of 0.16.0 and built it with `pq` alone, on native targets and on
`wasm32-unknown-unknown`, with no other difference.
