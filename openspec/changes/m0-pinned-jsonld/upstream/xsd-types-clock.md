# Draft issue: timothee-haudebourg/xsd-types — put the system clock behind a feature

_Draft for the maintainer of Credenza to file; not submitted. Once an upstream release lands, remove
`third_party/xsd-types` and its `[patch.crates-io]` lines._

**Title:** Feature-gate `DateTime::now` / `DateTimeStamp::now` (chrono `clock`)

**Body:**

`xsd-types` 0.9.6 depends on `chrono` with default features, which enables `clock`
(`iana-time-zone`, `windows-*`, `Utc::now`). The clock is used only by `DateTime::now`,
`DateTime::now_ms`, `DateTimeStamp::now` and `DateTimeStamp::now_ms`. Projects that forbid ambient
time in deterministic or sandboxed code (wasm32-unknown-unknown, where `Utc::now` panics without
`wasmbind`) cannot turn it off, because `json-ld` 0.21 depends on `xsd-types` with default features.

Proposal: `chrono = { version = "0.4.26", default-features = false, features = ["alloc", "std"] }`
plus a default `clock` feature on `xsd-types` that enables `chrono/clock` and the four `now`
constructors. Default behaviour is unchanged; `default-features = false` users lose only `now`.

We run the non-default variant as a local patch and are happy to open a PR. Note also
RUSTSEC-2026-0543 (chrono unmaintained), in case a move to `jiff` or `time` is on your roadmap.
