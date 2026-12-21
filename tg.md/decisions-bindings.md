---
type: Decision
status: accepted
date: 2026-12-20
openspec: [language-bindings]
specs: ["adr:0021"]
---
# M0 bindings decisions

Decisions made while building the `m0-bindings` change: the licence exception UniFFI needs, how the conformance corpus reaches every binding, and the facade details the design left open.

## UniFFI licence exception

UniFFI's six crates are MPL-2.0; `deny.toml` allows MPL-2.0 for exactly those crates and keeps every other dependency on the permissive allowlist (decided 2026-12-20).

- motivated_by:: [[decisions#Language bindings]] {weight: primary}

<option id="scoped" outcome="chosen">

A per-crate exception for `uniffi`, `uniffi_core`, `uniffi_macros`, `uniffi_meta`, `uniffi_pipeline` and `uniffi_internal_macros`. MPL-2.0 is file-level copyleft: used unmodified, Credenza stays MIT OR Apache-2.0, and only UniFFI's files and the bindings generated from its templates (`bindings/*/generated/`) stay MPL-2.0.

</option>

<option id="global" outcome="rejected">

Allow MPL-2.0 for every crate: any later MPL dependency would pass without review.

</option>

<option id="replace" outcome="rejected">

Replace UniFFI with permissively licensed generators per language: three binding surfaces to keep in step instead of one, against ADR 0021.

</option>

## One expected-results file for every binding

`cz-oracle --bin expected` writes the core's answer to every conformance case into `target/conformance/expected.jsonl`; each language's runner recomputes every line through its binding and reports `ran=<N> mismatches=0`.

- motivated_by:: [[decisions#Language bindings]]

The contexts the JSON-LD cases load are in `contexts.json`, and a runner pins each by its SHA-256. The file holds the recorded oracle corpus with its regressions (the case and the JCS of the core's result) and every JSON-LD document of the pinned-jsonld cross-target corpus (input, options, and the SHA-256 of the canonical N-Quads or the facade error code), 570 lines at present. Runners need no Rust toolchain and no Lean: they compare with a file the core wrote. Generated cases stay in the Rust facade test, which compares the facade with the core directly.

## Facade shapes for bindings

The facade exports what every generator can carry: `Limits` with `u64` fields (saturating to `usize`), an opaque `Dataset` between `expand` and `canonicalize`, and `PinManifest::with_pin` in the bindings because `with` is a Python keyword.

- motivated_by:: [[decisions#Language bindings]]

A host `ContextStore` callback returns owned bytes, so cz-jsonld's `ContextStore::get` returns `Option<Cow<[u8]>>` (see [[decisions-jsonld#Pin manifest separate from the context store]]). Python wheels are `py3-none` rather than `abi3`: UniFFI's Python bindings load the library through `ctypes` and use no Python C API.

## Node errors and host callbacks

Node exports are synchronous: errors are thrown as JS `Error`s whose `code` is the variant name, and host callbacks (`KeyEncryptionKey`, `ContextStore`) are plain JS objects called on the calling thread.

- motivated_by:: [[decisions#Language bindings]]

napi-rs turns only its own status codes into error codes, so `credenza-node` throws through `env.throw_error(message, code)` and returns `PendingException`. A host callback that throws propagates its own exception unchanged: napi-rs has no safe call that clears it, and hand-written `unsafe` is not allowed in a binding crate. UniFFI hosts get `InternalError` in that case. Because napi-rs's registration macro emits `allow(unsafe_code)`, `credenza-node` restates the workspace lints with `unsafe_code = "deny"`; `scripts/pin-check` accepts exactly that table for a generated-unsafe crate.

## API manifest comparison

The UniFFI and Node APIs are reduced to one manifest shape and compared with names folded to lowercase without underscores, which is exactly the two naming conventions (`json_ld_1_0` and `jsonLd10`); any other rename fails.

- motivated_by:: [[decisions#Language bindings]]

Types compare by kind: `int` covers every integer width, because Node numbers carry the limits as `u32` where UniFFI uses `u64`. Node exports the error codes as a string enum `CredenzaError` (useful to callers as `e.code === CredenzaError.KeyUnwrapFailed`), so the error variants are compared like any enum. Binding mechanism stays out of the diff: UniFFI's `HostError` and the callback interfaces, which Node types inline. `scripts/secret-surface` scans the same manifests, callbacks included. Both run in `scripts/ci.sh --bindings` and in `.github/workflows/bindings.yml`.

## Swift package over a built XCFramework

The Swift package wraps `Credenza.xcframework` as a binary target: the XCFramework is built by `scripts/build-xcframework`, not committed, and the generated Swift source is the package's only source.

- motivated_by:: [[decisions#Language bindings]]

The simulator slice is arm64 only (Apple-silicon hosts and runners), so a simulator build passes `ARCHS=arm64`. `scripts/ios-smoke` runs the smoke case on the newest available iPhone simulator rather than a named device, because runner images change their device list; with no simulator it fails in CI and skips, loudly, elsewhere. A distributable package would point the binary target at a released, checksummed zip instead of a path.

## Kotlin errors carry detail, not message

The UniFFI error variants carry `code` and `detail`. A field named `message` would clash with `Exception.message` in the generated Kotlin, which then does not compile (UniFFI 0.33).

- motivated_by:: [[decisions#Language bindings]]

The rename applies to every UniFFI binding so that Swift, Kotlin and Python read the same field; Node errors are native `Error` objects whose `message` holds the text and whose `code` holds the variant name. The Android library tests on the JVM against the host build of `credenza-ffi`, so `scripts/ci.sh --bindings` needs no emulator; the emulator smoke test runs nightly.

