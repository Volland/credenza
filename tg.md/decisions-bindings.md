---
type: Decision
status: accepted
date: 2026-12-20
openspec: [language-bindings]
specs: ["adr:0021"]
---
# M0 bindings decisions

Decisions made while building the `m0-bindings` change: the licence exception UniFFI needs, how the conformance corpus reaches every binding, and the facade details the design left open.

## One facade for every binding

D1: a pure-Rust crate, `credenza`, is the only surface the bindings see. Model types cross as opaque objects built from and read as the oracle JSON, so the Lean vocabulary is never copied by hand.

- motivated_by:: [[decisions#Language bindings]] {weight: primary}
- motivated_by:: [[decisions#Lean-guided specification]] {note: "one wire form, the oracle JSON"}

The facade forbids unsafe code and owns the key handling: keys are generated inside the core from the OS generator, and leave it only sealed under a host `KeyEncryptionKey` that wraps and unwraps data-encryption keys.

<option id="d1-opaque-objects" outcome="chosen">

Opaque objects with `from_json` and `to_json`: typed at the boundary, with JSON as the only serialization.

</option>

<option id="d1-json-strings" outcome="rejected">

Plain JSON strings in and out: the same drift protection, but every host call is stringly typed and a policy can be passed where a message is expected.

</option>

<option id="d1-typed-records" outcome="rejected">

Every model type mirrored as a UniFFI record and a napi object: two more hand-kept copies of the Lean vocabulary, so drift would come back.

</option>

<option id="d1-kek-inward" outcome="rejected">

The host passes a 32-byte key-encryption key into the core. Simpler, but the key must then be exportable, which Secure Enclave and StrongBox keys are not.

</option>

<option id="d1-entropy-callback" outcome="rejected">

An entropy callback for key generation: `getrandom` already uses the OS generator on every target, so a callback adds surface without strength.

</option>

## Generated bindings from two generators

D2: UniFFI generates Swift, Kotlin and Python from `credenza-ffi`; napi-rs exposes the facade to Node from `credenza-node`. Both crates are thin, and only they may contain generated unsafe code.

- motivated_by:: [[decisions#Language bindings]] {weight: primary}
- motivated_by:: [[constraints#Mobile platforms]]

UniFFI covers the three mobile and scripting languages from one set of proc-macros; napi-rs gives Node a native addon with TypeScript types. The generated sources are committed and `scripts/regen-check` keeps them reproducible.

<option id="d2-uniffi-napi" outcome="chosen">

UniFFI plus napi-rs: two generators, one facade.

</option>

<option id="d2-pyo3-direct" outcome="rejected">

pyo3 for Python: a third API surface to keep in sync, for no capability we need.

</option>

## Binding properties checked mechanically

D3: the properties that matter across bindings are scripts that fail with a named message: the same API everywhere, no secret bytes in the surface, no logic dependency or HTTP client, no hand-written unsafe.

- motivated_by:: [[decisions#Rust engineering baseline]]
- motivated_by:: [[decisions#TSP only]]

The checks are `scripts/api-manifest`, `scripts/secret-surface`, `scripts/binding-deps`, `scripts/feature-check` and `scripts/pin-check`, each with a seeded fixture that must fail; `scripts/ci.sh --bindings` runs them.

<option id="d3-scripts" outcome="chosen">

Check scripts with fixtures, run per commit.

</option>

<option id="d3-review-only" outcome="rejected">

Code review alone: none of these properties survives review at scale.

</option>

## Conformance through every binding

D4: every language runs the same expected-results file through its binding and must reproduce the core's answer for every case, so a binding refines the core whose agreement with Lean the oracle establishes.

- motivated_by:: [[decisions#Lean-guided specification]] {note: "bindings refine the core"}

Python (pytest), Node (`node --test`), Swift (XCTest) and Kotlin (JUnit on the JVM) each print `ran=570 mismatches=0`; see the "One expected-results file for every binding" decision for how the file is made.

<option id="d4-shared-corpus" outcome="chosen">

One corpus, one runner per language.

</option>

<option id="d4-per-language-tests" outcome="rejected">

Hand-written per-language tests: four copies of the scenarios, with no link to the proofs.

</option>

## Panics become InternalError

D5: a panic inside the core never crosses the boundary; every binding reports it as the error `InternalError` with a fixed text and no panic payload.

- motivated_by:: [[decisions#Language bindings]]
- motivated_by:: [[decisions#Rust engineering baseline]]

UniFFI catches panics at its scaffolding; `credenza-node` catches them explicitly. The test-only feature `test-panic` adds a function that panics, and each binding's error test asserts the code and the absence of the payload.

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

## TSP through the facade with a lent host fetch

TSP send, receive, resolution and onboarding are facade calls; the host lends its DID fetch per call and moves the sealed bytes, so the bindings open no sockets.

- motivated_by:: [[decisions#Language bindings]]
- motivated_by:: [[decisions-bindings#Node errors and host callbacks]]
- motivated_by:: [[decisions-tsp#TSP envelope keys sit beside the hybrid keys]]

A Node callback object lives only for the call it is passed to, so neither binding stores the host's `DidFetch`: `Resolver`, `seal_to_owner` and `Store.receive` take it as an argument, and the facade `Resolver` keeps the node-time cache while swapping fetchers. The fetch answers a status, a redirect location, a body or a failure, and the facade maps it onto `cz_resolve::Fetch`, so not-found, redirects, size and timeout keep the resolver's meaning. `TspParty`, `Resolver` and `OwnerDid` are opaque objects: the SDK's envelope keys and the owner's next update keys never cross the boundary, and a pairwise party author-signs with the host's existing `CompositeKey`. Notes N9 of m2-tsp-identity records what is still kept only in memory.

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


## Linux artifacts built for glibc 2.28

The Linux wheels and the Linux Node prebuild are built inside the pinned `manylinux_2_28` images, so they load on any distribution with glibc 2.28 or later; each is smoke-tested on a clean runner.

- motivated_by:: [[decisions#Language bindings]] {weight: primary}

They are the manylinux wheels and Linux prebuild of [[openspec:language-bindings#Every target platform builds and passes a smoke test]]. `scripts/build-artifacts` builds this host's wheel (and, with `--node`, its Node prebuild); `scripts/artifact-smoke` installs them from the files alone, in a new virtual environment and an empty directory, and runs the smoke case. The images are pinned by digest in `.github/workflows/bindings.yml`; the aarch64 wheel builds on GitHub's `ubuntu-24.04-arm` runner, with no emulation.

<option id="d6-manylinux-container" outcome="chosen">

Build inside `quay.io/pypa/manylinux_2_28_{x86_64,aarch64}`: maturin checks the library's glibc symbols against the tag, so a wheel that needs newer glibc fails the build instead of a user's install.

</option>

<option id="d6-native-runner" outcome="rejected">

Build on the Ubuntu 24.04 runner: glibc 2.39 symbols (`pthread_*@GLIBC_2.34` and later) end up in the library, so the wheel would load only on 2024-era distributions.

</option>

<option id="d6-zig-cross" outcome="rejected">

Cross-link with zig (`maturin --zig`, `napi --use-napi-cross`): no container, but two more toolchains to pin, and the aarch64 wheel would never be loaded on aarch64 by the build itself.

</option>

## One version for every package

The Rust workspace, the Node package and the Python wheel carry one version, set by hand at a release (`0.1.0`, 2026-12-25); `CHANGELOG.md` records what each version holds.

- motivated_by:: [[decisions-bindings#API manifest comparison]] {note: "one API in every language, so one version"}

A bump touches the workspace `Cargo.toml`, `bindings/node/package.json` and its lock, `bindings/python/pyproject.toml`, and the generated `bindings/node/index.js`, which embeds the version and is regenerated so `scripts/regen-check` stays clean. Releases are drafts on GitHub with the CI-built wheels and Node prebuilds; nothing is published to a registry until the owner says so.
