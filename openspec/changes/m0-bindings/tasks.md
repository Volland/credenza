Every task carries three lines. **Spec** names the requirement or scenario it realizes and the exact behaviour. **Proof** names the evidence: this capability is ordinary, so bindings are shown to refine the proven core by running its corpora, not by new theorems. **Verify** gives the command whose result decides "done".

Party-to-party communication is TSP only (adr:0020). Bindings are in-process calls and expose no network operation.

## 1. Preconditions and prerequisites

- [x] 1.1 Confirm `m0-authz-model`, `m0-hybrid-crypto` and `m0-pinned-jsonld` are archived.
  - **Spec:** proposal, "M0 sequence". The facade exposes their capabilities, and their corpora are the conformance suite.
  - **Proof:** n/a (precondition). Evidence: the archive folders.
  - **Verify:** `ls openspec/changes/archive | grep -cE 'm0-authz-model|m0-hybrid-crypto|m0-pinned-jsonld'` → `3`.
- [x] 1.2 PREREQUISITE, owner upstream (Mozilla UniFFI, napi-rs, PyO3/maturin), outside this repository: pin `uniffi`, `napi`, `napi-derive`, `napi-build`, `maturin` and `cargo-ndk` versions that build with Rust 1.91.1; record them in the proposal's table (P8).
  - **Spec:** [[openspec:language-bindings#Generated bindings are reproducible]]. Exact `=x.y.z` pins in `Cargo.toml`, and `maturin`/`cargo-ndk` versions in `bindings/tools.toml`.
  - **Proof:** n/a (prerequisite). Evidence: the pinned versions and `Cargo.lock`.
  - **Verify:** `grep -cE '^(uniffi|napi|napi-derive|napi-build) *= *"=[0-9]' Cargo.toml` → `4`; `cargo metadata --locked --format-version 1 >/dev/null` → exit 0. Done: the four crates are pinned as workspace dependencies (three in table form, so the as-built check is `grep -cE '^(uniffi|napi|napi-derive|napi-build) *= *(\{ *version *= *)?"=[0-9]' Cargo.toml` → `4`), the other tools in `bindings/tools.toml`, and the proposal's P8 row records them.
- [ ] 1.3 PREREQUISITE, owner CI owner, outside this repository: provision runners for macOS arm64 with Xcode, Linux x86_64 with Android SDK/NDK r27+ and an emulator, and Linux aarch64 (P9); record a green workflow link here.
  - **Spec:** [[openspec:language-bindings#Every target platform builds and passes a smoke test]], the runner requirements.
  - **Proof:** n/a (prerequisite). Evidence: the workflow run URL recorded in this task.
  - **Verify:** `gh run list --workflow bindings.yml --limit 1 --json conclusion -q '.[0].conclusion'` → `success`.

## 2. Facade crate (`credenza`)

- [x] 2.1 Create `crates/credenza` with opaque model objects (`State`, `Policy`, `Message`, `Grant`, `Record`, `Decision`, `Outcome`, each with `from_json`/`to_json` in the oracle format), the authorization functions `decide`, `route`, `visible` and `policy_wf`, and the flat `CredenzaError`.
  - **Spec:** design D1 (`opaque-objects`). `decide(&State, &Policy, &Message) -> Decision` and the like; `from_json` uses the `cz-model` serde codecs unchanged and fails with `DecodeError`. `CredenzaError` variants are exactly the core error names. Serves [[openspec:language-bindings#Bindings return what the core returns]].
  - **Proof:** the facade is a pass-through. Evidence: a Rust-side corpus test showing that `credenza::decide` output equals `cz-authz` output in JCS for every case.
  - **Verify:** `cargo test -p credenza --test corpus_passthrough` → pass, with `ran == corpus size`; `cargo tree -p credenza -e normal | grep -cE 'reqwest|hyper|ureq|tonic'` → `0`.
- [x] 2.2 Add the crypto API: `CompositeKey` as an opaque handle (`generate` with `getrandom`, `public_multikey`, `sign`), `verify_composite`, `accept_inbound`, `seal`, and `XWingKey::open`.
  - **Spec:** design D1. No method returns private bytes. Errors are `MalformedSignature`, `SignatureInvalid`, `OpenFailed`, `ProofTooWeak` and `NoVerifiedProof`. Serves [[openspec:language-bindings#Secret key bytes never cross the boundary]].
  - **Proof:** n/a. Evidence: facade tests that `sign` then `verify_composite` round-trips, and that the `accept` corpus cases pass through the facade unchanged.
  - **Verify:** `cargo test -p credenza crypto::` → pass; `cargo test -p credenza --test public_surface` → pass (scans every public `fn` signature for secret-named byte parameters or returns; stands in for `cargo public-api`, which needs a nightly rustdoc JSON matching its version).
- [x] 2.3 Add key wrapping: `export_wrapped` and `import_wrapped` under the host `KeyEncryptionKey` callback, with an in-core data-encryption key (AES-256-GCM-SIV) and `KeyUnwrapFailed`.
  - **Spec:** [[openspec:language-bindings#Secret key bytes never cross the boundary#Wrapped key round trip]]. The host only ever sees the wrapped data-encryption key and the ciphertext.
  - **Proof:** n/a. Evidence: facade tests `wrapped_round_trip` and `wrong_kek_fails`, plus `ZeroizeOnDrop` static assertions on the handle internals.
  - **Verify:** `cargo test -p credenza keywrap::` → 2 passed.
- [x] 2.4 Add the JSON-LD API: `expand` and `canonicalize` with `PinManifest`, a host `ContextStore` callback and `Limits`.
  - **Spec:** design D1. Errors are `ContextMismatch`, `UnknownContext`, `InputTooLarge` and `CanonicalizationLimit`.
  - **Proof:** n/a. Evidence: the pinned-jsonld conformance corpus through the facade equals `cz-jsonld` output byte for byte.
  - **Verify:** `cargo test -p credenza --test jsonld_passthrough` → pass (every JSON-LD document of `crates/cz-jsonld/tests/vectors/corpus.json`: same canonical N-Quads hash, or the facade code of the same core error).
- [x] 2.5 Add panic containment: a release-mode panic hook that suppresses payloads, plus `__panic_for_test` behind the `test-panic` feature.
  - **Spec:** [[openspec:language-bindings#Errors are typed and panics do not cross]], design D5.
  - **Proof:** n/a. Evidence: used by the "Injected panic" tests in tasks 3.4 and 4.3.
  - **Verify:** `cargo build -p credenza --release && cargo test -p credenza --test public_surface panic_for_test_is_feature_gated && cargo test -p credenza --features test-panic --test panic` → exit 0 (the function and its re-export exist only under the feature).
- [x] 2.6 Annotate the facade functions with `@tg: implements::` to the `language-bindings` requirements they serve.
  - **Spec:** one annotation per requirement realized in the facade: "Bindings return what the core returns", "Secret key bytes never cross the boundary" and "Errors are typed and panics do not cross".
  - **Proof:** n/a.
  - **Verify:** `grep -rc '@tg: implements:: \[\[openspec:language-bindings#' crates/credenza/src | awk -F: '{s+=$2} END {print s}'` ≥ 3; `tg check` → pass.

## 3. UniFFI crate (`credenza-ffi`): Swift, Kotlin, Python

- [x] 3.1 Create `crates/credenza-ffi` with `#[uniffi::export]` over the facade, callback interfaces for `KeyEncryptionKey` and `ContextStore`, and dependencies on `credenza`, `uniffi` and `serde_json` only. Add it to `generated-unsafe`.
  - **Spec:** [[openspec:language-bindings#Binding crates are thin and unsafe only by generation]], design D2.
  - **Proof:** n/a. Evidence: the binding-dependency check and the hand-written-unsafe grep (task 5.3).
  - **Verify:** `cargo build -p credenza-ffi` → success; `cargo metadata --format-version 1 | jq -r '.packages[] | select(.name=="credenza-ffi") | .dependencies[].name' | sort -u` → exactly `credenza`, `serde_json`, `uniffi`.
- [x] 3.2 Build the Swift XCFramework (`ios-arm64`, `ios-arm64-simulator`, `macos-arm64`) and package it with SwiftPM in `bindings/swift`.
  - **Spec:** [[openspec:language-bindings#Every target platform builds and passes a smoke test]], the iOS targets `aarch64-apple-ios` and `aarch64-apple-ios-sim`.
  - **Proof:** n/a. Evidence: the XCFramework artifact and the smoke test in task 7.1.
  - **Verify:** `scripts/build-xcframework && xcodebuild -checkFirstLaunchStatus && plutil -extract AvailableLibraries raw bindings/swift/Credenza.xcframework/Info.plist` → 3 libraries. As built: `scripts/build-xcframework [--debug]` packages the three static slices with the generated header and module map; `bindings/swift/Package.swift` wraps it as a binary target under the `Credenza` library (Swift 5.9 tools, iOS 15, macOS 12). The XCFramework is a build product, not committed. The simulator slice is arm64 only, so simulator builds pass `ARCHS=arm64`.
- [x] 3.3 Build the Kotlin AAR with cargo-ndk (`arm64-v8a`, `armeabi-v7a`, `x86_64`) in `bindings/kotlin`, plus a JVM host library for unit tests.
  - **Spec:** the Android targets `aarch64-linux-android`, `armv7-linux-androideabi` and `x86_64-linux-android`.
  - **Proof:** n/a. Evidence: the AAR, and task 7.2.
  - **Verify:** `cd bindings/kotlin && ./gradlew assembleRelease && unzip -l build/outputs/aar/*.aar | grep -c 'libcredenza_ffi.so'` → `3`. As built: one Android library module (AGP 9.5.3 with its built-in Kotlin, Gradle 9.9.4 wrapper with a pinned distribution checksum, compileSdk 36, minSdk 24, JNA 5.19.1) whose sources are `generated/`; `preBuild` runs cargo-ndk 4.1.2 for the three ABIs into `build/rustJniLibs`, and the JVM unit tests load the host `target/debug/libcredenza_ffi` through `jna.library.path`. The AAR is `build/outputs/aar/credenza-release.aar`. UniFFI 0.33's Kotlin errors extend `Exception`, so an error field named `message` does not compile: the FFI errors' text field is `detail` in every UniFFI binding.
- [ ] 3.4 Build Python wheels (`py3-none`: UniFFI loads the library through ctypes, so one wheel per platform serves every Python 3; see decisions-bindings) with maturin (macOS arm64, manylinux x86_64 and aarch64) in `bindings/python`.
  - **Spec:** the wheel targets of [[openspec:language-bindings#Every target platform builds and passes a smoke test]].
  - **Proof:** n/a. Evidence: the wheels, and task 7.3.
  - **Verify:** `cd bindings/python && maturin build --release --locked && ls target/wheels/*abi3*.whl | wc -l` ≥ 1 per runner.
- [x] 3.5 Generate the Swift, Kotlin and Python sources with the pinned `uniffi-bindgen` and commit them under `bindings/*/generated/`.
  - **Spec:** [[openspec:language-bindings#Generated bindings are reproducible]].
  - **Proof:** n/a. Evidence: the regeneration check in task 5.4.
  - **Verify:** `scripts/regen-check uniffi` → no diff.

## 4. napi-rs crate (`credenza-node`)

- [x] 4.1 Create `crates/credenza-node` with `#[napi]` over the facade, host callbacks as JS objects called synchronously on the calling thread (every export is synchronous, so no `ThreadsafeFunction` is needed) and generated `index.d.ts`, and dependencies on `credenza`, `napi*` and `serde_json` only. Add it to `generated-unsafe`.
  - **Spec:** [[openspec:language-bindings#Binding crates are thin and unsafe only by generation]], design D2.
  - **Proof:** n/a. Evidence: the binding-dependency check.
  - **Verify:** `cd bindings/node && npm ci && npm run build` → `index.d.ts` and `.node` produced; the dependency check (task 5.3) passes for `credenza-node`.
- [ ] 4.2 Build Node prebuilds for macOS arm64 and Linux x86_64.
  - **Spec:** the Node targets of [[openspec:language-bindings#Every target platform builds and passes a smoke test]].
  - **Proof:** n/a. Evidence: the prebuild artifacts, and task 7.4.
  - **Verify:** `ls bindings/node/npm/*/credenza.*.node | wc -l` → `2`.
- [x] 4.3 Map errors: each `CredenzaError` becomes a JS `Error` with `code` equal to the variant name, and `#[napi(catch_unwind)]` is set on every export.
  - **Spec:** [[openspec:language-bindings#Errors are typed and panics do not cross#Injected panic]].
  - **Proof:** n/a. Evidence: `bindings/node/test/errors.test.mjs` (malformed signature and injected panic).
  - **Verify:** `cd bindings/node && npm run build -- --features test-panic && node --test test/errors.test.mjs` → pass, and the panic test asserts `code === 'InternalError'` with no payload text.

## 5. Mechanical checks

- [x] 5.1 Write `scripts/api-manifest`: normalize UniFFI metadata and `index.d.ts` to `{functions, objects, records, enums, errors}` and diff them.
  - **Spec:** [[openspec:language-bindings#Same API in every language]]. Fixtures for the scenarios "Function missing in Node" and "Field renamed in one binding".
  - **Proof:** n/a. Evidence: `scripts/fixtures/api-manifest/{missing-fn,renamed-field}`.
  - **Verify:** `scripts/api-manifest` → exit 0 on the tree; `scripts/api-manifest --fixture missing-fn` → exit 1, naming the function and `node`; `--fixture renamed-field` → exit 1, naming the record and field. UniFFI metadata comes from `uniffi-manifest` (a second binary of the pinned `bindings/tools/uniffi-bindgen`, reading `uniffi_bindgen::macro_metadata`; the CLI has no `--metadata` flag) and the Node manifest from `bindings/node/scripts/manifest.mjs` (TypeScript compiler API). Node exports the error codes as the string enum `CredenzaError`, so errors are compared too; UniFFI's `HostError` and the callback interfaces are binding mechanism and are left out of the diff (secret-surface still scans the callbacks).
- [x] 5.2 Write `scripts/secret-surface` over the normalized manifest.
  - **Spec:** [[openspec:language-bindings#Secret key bytes never cross the boundary#Manifest scan]]. A bytes-typed item whose name matches `secret|private|seed|shared` fails, apart from the allowlisted wrapped-blob parameters.
  - **Proof:** n/a. Evidence: fixture `scripts/fixtures/secret-surface/returns-private`.
  - **Verify:** `scripts/secret-surface` → exit 0; `scripts/secret-surface --fixture returns-private` → exit 1, naming the item.
- [x] 5.3 Add the binding-dependency check and extend the pin check's generated-unsafe grep and the dependency-feature deny list to `credenza`, `credenza-ffi` and `credenza-node`.
  - **Spec:** the scenarios "Logic dependency in a binding crate" and "Hand-written unsafe" of [[openspec:language-bindings#Binding crates are thin and unsafe only by generation]], and "HTTP client slips in" of [[openspec:language-bindings#No transport in bindings]].
  - **Proof:** n/a. Evidence: fixtures `dep-cz-authz`, `handwritten-unsafe` and `reqwest-in-ffi`.
  - **Verify:** `scripts/pin-check --self-test pin-check` → `ok binding-handwritten-unsafe: … crates/ok/src/lib.rs:3` and `ok binding-loose-lints` (a binding crate's own lint table may only swap `forbid` for `deny`, which napi-rs needs); `scripts/binding-deps --fixture dep-cz-authz` → exit 1, naming `cz-authz`; `scripts/feature-check --fixture scripts/fixtures/features/reqwest-in-ffi.toml` → exit 1, naming `credenza-ffi -> reqwest`. `scripts/ci.sh` asserts each named message (the fixture copy now carries `third_party/` and merges tables, so a fixture can no longer pass by breaking the manifest).
- [x] 5.4 Write `scripts/regen-check`: regenerate the Swift, Kotlin, Python and TypeScript bindings with the pinned tools and check `git diff --exit-code bindings/`.
  - **Spec:** [[openspec:language-bindings#Generated bindings are reproducible#Stale generated sources]].
  - **Proof:** n/a. Evidence: a fixture branch with a changed export and stale Kotlin sources.
  - **Verify:** `scripts/regen-check` → exit 0 on the tree; `scripts/regen-check --fixture stale-kotlin` → exit 1, naming the Kotlin file.

## 6. Conformance: the corpus through every binding

- [x] 6.1 Add `cz-oracle --bin expected`, which writes `target/conformance/expected.jsonl` (the Rust core's JCS result per case) for the oracle corpus, regressions and the pinned-jsonld corpus.
  - **Spec:** [[openspec:language-bindings#Bindings return what the core returns]]. These are the expected values every runner compares against.
  - **Proof:** these expected values are the outputs of the refined core. Their agreement with the Lean model is already established by `m0-authz-model` and `m0-hybrid-crypto`.
  - **Verify:** `cargo run -p cz-oracle --bin expected && wc -l < target/conformance/expected.jsonl` equals the oracle corpus lines (`lean/oracle/cases/**/*.jsonl`) plus the JSON-LD documents of `crates/cz-jsonld/tests/vectors/corpus.json` (100 + 470 = 570 at present).
- [x] 6.2 Python conformance runner `bindings/python/tests/test_conformance.py`.
  - **Spec:** [[openspec:language-bindings#Bindings return what the core returns#Corpus through Python]]. Build the opaque `State`, `Policy` and `Message` objects with `from_json`, call the facade function for the case kind, read the result with `to_json`, canonicalize with JCS, then compare.
  - **Proof:** refinement evidence: zero mismatches over the full corpus.
  - **Verify:** `cd bindings/python && pytest tests/test_conformance.py -q` → prints `ran=<N> mismatches=0`, where N is the line count of `expected.jsonl`.
- [x] 6.3 Node conformance runner `bindings/node/test/conformance.test.mjs`.
  - **Spec:** the Node part of "Corpus through every binding".
  - **Proof:** refinement evidence: zero mismatches.
  - **Verify:** `cd bindings/node && node --test test/conformance.test.mjs` → `ran=<N> mismatches=0`.
- [x] 6.4 Swift conformance runner (XCTest on macOS host).
  - **Spec:** the Swift part of "Corpus through every binding".
  - **Proof:** refinement evidence: zero mismatches.
  - **Verify:** `cd bindings/swift && swift test --filter ConformanceTests` → `ran=<N> mismatches=0`. As built: `bindings/swift/Tests/CredenzaTests/ConformanceTests.swift`, `ran=570 mismatches=0`. Foundation also declares `Host`, so Swift code names the routing enum `Credenza.Host`.
- [x] 6.5 Kotlin conformance runner (JUnit on the JVM host).
  - **Spec:** the Kotlin part of "Corpus through every binding".
  - **Proof:** refinement evidence: zero mismatches.
  - **Verify:** `cd bindings/kotlin && ./gradlew test --tests '*ConformanceTest'` → `ran=<N> mismatches=0`. As built: Android's aggregate `test` task takes no `--tests`, so the command is `./gradlew testDebugUnitTest --tests '*ConformanceTest'` → `ran=570 mismatches=0`; `ErrorTest` adds the typed `CredenzaException.MalformedSignature`, `KeyUnwrapFailed` and the smoke case. The tests parse JSON with kotlinx-serialization-json 1.9.0, because Android's stub `org.json` shadows the real one in unit tests.
- [x] 6.6 Error-mapping tests in Swift and Python (malformed signature, unwrap with the wrong key-encryption key).
  - **Spec:** [[openspec:language-bindings#Errors are typed and panics do not cross#Malformed signature in Swift]] and [[openspec:language-bindings#Secret key bytes never cross the boundary#Wrapped key round trip]] from host code.
  - **Proof:** n/a. Evidence: `ErrorTests.swift`, `test_errors.py` and `test_keywrap.py`.
  - **Verify:** `swift test --filter ErrorTests` → pass, asserting `CredenzaError.malformedSignature` and code `MalformedSignature`; `pytest tests/test_errors.py tests/test_keywrap.py -q` → pass. As built: UniFFI keeps the Rust variant names for a flat error with fields, so the Swift case is `CredenzaError.MalformedSignature(code:message:)`, not `.malformedSignature`; `ErrorTests.swift` asserts that case and code `MalformedSignature`, and a wrong key-encryption key gives `KeyUnwrapFailed`.

## 7. Platform smoke tests (CI)

- [x] 7.1 Run the smoke case in the iOS simulator through `xcodebuild test`.
  - **Spec:** [[openspec:language-bindings#Every target platform builds and passes a smoke test]], iOS. One corpus case through the XCFramework in the simulator.
  - **Proof:** n/a. Evidence: the CI log.
  - **Verify:** `xcodebuild test -scheme CredenzaSmoke -destination 'platform=iOS Simulator,name=iPhone 15'` → `** TEST SUCCEEDED **`. As built: `scripts/ios-smoke` runs `xcodebuild test -scheme Credenza -only-testing:CredenzaTests/ErrorTests/testSmoke` on the newest available iPhone simulator; it fails in CI without one and skips, loudly, on a machine with no iOS runtime. Locally `xcodebuild build-for-testing -destination 'generic/platform=iOS Simulator'` → `** TEST BUILD SUCCEEDED **`. Evidence: bindings run 50779260214 (commit 703a042, macos-15): `testSmoke` passed, `** TEST SUCCEEDED **`.
- [ ] 7.2 Run the smoke case nightly in an Android `x86_64` emulator through `connectedAndroidTest`.
  - **Spec:** the scenario "Android emulator smoke test".
  - **Proof:** n/a. Evidence: the nightly CI log.
  - **Verify:** `cd bindings/kotlin/smoke && ./gradlew connectedAndroidTest` → `BUILD SUCCESSFUL`, 1 test passed.
- [ ] 7.3 Install the wheel in a clean virtual environment on macOS arm64, manylinux x86_64 and manylinux aarch64, and run the smoke case.
  - **Spec:** the scenario "Wheel on Linux aarch64" and the other two wheel hosts.
  - **Proof:** n/a. Evidence: the CI log per runner.
  - **Verify:** `python -m venv /tmp/v && /tmp/v/bin/pip install target/wheels/*.whl && /tmp/v/bin/python -m credenza.smoke` → prints `smoke ok`.
- [ ] 7.4 Run the smoke case through the Node prebuilds on macOS arm64 and Linux x86_64.
  - **Spec:** the Node part of the smoke requirement.
  - **Proof:** n/a. Evidence: the CI log.
  - **Verify:** `node bindings/node/smoke.mjs` → prints `smoke ok`.
- [ ] 7.5 Wire the bindings jobs into CI (`.github/workflows/bindings.yml`): per-commit runs build every artifact plus the host conformance and checks; nightly runs the emulator smoke.
  - **Spec:** [[openspec:build-toolchain#Single CI entry point]], extended. `scripts/ci.sh --bindings` runs tasks 5.x and 6.x locally.
  - **Proof:** n/a. Evidence: a green workflow run.
  - **Verify:** `scripts/ci.sh --bindings` → exit 0; `gh run list --workflow bindings.yml --limit 1 --json conclusion -q '.[0].conclusion'` → `success`.

## 8. Annotations

- [ ] 8.1 Annotate each check script and binding crate with `@tg: implements:: [[openspec:language-bindings#<Requirement>]]`.
  - **Spec:** all 8 requirements implemented somewhere: the facade (2.x), the bindings (3.x, 4.x) or the checks (5.x).
  - **Proof:** n/a.
  - **Verify:** `tg trace language-bindings --gaps` → no "unimplemented" entry.
- [ ] 8.2 Annotate each scenario's test (Rust, Swift, Kotlin, Python, Node and fixture tests) with `@tg: verifies:: [[openspec:language-bindings#<Requirement>#<Scenario>]]`, using the host language's comment syntax.
  - **Spec:** all 14 scenarios of the language-bindings spec.
  - **Proof:** n/a.
  - **Verify:** `tg trace language-bindings --gaps` → no "unverified" scenario.

## 9. Docs and typed graph

- [x] 9.1 Add the `language-bindings` section to `tg.md/architecture.md` and its `openspec:` frontmatter, with `cites::` edges to adr:0020 and adr:0021 and `motivated_by::` to `[[constraints#Mobile platforms]]`.
  - **Spec:** a leading paragraph of at most 250 characters, plus typed edges.
  - **Proof:** n/a.
  - **Verify:** `tg check` → pass; `grep -c 'language-bindings' tg.md/architecture.md` ≥ 1. As built: `architecture.md` is a Concept, and the ontology allows `motivated_by` only from a Decision, so the section `cites::` the constraint (`{intent: citesAsAuthority}`); the Decision sections carry the `motivated_by` edges.
- [x] 9.2 Record D1–D5 as `type: Decision` sections with options and `motivated_by::` edges; record `[[constraints#Mobile platforms]]` `constrains::` `[[openspec:language-bindings#Every target platform builds and passes a smoke test]]` {strength: must}.
  - **Spec:** five Decision sections and one `constrains::` edge.
  - **Proof:** n/a.
  - **Verify:** `tg ontology check` → all typed edges agree.
- [x] 9.3 Add `bindings/README.md`: how to build each artifact, run conformance, supply a `KeyEncryptionKey` per platform (Keychain/Secure Enclave, Android Keystore, OS keychain), and why there is no network API (adr:0020).
  - **Spec:** developer documentation for the four host languages.
  - **Proof:** n/a (documentation).
  - **Verify:** `grep -cE 'Keychain|Keystore|adr:0020|TSP' bindings/README.md` ≥ 4.
- [ ] 9.4 Run `tg check`, `tg ontology check` and `tg trace language-bindings --gaps`; close every gap.
  - **Spec:** every requirement implemented and every scenario verified.
  - **Proof:** n/a.
  - **Verify:** `tg check && tg ontology check && tg trace language-bindings --gaps` → exit 0, no gaps.

## 10. Final gate

- [ ] 10.1 `openspec validate m0-bindings --strict` passes.
  - **Spec:** OpenSpec format of this change.
  - **Proof:** n/a.
  - **Verify:** `openspec validate m0-bindings --strict` → "Change 'm0-bindings' is valid".
- [ ] 10.2 `scripts/ci.sh --bindings` green locally, and the bindings workflow green on every runner, including one nightly emulator run.
  - **Spec:** every requirement of `language-bindings`.
  - **Proof:** conformance with zero mismatches in four languages refines the core, whose agreement with Lean is established by the earlier M0 changes.
  - **Verify:** `scripts/ci.sh --bindings` → exit 0; the latest per-commit and nightly `bindings.yml` runs → `success`.
- [ ] 10.3 Set ADRs 0020 and 0021 to `accepted` and update `tg.md/decisions.md`.
  - **Spec:** ADR front matter `status: accepted`.
  - **Proof:** n/a (decision records).
  - **Verify:** `grep -l '^status: accepted' docs/adr/0020-*.md docs/adr/0021-*.md | wc -l` → `2`; `tg check` → pass.
