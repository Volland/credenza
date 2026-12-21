# Design

## Context

See proposal.md (Why, Trust assumption). The binding decisions are ADR 0021 (UniFFI + napi-rs, thin, no secrets, generated unsafe only) and ADR 0020 (TSP is the only protocol between parties). The core crates come from `m0-authz-model`, `m0-hybrid-crypto` and `m0-pinned-jsonld`; their corpora are this change's conformance suite.

## Goals / Non-Goals

**Goals:**
- One facade API, exposed identically in Swift, Kotlin, Python and Node.
- Mechanical evidence that each binding returns what the core returns, on every target platform.
- No secret bytes, no hand-written `unsafe` and no transport in any binding.

**Non-Goals:**
- New behaviour. Bindings add no logic that is not in the core.

## Decisions

### D1. The `credenza` facade

- motivated_by:: [[decisions#Language bindings]] {weight: primary}

A pure-Rust crate, `#![forbid(unsafe_code)]`, depending on `cz-model`, `cz-authz`, `cz-crypto` and `cz-jsonld`. Its public API is the only surface the bindings see:

```rust
// model: opaque objects wrapping cz-model types; the oracle JSON is their only wire form
pub struct State; pub struct Policy; pub struct Message; pub struct Grant; pub struct Record;
pub struct Decision; pub struct Outcome;      // each: from_json(&str) -> Result<Self>, to_json(&self) -> String
// authorization
pub fn decide(state: &State, policy: &Policy, message: &Message) -> Decision;
pub fn route(host: Host, state: &State, policy: &Policy, message: &Message) -> Outcome;
pub fn visible(state: &State, grant: &Grant, record: &Record, at: u64) -> bool;
pub fn policy_wf(policy: &Policy) -> bool;
// keys: opaque handles; no accessor returns private bytes
pub struct CompositeKey;                       // Arc<SecretBox<..>> inside
impl CompositeKey {
    pub fn generate() -> Self;                 // randomness from getrandom inside the facade
    pub fn public_multikey(&self) -> String;
    pub fn sign(&self, payload_json: &str) -> Result<String, CredenzaError>;
    pub fn export_wrapped(&self, kek: &dyn KeyEncryptionKey) -> Result<Vec<u8>, CredenzaError>;
    pub fn import_wrapped(blob: &[u8], kek: &dyn KeyEncryptionKey) -> Result<Self, CredenzaError>;
}
pub fn verify_composite(public_multikey: &str, payload_json: &str, sig: &str) -> Result<(), CredenzaError>;
pub fn accept_inbound(required: Strength, proofs_json: &str) -> Result<Strength, CredenzaError>;
pub fn seal(recipient_pub: &str, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CredenzaError>;
pub struct XWingKey; // open(&self, aad, ct) -> Result<Vec<u8>, CredenzaError>; same handle rules
// JSON-LD
pub fn expand(doc: &str, pins: &PinManifest, store: &dyn ContextStore, limits: Limits) -> Result<String, CredenzaError>;
pub fn canonicalize(dataset: &str, limits: Limits) -> Result<String, CredenzaError>;
// callbacks implemented by the host
pub trait KeyEncryptionKey: Send + Sync { fn wrap(&self, dek: &[u8]) -> Result<Vec<u8>, HostError>; fn unwrap(&self, blob: &[u8]) -> Result<Vec<u8>, HostError>; }
```

**As built (task 2.x).** Three details differ from the sketch above, none in behaviour the requirements fix: (1) `expand` returns an opaque `Dataset` and `canonicalize` takes it, plus a `CanonHash` (SHA-256 or SHA-384) and `ExpandOptions` (base, expand context, JSON-LD 1.0 mode), so no N-Quads parser crosses the boundary; (2) `cz_jsonld::ContextStore::get` returns `Option<Cow<[u8]>>` so a host callback can return owned bytes; (3) `CredenzaError` also has `InvalidDocument` (cz-jsonld's invalid-JSON-LD error, with the W3C code as detail). The facade adds `accept_composite` (the `accept` corpus kind's composite shape), `jcs`, `XWingKey::{generate, public_key, export_wrapped, import_wrapped}` and `contain` (D5). Randomness: ChaCha20 seeded per operation from `getrandom` 0.4. Node: errors are thrown with `env.throw_error(message, code)` because napi-rs converts only its own status codes; a host callback that throws propagates its own exception unchanged (napi-rs offers no safe way to clear it), where UniFFI hosts get `InternalError`. `credenza-node` restates the workspace lints with `unsafe_code = "deny"`: napi-rs's registration macro emits `allow(unsafe_code)`, which "forbid" rejects. Wrapped blob: `"CZKW"` ‖ version ‖ kind ‖ u16 length ‖ wrapped data-encryption key ‖ nonce ‖ AES-256-GCM-SIV ciphertext, the six-byte header as associated data.

`CredenzaError` is one flat enum whose variants are exactly the core errors (`MalformedSignature`, `SignatureInvalid`, `OpenFailed`, `ProofTooWeak`, `NoVerifiedProof`, `ContextMismatch`, `UnknownContext`, `InputTooLarge`, `CanonicalizationLimit`, `DecodeError`, `KeyUnwrapFailed`, `InternalError`). The key-encryption key wraps a per-key data-encryption key that the core generated; the private key is sealed under that data-encryption key inside the core (AES-256-GCM-SIV via RustCrypto), so host code only ever sees a wrapped data-encryption key and ciphertext.

<option id="opaque-objects" outcome="chosen">

Model types cross as opaque objects (UniFFI `Object`, napi class) wrapping the `cz-model` value, built with `from_json` and read with `to_json` in the exact oracle format. Hosts get typed handles, the corpus is the conformance suite without translation, and no field list is copied a third time.

</option>

<option id="json-strings" outcome="rejected">

Plain JSON strings in and out. Same drift protection, but every host call is stringly typed and a policy can be passed where a message is expected.

</option>

<option id="typed-records" outcome="rejected">

Mirror every model type as a UniFFI record and a napi object. Two more hand-kept copies of the Lean vocabulary, so drift would come back in.

</option>

<option id="hardware-wrap" outcome="chosen">

Key persistence: the core seals the private key under a fresh per-key data-encryption key (AES-256-GCM-SIV) and hands only that data-encryption key to the host's `KeyEncryptionKey.wrap`, which protects it with a non-exportable keystore key (Secure Enclave via ECIES, Android Keystore AES, OS keychain). The platform key never leaves hardware where hardware exists.

</option>

<option id="kek-inward" outcome="rejected">

The host passes a 32-byte key-encryption key into the core. Simpler, but the key-encryption key must then be exportable, which Secure Enclave and StrongBox keys are not.

</option>

<option id="entropy-callback" outcome="rejected">

An `EntropySource` host callback for key generation. `getrandom` already uses the OS generator on iOS, Android, macOS, Linux and Windows; a callback adds surface without adding strength.

</option>

### D2. UniFFI for Swift, Kotlin and Python; napi-rs for Node

- motivated_by:: [[decisions#Language bindings]] {weight: primary}
- motivated_by:: [[constraints#Mobile platforms]]

`credenza-ffi` uses UniFFI proc-macros (`#[uniffi::export]`), with callback interfaces for `KeyEncryptionKey` and `ContextStore`. It produces:
- Swift: an XCFramework with `ios-arm64` and `ios-arm64-simulator` slices plus a macOS arm64 slice for host tests;
- Kotlin: an AAR built with cargo-ndk for `arm64-v8a`, `armeabi-v7a` and `x86_64`;
- Python: abi3-py39 wheels built with maturin, with the UniFFI Python bindings bundled.

`credenza-node` uses `#[napi]` over the same facade, with `ThreadsafeFunction`s for the callbacks and generated `index.d.ts`. Both crates appear in `[workspace.metadata.credenza] generated-unsafe`.

<option id="uniffi-napi" outcome="chosen">

ADR 0021's choice. One UniFFI interface covers three languages; napi-rs is the mature path for Node.

</option>

<option id="pyo3-direct" outcome="rejected">

pyo3 for Python. A third API surface to keep in sync, for no capability we need.

</option>

### D3. Mechanical checks

- motivated_by:: [[decisions#Rust engineering baseline]]
- motivated_by:: [[decisions#TSP only]]

- **API manifest** (`scripts/api-manifest`). UniFFI metadata (`uniffi-bindgen` `--metadata` JSON) and napi-rs type definitions (`index.d.ts` parsed with the TypeScript compiler API) are normalized to `{functions, objects, records, enums, errors}`, with names converted to snake_case. The two manifests must be equal.
- **Secret surface** (`scripts/secret-surface`). Over the normalized manifest, fail on any bytes-typed field, parameter or return whose name matches `secret|private|seed|shared` (case-insensitive), except the allowlisted `export_wrapped`/`import_wrapped` blob parameters and the `KeyEncryptionKey.wrap`/`unwrap` data-encryption-key parameters.
- **Binding dependencies.** `cargo metadata` must show `credenza-ffi` and `credenza-node` depending only on `credenza`, `uniffi` or `napi*`, and `serde_json`.
- **Generated unsafe.** The pin check (from `m0-toolchain`) greps the hand-written sources of `generated-unsafe` crates for the `unsafe` token.
- **No transport.** The dependency-feature check covers `credenza`, `credenza-ffi` and `credenza-node`, with a deny list of HTTP, gRPC and socket crates (`reqwest`, `hyper`, `ureq`, `tonic`, `axum`, `tokio/net`, `async-std/net`, `socket2`).
- **Regeneration** (`scripts/regen-check`). Regenerate Swift, Kotlin, Python and TypeScript bindings with the pinned tools; `git diff --exit-code bindings/`.

<option id="mechanical-checks" outcome="chosen">

Scripts in CI, each with a seeded failing fixture.

</option>

<option id="review-only" outcome="rejected">

Rely on code review: none of these properties survives review at scale.

</option>

### D4. Conformance: the corpus through every binding

- motivated_by:: [[decisions#Lean-guided specification]] {note: "bindings refine the core"}

Each language has a conformance runner:
- `bindings/swift/Tests/ConformanceTests.swift` (XCTest on macOS);
- `bindings/kotlin/src/test/.../ConformanceTest.kt` (JUnit on the JVM, loading the host `.dylib`/`.so`);
- `bindings/python/tests/test_conformance.py` (pytest);
- `bindings/node/test/conformance.test.mjs` (node:test).

Each runner reads `lean/oracle/cases/*.jsonl` and `cases/regressions/`, plus the pinned-jsonld conformance corpus. It builds the opaque model objects with `from_json`, calls the facade function for the case kind, canonicalizes the result with JCS (each runner uses the facade's own `jcs` export, so canonicalization is not reimplemented), and compares it with the Rust core's expected result. The Rust core's expected results are produced once per CI run by `cargo run -p cz-oracle --bin expected` into `target/conformance/expected.jsonl`. Each runner prints `ran=<n> mismatches=<m>`.

Smoke tests on device targets run one case:
- the iOS simulator through `xcodebuild test`;
- an Android `x86_64` emulator through `connectedAndroidTest` (nightly);
- the wheels in clean virtual environments on macOS arm64 and Linux x86_64/aarch64;
- the Node prebuilds on macOS arm64 and Linux x86_64.

<option id="corpus-everywhere" outcome="chosen">

Reuse the oracle corpus. A binding is correct exactly when it agrees with the core on the cases that already show the core agrees with the Lean model.

</option>

<option id="per-language-unit-tests" outcome="rejected">

Hand-written per-language tests: four copies of the scenarios, with no link to the proofs.

</option>

### D5. Panics and errors

UniFFI catches panics at the scaffolding boundary; napi-rs needs `catch_unwind`, which is provided by the generated code (`#[napi(catch_unwind)]`). Both map a panic to `InternalError` with a fixed message, and the panic hook in the facade suppresses payload printing in release builds. A test-only facade function `__panic_for_test`, compiled only with feature `test-panic`, triggers a panic.

## Risks / Trade-offs

- **Generator churn** (UniFFI pre-1.0, napi-rs majors). → Exact pins, the regeneration check, and the API-manifest diff.
- **JSON boundary cost.** → Acceptable for M0 sizes; M1 can add typed fast paths behind the same manifest if profiling demands it.
- **Mobile CI cost and flakiness** (emulators). → Android emulator smoke is nightly; per-commit CI runs the JVM host tests and builds the AAR.
- **Key-encryption key callbacks fail on the host** (keystore locked). → They surface as `HostError` → `KeyUnwrapFailed`, never a panic.

## Migration Plan

Greenfield; no migration. Rollback means reverting the change.

## Open Questions

- Whether to expose `Strength` and `Host` as UniFFI enums or as strings. Enums are chosen; the manifest check keeps Node equal.
- Minimum iOS (16) and Android (API 26) levels; to be confirmed with the first app consumer.
