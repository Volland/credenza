# language-bindings Specification

## Purpose

Defines how Credenza's core is exposed to Swift (iOS), Kotlin (Android), Python and Node (adr:0021): one API for every host language, results identical to the Rust core, typed errors, no secret key bytes crossing the boundary, no transport other than TSP (adr:0020), and reproducible builds on every target platform.

## Requirements

### Requirement: Same API in every language
The `credenza-ffi` UniFFI interface and the `credenza-node` napi-rs interface SHALL each produce an API manifest listing every exported function, object, record, enum and error with its fields and variants, and the manifests SHALL be equal after applying each language's naming convention.

#### Scenario: Function missing in Node
- **WHEN** a function is exported through UniFFI and not through napi-rs
- **THEN** the API-manifest check fails and names the function and the language

#### Scenario: Field renamed in one binding
- **WHEN** a record field is named `sealed_to` in the UniFFI manifest and `sealedBy` in the Node manifest
- **THEN** the API-manifest check fails and names the record and field

### Requirement: Bindings return what the core returns
For every case of the differential-oracle corpus (kinds `decide`, `route`, `visible`, `accept`) and every document of the pinned-jsonld conformance corpus, the Swift, Kotlin, Python and Node bindings SHALL return results whose JCS canonical form equals the Rust core's result for the same case.

#### Scenario: Corpus through Python
- **WHEN** the Python conformance suite builds opaque `State`, `Policy` and `Message` objects from each corpus case with `from_json`, calls `decide` and serializes the result with `to_json`
- **THEN** every result is JCS-equal to the Rust core's result for that case

#### Scenario: Corpus through every binding
- **WHEN** the conformance suites of Swift (macOS host), Kotlin (JVM host), Python and Node run the corpus
- **THEN** each reports zero mismatches and the number of cases it ran equals the corpus size

### Requirement: Errors are typed and panics do not cross
Every error enum of the facade SHALL map to a typed host error carrying a stable code string equal to the Rust variant name, and no Rust panic SHALL cross the boundary: a panic SHALL surface as the host error `InternalError` with no payload contents.

#### Scenario: Malformed signature in Swift
- **WHEN** Swift calls `verifyComposite` with a truncated signature
- **THEN** it throws `CredenzaError.malformedSignature` whose code is `MalformedSignature`

#### Scenario: Injected panic
- **WHEN** a test-only facade function that panics is called from Node
- **THEN** the call rejects with an error whose code is `InternalError` and whose message contains no panic payload

### Requirement: Secret key bytes never cross the boundary
No exported function, record or object SHALL take or return private key bytes or shared secrets; private keys SHALL be opaque handles. Persisting a key SHALL export only a blob the core encrypted under a fresh per-key data-encryption key, and that data-encryption key SHALL cross the boundary only into the host's `KeyEncryptionKey.wrap` and out of its `unwrap`, which protect it with a non-exportable platform keystore key.

#### Scenario: Manifest scan
- **WHEN** the API manifest contains a function returning, or a record holding, a field typed as bytes whose name contains `secret`, `private`, `seed` or `shared`
- **THEN** the secret-surface check fails and names the item

#### Scenario: Wrapped key round trip
- **WHEN** a host generates a composite key, exports it wrapped through its keystore callback, drops the handle, imports the blob through the same keystore and signs a payload
- **THEN** the signature verifies under the original composite public key, and importing through a keystore holding a different platform key fails with `KeyUnwrapFailed`

### Requirement: Binding crates are thin and unsafe only by generation
`credenza-ffi` and `credenza-node` SHALL depend only on the `credenza` facade, the pinned binding generator crates and `serde_json`, SHALL contain no decision, cryptographic or canonicalization logic of their own, and SHALL contain no hand-written `unsafe`; they are the only crates listed as `generated-unsafe`.

#### Scenario: Logic dependency in a binding crate
- **WHEN** `credenza-node` adds a direct dependency on `cz-authz`
- **THEN** the binding-dependency check fails and names the dependency

#### Scenario: Hand-written unsafe
- **WHEN** `credenza-ffi` source contains an `unsafe` block written by hand
- **THEN** the pin check fails and names the file and line

### Requirement: No transport in bindings
The facade and the binding crates SHALL expose no network operation and SHALL depend on no HTTP, gRPC or socket client or server crate; party-to-party communication is added later only as TSP operations of the facade.

#### Scenario: HTTP client slips in
- **WHEN** a dependency of `credenza-ffi` enables an HTTP client or server feature
- **THEN** the dependency-feature check fails and names the crate and feature

### Requirement: Every target platform builds and passes a smoke test
CI SHALL build an XCFramework for `aarch64-apple-ios` and `aarch64-apple-ios-sim`, an Android AAR for `aarch64-linux-android`, `armv7-linux-androideabi` and `x86_64-linux-android`, abi3 Python wheels for macOS arm64 and manylinux x86_64 and aarch64, and Node prebuilds for macOS arm64 and Linux x86_64, and SHALL run one corpus case through each artifact on a host or emulator that loads it.

#### Scenario: Android emulator smoke test
- **WHEN** the nightly job installs the AAR in an `x86_64` Android emulator test app and runs the smoke case
- **THEN** the case result equals the Rust core's

#### Scenario: Wheel on Linux aarch64
- **WHEN** the manylinux aarch64 wheel is installed in a clean virtual environment and the smoke case runs
- **THEN** the case result equals the Rust core's

### Requirement: Generated bindings are reproducible
UniFFI and napi-rs SHALL be pinned to exact versions, and regenerating the Swift, Kotlin, Python and TypeScript bindings from a clean checkout SHALL produce no difference from the committed generated sources.

#### Scenario: Stale generated sources
- **WHEN** an exported function changes and the committed Kotlin bindings are not regenerated
- **THEN** the regeneration check fails and names the changed file
