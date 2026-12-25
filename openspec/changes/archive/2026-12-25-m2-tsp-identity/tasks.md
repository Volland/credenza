## 1. Prerequisites and pins

- [x] 1.1 Confirm `m1-storage-ingest`, `m1-protocols-grants-policy` and `m1-records-api` are archived.
  - **Spec:** proposal "M2 sequence".
  - **Proof:** n/a (ordinary).
  - **Verify:** `ls -d openspec/changes/archive/*-m1-*` → three directories.
- [x] 1.2 PREREQUISITE P10, owner OpenWallet Foundation TSP maintainers, outside this repository: pin `tsp_sdk =0.16.0` with the `pq` feature, and record in `crates/cz-tsp/PINS` the TSP specification revision it implements.
  - **Spec:** design "Pins"; proposal P10.
  - **Proof:** n/a (ordinary).
  - **Verify:** `grep -c 'tsp_sdk = { version = "=0.16.0"' Cargo.toml` → 1; `crates/cz-tsp/PINS` names a revision.
- [x] 1.3 Choose and pin the HTTP client for `cz-resolve` and the HTTP/2 client for `cz-push`; `cargo deny check` passes.
  - **Spec:** design D14, D16.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo deny --locked check` → ok.
- [x] 1.4 Extend the dependency-feature deny list: HTTP, gRPC and socket crates are allowed only in `cz-tsp`, `cz-resolve` and `cz-push`, and `cz-push` only as a dependency of `credenza-relay`. Keep the seeded `axum`-in-`cz-store` fixture failing.
  - **Spec:** [[openspec:tsp-messaging#TSP is the only party-to-party protocol]]; design D14, D16.
  - **Proof:** n/a (ordinary).
  - **Verify:** `scripts/ci.sh --deps` → passes; the seeded fixture → fails as expected.

## 2. Identity resolution (`cz-identity`, `cz-resolve`)

- [x] 2.1 Enforce per-role DID methods, with `UnsupportedDidMethod` otherwise.
  - **Spec:** [[openspec:identity-resolution#DID methods follow the role]]; design D1.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-identity -p cz-resolve roles` → ok.
- [x] 2.2 Add `cz-resolve`: `Fetch` (GET only, TLS validated, no cookies or credentials, size and time bounds), `ResolutionFailed { reason: "insecure-transport" }` for `http://`.
  - **Spec:** [[openspec:identity-resolution#Resolution is the only HTTPS exchange]]; design D2.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-identity -p cz-resolve fetch_surface` → ok.
- [x] 2.3 Add `key_at` at node time of receipt for messages and bundles, with `KeyNotValidAtTime`, storing the result as a layer.
  - **Spec:** [[openspec:identity-resolution#Messages verify against the key valid at receipt]]; design D3.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-identity -p cz-resolve receipt_clock` → ok.
- [x] 2.4 Verify grant and credential proofs at `created` (no later than receipt), with `issuerKeyValidAt`, `issuer-key-rotated` and `ProofCreatedInFuture`; `cz-grants` uses this clock.
  - **Spec:** [[openspec:identity-resolution#Credential proofs verify against the key valid at creation]]; design D3.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-identity -p cz-resolve created_clock` → ok.
- [x] 2.5 Require hybrid verification methods, with `NoHybridKeys` otherwise; suites and codes pinned earlier stay verifiable.
  - **Spec:** [[openspec:identity-resolution#Verification methods are hybrid]]; design D1.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-identity -p cz-resolve hybrid_methods` → ok.
- [x] 2.6 Publish `CredenzaTSPRoute` on onboarding and refuse with `route-not-current` once a later version drops the relay.
  - **Spec:** [[openspec:identity-resolution#Routes are published in the owner document]]; design D7.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-identity -p cz-resolve routes_published` → ok.
- [x] 2.7 Add a resolution cache with TTL and a stale limit in node time.
  - **Spec:** [[openspec:identity-resolution#Resolution results expire by node time]]; design D4.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-identity -p cz-resolve cache` → ok.
- [x] 2.8 Make every `IdentityError` typed, with size and timeout bounds, and add the fuzz target `webvh_log`.
  - **Spec:** [[openspec:identity-resolution#Resolution failures are typed and bounded]]; design D2.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-identity -p cz-resolve failures` → ok.
- [x] 2.9 Create `did:peer:2` pairwise identifiers in the TSP handshake.
  - **Spec:** [[openspec:identity-resolution#Pairwise identifiers come from the handshake]]; design D1.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-identity -p cz-resolve peer_dids` → ok.

## 3. TSP messaging (`cz-tsp`, `cz-model::wire`, `cz-push`)

- [x] 3.1 Create the crate `cz-tsp` over the pinned SDK, with the `Transport` byte-carrier trait and native carriers wrapping `tcp`, `tls`, `quic` and `http(s)`.
  - **Spec:** [[openspec:tsp-messaging#TSP is the only party-to-party protocol]]; design D13.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-tsp -p cz-model -p cz-push carrier` → ok.
- [x] 3.2 Add a socket-enumeration test of `credenza-relay`: only TSP endpoints, resolution and push connections.
  - **Spec:** [[openspec:tsp-messaging#Only two exceptions use other transports]]; design D14.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-tsp -p cz-model -p cz-push exceptions` → ok.
- [x] 3.3 Create the crate `cz-push` (`send(device, wake)`), with 16-byte single-use tokens and the exact APNs JSON against a mock provider.
  - **Spec:** [[openspec:tsp-messaging#Push wake tokens carry no content]]; design D16.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-tsp -p cz-model -p cz-push push` → ok.
- [x] 3.4 Add `cz-model::wire` `Payload` and `MessageBody` (`deny_unknown_fields`), decoded strictly and compared as JCS; refuse with `payload-malformed` and `malformed-message`.
  - **Spec:** [[openspec:tsp-messaging#Payload is a canonical Credenza message]]; design D8.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-tsp -p cz-model -p cz-push payload` → ok.
- [x] 3.5 Add the detached composite author signature over `credenza/message/v1\0 ‖ JCS(message)`.
  - **Spec:** [[openspec:tsp-messaging#Messages carry a detached composite author signature]]; design D8.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-tsp -p cz-model -p cz-push author_signature` → ok.
- [x] 3.6 Reference data by CID and refuse with `data-cid-mismatch`.
  - **Spec:** [[openspec:tsp-messaging#Payload data is referenced by CID]]; design D10.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-tsp -p cz-model -p cz-push data_cid` → ok.
- [x] 3.7 Add `Chunker` and `Assembler`, keyed by sender and CID, with the relay's assembly window (default 10 min, 1–60).
  - **Spec:** [[openspec:tsp-messaging#Large data travels in CID-addressed chunks]]; design D10, D17.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-tsp -p cz-model -p cz-push chunks` → ok.
- [x] 3.8 Add `seal_for(custody, …)` with an ML-DSA-65 envelope signature, refusing `signature-suite` and `seal-suite`.
  - **Spec:** [[openspec:tsp-messaging#Sealing follows custody]]; design D9, D11.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-tsp -p cz-model -p cz-push sealing` → ok.
- [x] 3.9 Derive `sealedTo` from the envelope only, and feed it to `decide`.
  - **Spec:** [[openspec:tsp-messaging#sealedTo comes from the envelope]]; design D9.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-tsp -p cz-model -p cz-push sealed_to` → ok.
- [x] 3.10 Add nested mode: the relay opens only the outer layer and keeps an envelope-only receipt.
  - **Spec:** [[openspec:tsp-messaging#Owner-custody messages travel nested through the relay]]; design D9.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-tsp -p cz-model -p cz-push nested` → ok.
- [x] 3.11 Add routed mode through the `CredenzaTSPRoute` intermediaries, refusing `route-mismatch`.
  - **Spec:** [[openspec:tsp-messaging#Routes come from the owner's DID document]]; design D7.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-tsp -p cz-model -p cz-push routed` → ok.
- [x] 3.12 Write the wasm32 carrier glue: streaming `fetch` with `Last-Event-ID` from the persisted cursor; the relay ignores cursors in the URL.
  - **Spec:** [[openspec:tsp-messaging#Browser carriers resume from a stored cursor]]; design D15.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-tsp -p cz-model -p cz-push browser_resume` → ok.
- [x] 3.13 Bound envelopes (`envelope-too-large` before decryption, `envelope-malformed`) and add the fuzz target `fuzz_envelope`.
  - **Spec:** [[openspec:tsp-messaging#Envelopes are bounded]]; design D11.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-tsp -p cz-model -p cz-push bounds` → ok.
- [x] 3.14 Make replays idempotent by message hash: no write on replay.
  - **Spec:** [[openspec:tsp-messaging#Replays are idempotent]]; design D12.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-tsp -p cz-model -p cz-push replay` → ok.
- [x] 3.15 Pass only `EnvelopeView` to stage-1 policy, by type.
  - **Spec:** [[openspec:tsp-messaging#Stage-one policy sees only envelope fields]]; design D9.
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p cz-tsp -p cz-model -p cz-push envelope_view` → ok.

## 4. Integration and differential

- [x] 4.1 Integration tests on two in-process cores and a relay fixture: direct, nested and routed delivery, a stale route, chunk assembly, timeout and mixing, and replay before and after revocation.
  - **Spec:** design "Evidence".
  - **Proof:** n/a (ordinary).
  - **Verify:** `cargo test --locked -p credenza --test tsp_e2e` → ok.
  - **As built:** `crates/credenza/tests/tsp_e2e.rs`, 10 tests through the facade (owner core `Store.receive`, senders sealing with `seal_to_owner` over an in-memory DID host) and a relay fixture over `cz_tsp::receive::Node` and `cz_tsp::admit::Admission`; it also covers onboarding and "A local app is an agent VID" (notes N9).
- [x] 4.2 Differential: run corpus messages through `cz-tsp` decode and then `decide`/`route`, and compare with the Lean model through `cz-oracle`.
  - **Spec:** [[openspec:differential-oracle#Generated coverage]].
  - **Proof:** agreement with the proven M0 `decide` and `route`.
  - **Verify:** `cargo test --locked -p cz-oracle --test tsp` → every case agrees.
  - **As built:** `corpus_through_tsp_agrees_lean_oracle` seals each of the 74 `decide`/`route` cases of `authorization-model.jsonl` by its `sealedTo`, signs it (by another key when `authorSigOk` is false), receives it at a relay `Node` (and `open_held` for owner custody), rebuilds the model message from the envelope, the author-signature check and the decoded payload, asserts it is unchanged, and runs it through `cz-authz` and Lean: 74 cases, 0 failures. It runs in CI's `cargo test -p cz-oracle` step.
- [x] 4.3 wasm32: `cz-tsp` builds for `wasm32-unknown-unknown` without the SDK's `async` feature; a direct and a nested round trip and the resume test pass under `wasm-bindgen-test` over an in-memory carrier.
  - **Spec:** design D13, D15.
  - **Proof:** n/a (ordinary).
  - **Verify:** `scripts/ci.sh --wasm` → ok.
  - **As built:** `crates/cz-tsp/tests/wasm.rs` (wasm32 only): `direct_round_trip` and `nested_round_trip` over `MemoryCarrier` through a relay `Node` (and `open_held`), and `resume_from_persisted_cursor` over `BrowserCarrier` and `Mailbox`. `scripts/ci.sh --wasm` (new; the same `wasm_tsp_gate` runs in the full run) builds `cz-tsp` for wasm32 and runs them under `wasm-bindgen-test-runner`: 3 passed. The native-only dev-dependencies (rcgen, rustls, the native store, cz-push) moved to a non-wasm target table.

## 5. API and bindings

- [x] 5.1 Expose send, receive, resolve and onboarding (route publication) through the `credenza` facade; regenerate the bindings and the API manifest.
  - **Spec:** [[openspec:language-bindings#Same API in every language]].
  - **Proof:** n/a (ordinary).
  - **Verify:** `scripts/ci.sh --bindings` → `ci: all gates passed`.
  - **As built:** `TspParty`, `OwnerDid`, `Resolver`, `seal_to_owner`, `chunk_data`, `Store.receive` and `Store.expire_uploads` in `crates/credenza/src/tsp.rs`, wrapped in `credenza-ffi` and `credenza-node` with a host `DidFetch` lent per call; new codes `Unresolvable`, `NoRoute`, `NotPostQuantum`; `tsp_sdk` vendored without `chrono/clock` (notes N9).

## 6. Annotations

- [x] 6.1 Annotate the code implementing each `identity-resolution` requirement with `@tg: implements:: [[openspec:identity-resolution#<Requirement>]]`, and each scenario's test with `@tg: verifies:: [[openspec:identity-resolution#<Requirement>#<Scenario>]]`.
  - **Spec:** the 9 carved `identity-resolution` requirements.
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg trace identity-resolution --gaps` → no gap for this change's 9 requirements.
- [x] 6.2 Annotate the code implementing each `tsp-messaging` requirement with `@tg: implements:: [[openspec:tsp-messaging#<Requirement>]]`, and each scenario's test with `@tg: verifies:: [[openspec:tsp-messaging#<Requirement>#<Scenario>]]`.
  - **Spec:** the 15 carved `tsp-messaging` requirements.
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg trace tsp-messaging --gaps` → no gap for this change's 15 requirements.

## 7. Docs and typed graph

- [x] 7.1 Record D1–D20 as `type: Decision` sections in a new `tg.md/decisions-tsp.md`. Set `tg.md/decisions-transport.md` to accepted, and add the `identity-resolution` and `tsp-messaging` sections to `tg.md/architecture.md`.
  - **Spec:** design "Decisions", D20.
  - **Proof:** n/a (ordinary).
  - **Verify:** `tg check` → all checks passed; `tg ontology check` → agree.
- [x] 7.2 Accept adr:0022 (ML-DSA-65 envelope signature) with the decision-maker, or record why it stays proposed.
  - **Spec:** proposal "Impact".
  - **Proof:** n/a (ordinary).
  - **Verify:** `grep -c '^status: accepted' docs/adr/0022-*.md` → 1, or a note in this task.

## 8. Final gate

- [x] 8.1 `openspec validate m2-tsp-identity --strict` and `scripts/carve-check m2-tsp-identity` pass.
  - **Spec:** product-spec task 3.4.
  - **Proof:** n/a (ordinary).
  - **Verify:** both exit 0, with `0 problem(s)`.
- [x] 8.2 `scripts/ci.sh` is green on macOS arm64 and Linux x86_64, including the deps, wasm and bindings gates and `policy-check --change m2-tsp-identity --strict`, and the GitHub `ci` run on the final commit succeeds.
  - **Spec:** [[openspec:build-toolchain#Single CI entry point]].
  - **Proof:** n/a (ordinary).
  - **Verify:** local `ci: all gates passed`; GitHub `ci` → `success`.
