Every task carries three lines. **Spec** names the requirement or scenario it realizes and the exact behaviour. **Proof** names the Lean theorem (critical path) or the evidence artifact (ordinary). **Verify** gives the command whose result decides "done". All party-to-party communication is TSP (adr:0020); the X-Wing seal is the application-level seal for TSP payloads and change sets, and no task introduces an HTTP API.

## 1. Prerequisites outside this repository

- [x] 1.1 PREREQUISITE, owner spike S2 here / OpenWallet Foundation upstream, outside this repository: pin the `tsp_sdk` version (or a fork by commit, with the upstream PR link) chosen by spike S2; record it in the proposal's table.
  - **Spec:** Proposal prerequisite P3. `Cargo.toml` names `tsp_sdk` as `=x.y.z` or `git = …, rev = "<40-hex>"`; the proposal row records the same version or commit and, for a fork, the upstream PR URL.
  - **Proof:** n/a (prerequisite) — evidence: the pinned line in `Cargo.toml` and `Cargo.lock`, plus the proposal row.
  - **Verify:** `cargo metadata --locked --format-version 1 | jq -r '.packages[] | select(.name=="tsp_sdk") | .version, .source'` → one exact version or git source with `rev`; `scripts/pin-check` → exit 0.
- [x] 1.2 PREREQUISITE, owner W3C CCG / multiformats / IRTF CFRG, outside this repository: pin the W3C quantum-safe cryptosuite draft (URL and date), the X-Wing draft revision and the multicodec key and signature codes in design.md (S3 input).
  - **Spec:** Proposal prerequisite P5; design D2 "Pinned code table" and D3. Each entry has a name, value or revision, and source (URL + date, or multicodec table commit).
  - **Proof:** n/a (prerequisite) — evidence: the filled table in design.md.
  - **Verify:** `grep -A12 '### Pinned code table' openspec/changes/m0-hybrid-crypto/design.md | grep -c '0x'` → ≥ 2 (ML-DSA-65 key, Ed25519 key; RFC 10073 signatures carry no codes, D2 revised 2026-12-20); `grep -E 'draft-connolly-cfrg-xwing-kem-[0-9]{2}' openspec/changes/m0-hybrid-crypto/design.md` → at least one match.
- [x] 1.3 Confirm `m0-toolchain` and `m0-authz-model` (oracle, kind registry) are archived.
  - **Spec:** M0 sequence in the proposal: this change depends on the workspace, `policy-check` and the oracle kind registry.
  - **Proof:** n/a — evidence: archived change folders.
  - **Verify:** `ls openspec/changes/archive | grep -E 'm0-toolchain|m0-authz-model' | wc -l` → 2; `test -f lean/oracle/kinds.toml` → exit 0.

## 2. Spike S3 first (it pins the codes the encoding needs)

- [x] 2.1 S3: produce and verify a `[eddsa-rdfc-2022, <ML-DSA suite>]` proof set on a sample `CredenzaGrant`; append results under "Spike results".
  - **Spec:** Design D5 S3 exit criterion 1. Input: `spikes/s3/fixtures/credenza-grant.json` (a `CredenzaGrant` VC). Output: the same VC with a two-proof `proof` array, both verifiable with the pinned draft's suite id.
  - **Proof:** n/a (spike) — evidence: `spikes/s3/` program and its log, summarized under "Spike results" with the suite id and draft date.
  - **Verify:** `cargo run -p s3-spike -- prove-verify spikes/s3/fixtures/credenza-grant.json` → prints `eddsa-rdfc-2022: verified` and `<mldsa suite>: verified`, exit 0.
- [x] 2.2 S3: resolve a `did:webvh` log with a composite update key, or record the method extension needed; amend adr:0011 if the decision changes.
  - **Spec:** Design D5 S3 exit criterion 2; `[[constraints#did:webvh]]`. Input: a generated `did.jsonl` whose `updateKeys` holds a composite multikey. Output: resolved DID document, or a written gap list.
  - **Proof:** n/a (spike) — evidence: resolver log under "Spike results"; if amended, a new ADR with `amends:: adr:0011`.
  - **Verify:** `cargo run -p s3-spike -- resolve-webvh spikes/s3/fixtures/did.jsonl` → exit 0 with the DID document, OR `grep -l 'amends' docs/adr/00*-*.md | xargs grep -l 'adr:0011'` → one ADR file.
- [x] 2.3 S3: fill the "Pinned code table" in design.md; record the IETF composite draft's status and re-confirm D2's choice.
  - **Spec:** `[[openspec:hybrid-signatures#Frozen vectors use pinned codes]]`; design D2 options `own-framing` / `ietf-composite`.
  - **Proof:** n/a — evidence: the table and a dated note on the IETF draft revision in "Spike results".
  - **Verify:** same `grep` as 1.2 → ≥ 2 codes, none in `0x300000–0x3fffff`: `grep -oE '0x3[0-9a-f]{5}' …/design.md | wc -l` → 0.

## 3. Lean acceptance model (hybrid-signatures) — Lean first

- [x] 3.1 `Credenza/Crypto/Accept.lean`: `CompositeCheck`, `acceptComposite`, `PqClass`, `Check`, `Proof`, `Strength` (strict order), `Failure`, `strength`, `acceptInbound`; `#guard`s for each non-proof scenario of the acceptance requirements.
  - **Spec:** Design D1 exactly; `[[openspec:hybrid-signatures#Both halves must verify]]`, `…#Failing proofs reject the set`, `…#Proof strength of inbound proofs`. `#guard`s cover the scenarios Corrupted classical half, Corrupted post-quantum half, Broken post-quantum proof next to a valid classical one, Unsupported suite ignored, Only unsupported proofs, Classical credential under a hybrid requirement, Post-quantum only under a hybrid requirement.
  - **Proof:** executable definitions in the verified module `Credenza.Crypto.Accept` (listed in `lean/policy/verified-modules.txt`); `#guard`s evaluated at build time.
  - **Verify:** `cd lean && lake build Credenza.Crypto.Accept` → success; `lake exe policy-check` → no verified-module violation for `Credenza.Crypto.Accept`.
- [x] 3.2 Prove `composite_needs_both`; index under "Both halves must verify".
  - **Spec:** `[[openspec:hybrid-signatures#Both halves must verify#Machine-checked composite acceptance]]`: `acceptComposite c = true → c.ed25519 = true ∧ c.mlDsa65 = true`.
  - **Proof:** `composite_needs_both` in `lean/CredenzaProofs/Crypto/Accept.lean`; index key `"hybrid-signatures#Both halves must verify"` in `lean/policy/theorem-index.toml`.
  - **Verify:** `cd lean && lake build CredenzaProofs` → success; `lake exe policy-check --change m0-hybrid-crypto` → requirement listed as proven, axioms ⊆ {propext, Classical.choice, Quot.sound}.
- [x] 3.3 Prove `failed_rejects`, `unsupported_ignored`, `none_verified_rejects`; index under "Failing proofs reject the set".
  - **Spec:** `[[openspec:hybrid-signatures#Failing proofs reject the set#Machine-checked failing proofs]]`, statements as in design D1.
  - **Proof:** the three theorems in `lean/CredenzaProofs/Crypto/Accept.lean`; index key `"hybrid-signatures#Failing proofs reject the set"`.
  - **Verify:** `cd lean && lake build CredenzaProofs && lake exe policy-check --change m0-hybrid-crypto` → requirement proven, no axiom or `index-mentions-model` violation.
- [x] 3.4 Prove `strength_monotone`, `accept_respects_order`; index under "Proof strength of inbound proofs".
  - **Spec:** `[[openspec:hybrid-signatures#Proof strength of inbound proofs#Machine-checked strength order]]`, statements as in design D1.
  - **Proof:** both theorems in `lean/CredenzaProofs/Crypto/Accept.lean`; index key `"hybrid-signatures#Proof strength of inbound proofs"`.
  - **Verify:** `cd lean && lake build CredenzaProofs && lake exe policy-check --change m0-hybrid-crypto` → requirement proven.
- [x] 3.5 Run `lake exe policy-check --change m0-hybrid-crypto --strict`; no pending entry remains.
  - **Spec:** `[[openspec:proof-policy#Theorem index for proven requirements#Pending change]]` applied to this change.
  - **Proof:** the theorem index entries of 3.2–3.4.
  - **Verify:** `cd lean && lake exe policy-check --change m0-hybrid-crypto --strict` → exit 0, `pending: 0`.

## 4. Oracle `accept` kind

- [x] 4.1 Register `accept` in `lean/oracle/kinds.toml` with buckets (composite half combinations; `hybrid`, `postQuantum`, `classical`, `ProofTooWeak`, `SignatureInvalid`, `NoVerifiedProof`); extend `schema.json`.
  - **Spec:** `[[openspec:hybrid-signatures#Acceptance cases in the oracle]]`; `[[openspec:differential-oracle#Shared case format]]`. Case: `{"id","kind":"accept","composite":{"ed25519":bool,"mlDsa65":bool}}` or `{"id","kind":"accept","required":Strength,"proofs":[{"suite","cls","check"}]}`; buckets: 4 half combinations + the 6 outcomes.
  - **Proof:** n/a (ordinary) — evidence: `kinds.toml` entry and schema validation of the corpus.
  - **Verify:** `cargo test -p cz-oracle kinds_registry` → `accept` listed with 10 buckets; `check-jsonschema --schemafile lean/oracle/schema.json lean/oracle/cases/hybrid-signatures.jsonl` → ok.
- [x] 4.2 Extend `tools/Oracle/Json.lean` and the `cz-oracle` exe for `accept`.
  - **Spec:** `[[openspec:differential-oracle#Lean runner]]` for kind `accept`; results `{"id","result":true|false}` or `{"id","result":{"ok":Strength}|{"error":Failure}}`, computed only by `acceptComposite` / `acceptInbound`.
  - **Proof:** runtime import closure of `cz-oracle` stays within verified modules plus `tools/Oracle` (policy rule from m0-toolchain).
  - **Verify:** `cd lean && lake build cz-oracle && lake exe cz-oracle < oracle/cases/hybrid-signatures.jsonl | wc -l` → equals `wc -l` of the input; `lake exe policy-check` → no import-closure violation.
- [x] 4.3 Corpus `lean/oracle/cases/hybrid-signatures.jsonl`: one case per acceptance scenario, named after it.
  - **Spec:** `[[openspec:differential-oracle#Scenario corpus]]` for every scenario of the three acceptance requirements and "Acceptance cases in the oracle".
  - **Proof:** n/a — evidence: the corpus file; scenario-coverage check.
  - **Verify:** `cargo test -p cz-oracle scenario_coverage` → no missing scenario for `hybrid-signatures`.

## 5. Rust (cz-crypto)

- [x] 5.1 Pin RustCrypto `ml-dsa`, `ml-kem`, `sha2`, `sha3`, `hkdf`, `chacha20poly1305`, `ed25519-dalek` 3.0 (amended from 2.2, see proposal), `x25519-dalek`, `zeroize`, `subtle`, `secrecy`, `serde_json_canonicalizer` exactly (`=x.y.z`); extend the `deny.toml` license allowlist only with review.
  - **Spec:** `[[openspec:build-toolchain#Supply-chain gate]]`; design "Dependencies" of the proposal. Every listed crate appears as `"=x.y.z"`.
  - **Proof:** n/a (ordinary) — evidence: `Cargo.toml`, `Cargo.lock`, `cargo deny` report.
  - **Verify:** `grep -E '^(ml-dsa|ml-kem|sha2|sha3|hkdf|chacha20poly1305|ed25519-dalek|x25519-dalek|zeroize|subtle|secrecy|serde_json_canonicalizer) *= *(\{ *version *= *)?"=' Cargo.toml | wc -l` → 12; `cargo deny check` → ok.
- [x] 5.2 `cz-crypto::accept`: `CompositeCheck`, `accept_composite`, `strength`, `accept_inbound` mirroring D1 with identical JSON.
  - **Spec:** `[[openspec:hybrid-signatures#Both halves must verify]]`, `…#Failing proofs reject the set`, `…#Proof strength of inbound proofs`. `accept_inbound(req: Strength, ps: &[Proof]) -> Result<Strength, Failure>` with `Failure::{SignatureInvalid, NoVerifiedProof, ProofTooWeak}`; serde names equal Lean field and constructor names.
  - **Proof:** refines `acceptComposite` / `acceptInbound`; agreement checked in 5.3.
  - **Verify:** `cargo test -p cz-crypto accept::` → scenario unit tests pass; `cargo test -p cz-model json_roundtrip_accept` → corpus round-trips byte-identically under JCS.
- [x] 5.3 Proptest strategies for `accept` cases (half combinations; random proof sets) and a differential test against the Lean exe.
  - **Spec:** `[[openspec:hybrid-signatures#Both halves must verify#Differential composite acceptance]]`, `…#Failing proofs reject the set#Differential failing proofs`, `…#Proof strength of inbound proofs#Differential strength classification`, `…#Acceptance cases in the oracle#Missing acceptance bucket`.
  - **Proof:** differential refinement of the theorems of 3.2–3.4; every `accept` bucket non-empty.
  - **Verify:** `ORACLE_CASES=100000 cargo test -p cz-oracle --release differential_accept` → 0 disagreements, coverage report shows all 10 `accept` buckets > 0.
- [x] 5.4 JCS via pinned crate; RFC 8785 vectors; `NonCanonicalNumber`; cross-check against tiramemsu signed-bundle canonical output on a shared corpus.
  - **Spec:** `[[openspec:hybrid-signatures#Known-answer vectors]]` (RFC 8785); `[[constraints#JSON canonicalization]]`; numbers outside IEEE-754 double → `NonCanonicalNumber`.
  - **Proof:** n/a (ordinary) — evidence: `crates/cz-crypto/tests/vectors/rfc8785/*.json` (RFC 8785 Appendix vectors) and `tests/jcs_tiramemsu_corpus.rs`.
  - **Verify:** `cargo test -p cz-crypto jcs_` → all RFC 8785 vectors and the shared-corpus comparison pass.
- [x] 5.5 Composite framing: strict decoder (`decode_composite_signature`, `decode_composite_key`) with `MalformedSignature` on every malformed shape ("Composite decoding is strict").
  - **Spec:** `[[openspec:hybrid-signatures#Composite decoding is strict]]` scenarios Malformed encoding, Stripped post-quantum half, Trailing bytes. Signatures (D2 revised 2026-12-20): exactly `u` + canonical base64url of 3309 + 64 B; keys: `z` + base58btc(`uvarint(code_ml) ‖ uvarint(1952) ‖ 1952 B ‖ uvarint(code_ed) ‖ uvarint(32) ‖ 32 B`).
  - **Proof:** n/a (ordinary) — evidence: negative tests `decode_*` and fuzz target from 5.12.
  - **Verify:** `cargo test -p cz-crypto decode_composite` → every malformed fixture returns `MalformedSignature`, no verification call recorded (mock verifier counter = 0).
- [x] 5.6 Composite sign/verify per RFC 10073 `id-MLDSA65-Ed25519-SHA512` (D2 revised 2026-12-20; first built over the own framing); hedged signing; `CompositeCheck` result; constant-time paths.
  - **Spec:** `[[openspec:hybrid-signatures#Composite signature encoding]]` scenarios Round trip, Key order does not matter; `[[openspec:hybrid-signatures#Both halves must verify]]` scenarios Corrupted classical half, Corrupted post-quantum half. Message `M = JCS(payload)`, context `credenza/v1`; `verify -> CompositeCheck`; `accept_composite(false, _) | (_, false) → SignatureInvalid`.
  - **Proof:** acceptance semantics proven by `composite_needs_both` (3.2); primitives — n/a (ordinary) — evidence: round-trip and bit-flip tests.
  - **Verify:** `cargo test -p cz-crypto composite_` → round trip, reordered-keys and both bit-flip tests pass.
- [x] 5.7 Domain-separation negative tests (lifted Ed25519 half; stand-alone ML-DSA signature in place of a half).
  - **Spec:** `[[openspec:hybrid-signatures#Domain separation]]` scenarios Lifted Ed25519 half, Stand-alone signature as a half.
  - **Proof:** n/a (ordinary) — evidence: `tests/domain_separation.rs`.
  - **Verify:** `cargo test -p cz-crypto domain_separation` → both tests pass (lifted half fails `ed25519_dalek::Verifier`; stand-alone in place of the half → `SignatureInvalid`).
- [x] 5.8 X-Wing KEM per the pinned revision and HPKE base-mode seal/open; `OpenFailed` on wrong key, modified encapsulated key, ciphertext or associated data.
  - **Spec:** `[[openspec:hybrid-signatures#X-Wing seal]]` scenarios Round trip, Tampered ciphertext, Wrong recipient key, Modified associated data. HPKE RFC 9180 base mode, KEM X-Wing (pinned revision), KDF HKDF-SHA256, AEAD ChaCha20-Poly1305. Used as the application-level seal of TSP payloads and change sets; no transport is opened here.
  - **Proof:** n/a (ordinary) — evidence: `tests/xwing_seal.rs` and X-Wing vectors (5.9).
  - **Verify:** `cargo test -p cz-crypto xwing_` → round trip and the 4 negative cases (incl. modified encapsulated key) return `OpenFailed`.
- [x] 5.9 Known-answer tests: ACVP ML-DSA-65 (deterministic) and ML-KEM-768, X-Wing vectors, RFC 8032; run natively and under wasm32.
  - **Spec:** `[[openspec:hybrid-signatures#Known-answer vectors#Vectors on wasm32]]`. Vector sources: NIST ACVP-Server JSON (ML-DSA keyGen/sigGen/sigVer, ML-KEM keyGen/encapDecap), the pinned X-Wing draft's test vectors, RFC 8032 §7.1.
  - **Proof:** n/a (ordinary) — evidence: `crates/cz-crypto/tests/vectors/{acvp,xwing,rfc8032}/` with a `SOURCES.md` listing commit or RFC section.
  - **Verify:** `cargo test -p cz-crypto kat_` → all pass; `cargo test --target wasm32-unknown-unknown -p cz-crypto --test kat` (runner `wasm-bindgen-test-runner`, `.cargo/config.toml`) → same count passes.
- [x] 5.10 Freeze composite vectors with pinned codes; vector check failing on private-use codes.
  - **Spec:** `[[openspec:hybrid-signatures#Frozen vectors use pinned codes#Private-use code in a frozen vector]]`. Frozen file `tests/vectors/composite/v1.json`; check rejects any code in `0x300000–0x3fffff`.
  - **Proof:** n/a (ordinary) — evidence: frozen file + `vector_check` test with a seeded private-use fixture.
  - **Verify:** `cargo test -p cz-crypto vector_check` → frozen set passes; seeded fixture fails naming the vector and code.
- [x] 5.11 Secret hygiene: no key bytes in `Debug`, static `ZeroizeOnDrop` assertions, no `Serialize` on secret types.
  - **Spec:** `[[openspec:hybrid-signatures#Secret key hygiene]]` scenarios Debug output of a key, Zeroize on drop. Secret types never cross a binding or TSP boundary (adr:0014).
  - **Proof:** n/a (ordinary) — evidence: `static_assertions::assert_impl_all!(…: ZeroizeOnDrop)` and `assert_not_impl_any!(…: Serialize)` in tests.
  - **Verify:** `cargo test -p cz-crypto secret_hygiene` → `{:?}` output contains no key byte hex; `cargo build -p cz-crypto --tests` succeeds (static assertions hold).
- [x] 5.12 Fuzz targets for `decode_composite_signature`, `decode_composite_key`, JCS input; register them in `fuzz/parsers.toml`.
  - **Spec:** `[[openspec:build-toolchain#Parsers are fuzzed]]` for the decoders of 5.4–5.5.
  - **Proof:** n/a (ordinary) — evidence: `fuzz/fuzz_targets/{composite_sig,composite_key,jcs}.rs` and registry entries.
  - **Verify:** `scripts/pin-check` → parser-coverage ok; `cargo +nightly fuzz run composite_sig -- -max_total_time=60` → no crash (same for the other two).

## 6. Spike S2

- [x] 6.1 S2: build `tsp_sdk` for wasm32, aarch64-apple-ios and aarch64-linux-android; run a direct and a nested two-party round trip natively; list its KEM and signature suites and the extension point; report whether its API can be bound through UniFFI; append results.
  - **Spec:** Design D5 S2 exit criteria; adr:0020 (TSP is the only party-to-party transport) and adr:0021 (UniFFI/napi-rs bindings). Output: build status per target, round-trip logs, suite list, extension point, UniFFI-bindability notes (types crossing the boundary, async model).
  - **Proof:** n/a (spike) — evidence: `spikes/s2/` program, CI logs per target, "Spike results" entry.
  - **Verify:** `cargo build -p s2-spike --target wasm32-unknown-unknown && cargo build -p s2-spike --target aarch64-apple-ios && cargo ndk -t arm64-v8a build -p s2-spike` → each exit 0 or a recorded failure in "Spike results"; `cargo run -p s2-spike -- roundtrip --mode direct` and `--mode nested` → both print `delivered` and exit 0.
- [x] 6.2 S2 outcome: if no hybrid suite is pluggable, write an ADR amending adr:0016 and adr:0011 for the double-seal fallback (`amends::`), and open the upstream issue/PR.
  - **Spec:** Design D5 S2 fallback: inner payload sealed with X-Wing (5.8) before TSP sealing; recorded as `amends:: adr:0016` and `amends:: adr:0011`.
  - **Proof:** n/a (decision) — evidence: the ADR and the upstream issue/PR URL in "Spike results".
  - **Verify:** if S2 found no pluggable hybrid suite: `grep -lE 'adr:0016' docs/adr/*.md | xargs grep -l 'adr:0011' | xargs grep -l 'amends'` → one new ADR, and `tg check` → passes; otherwise "Spike results" states `hybrid suite: pluggable` and no ADR is required.

## 7. Annotations

- [x] 7.1 Annotate implementations with `@tg: implements:: [[openspec:hybrid-signatures#<Requirement>]]` (encoding, strict decoding, both halves, domain separation, frozen vectors, X-Wing seal, known-answer vectors, failing proofs, proof strength, acceptance cases in the oracle, secret key hygiene).
  - **Spec:** config rule "annotate the code that implements each requirement"; all 11 requirements of `hybrid-signatures`.
  - **Proof:** n/a — evidence: `implements` edges in the graph.
  - **Verify:** `tg edges --type implements | grep -c 'openspec:hybrid-signatures#'` → ≥ 11 distinct requirements; `tg trace hybrid-signatures --gaps` → no unimplemented requirement.
- [x] 7.2 Annotate every scenario's test with `@tg: verifies:: [[openspec:hybrid-signatures#<Requirement>#<Scenario>]]` directly above it, including the `Differential` ones in the oracle suite.
  - **Spec:** config rule "annotate the test that proves each scenario"; every scenario of `specs/hybrid-signatures/spec.md` (Machine-checked ones are covered by the theorem index, the rest by tests).
  - **Proof:** n/a — evidence: `verifies` edges.
  - **Verify:** `tg trace hybrid-signatures --gaps` → no unverified scenario.

## 8. Docs and typed graph

- [x] 8.1 Add the `hybrid-signatures` section to `tg.md/architecture.md` and its `openspec:` frontmatter.
  - **Spec:** config rule "update the lat.md section that explains each capability".
  - **Proof:** n/a — evidence: the section with `cites::`/`motivated_by::` edges to `[[decisions#Hybrid post-quantum crypto]]`.
  - **Verify:** `tg section "architecture#hybrid-signatures"` → found; `grep -A3 '^openspec:' tg.md/architecture.md | grep hybrid-signatures` → match.
- [x] 8.2 Record D1–D4 as `type: Decision` sections with their options (including the deferred IETF composite option) and `motivated_by::` edges; record any spike-driven ADR amendments in `tg.md/decisions.md` with `amends::`, and new constraints (pinned drafts) in `tg.md/constraints.md` with `constrains::` edges.
  - **Spec:** config design and tasks rules on decisions and constraints.
  - **Proof:** n/a — evidence: typed sections and edges.
  - **Verify:** `tg cypher "MATCH (d:Decision)-[:motivated_by]->(x) WHERE d.title CONTAINS 'composite' RETURN count(d)"` → ≥ 1; `tg ontology check` → passes.
- [x] 8.3 Run `tg check`, `tg ontology check`, `tg trace hybrid-signatures --gaps`; close every gap.
  - **Spec:** config final tg rule.
  - **Proof:** n/a.
  - **Verify:** `tg check && tg ontology check && tg trace hybrid-signatures --gaps` → all pass, gap list empty.

## 9. Final gate

- [x] 9.1 `openspec validate m0-hybrid-crypto --strict` passes.
  - **Spec:** OpenSpec format rules for this change.
  - **Proof:** n/a.
  - **Verify:** `openspec validate m0-hybrid-crypto --strict` → `Change 'm0-hybrid-crypto' is valid`.
- [x] 9.2 `scripts/ci.sh` green on macOS arm64 and Linux x86_64, including `lake exe policy-check --change m0-hybrid-crypto --strict`, the oracle with the `accept` kind, and wasm32 vectors.
  - **Spec:** `[[openspec:build-toolchain#Single CI entry point]]`.
  - **Proof:** all theorems of section 3 indexed and passing; oracle agreement of 5.3.
  - **Verify:** `scripts/ci.sh` → exit 0 on both CI runners (workflow run URLs recorded in the PR).
  - **Done:** run https://github.com/Volland/credenza/actions/runs/50670226795 (commit `8efc061`), macos-15 and ubuntu-24.04 green.
- [x] 9.3 Update design.md "Spike results" and the proposal's prerequisite table with pinned versions.
  - **Spec:** proposal prerequisites P3, P5; design "Spike results".
  - **Proof:** n/a.
  - **Verify:** `grep -c '_To be filled' openspec/changes/m0-hybrid-crypto/design.md` → 0.
