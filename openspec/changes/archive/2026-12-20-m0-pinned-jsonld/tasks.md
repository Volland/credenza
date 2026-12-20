## 1. Prerequisites outside this repository

- [x] 1.1 PREREQUISITE, owner W3C, outside this repository: pin the JSON-LD 1.1 API test-suite commit, the RDFC-1.0 test-suite commit and the Data Integrity EdDSA Cryptosuites v1.0 URL and date in design.md D4.
  - **Spec:** [[openspec:pinned-jsonld#Expansion conformance]], [[openspec:pinned-jsonld#Canonicalization conformance]] — design.md D4 lists `w3c/json-ld-api` commit (40 hex), `w3c/rdf-canon` commit (40 hex), and the EdDSA Cryptosuites v1.0 Recommendation URL with its date; the suites are vendored or fetched by those commits only.
  - **Proof:** n/a (prerequisite) — evidence: the three pins in design.md D4 and `crates/cz-jsonld/tests/suites/PINS`.
  - **Verify:** `grep -oE '[0-9a-f]{40}' openspec/changes/m0-pinned-jsonld/design.md | wc -l && git -C crates/cz-jsonld/tests/suites/json-ld-api rev-parse HEAD && git -C crates/cz-jsonld/tests/suites/rdf-canon rev-parse HEAD` → ≥ 2 pins; each checkout's HEAD equals the pinned commit.
- [x] 1.2 Confirm `m0-toolchain` is archived.
  - **Spec:** proposal "M0 sequence" — `m0-toolchain` is under `openspec/changes/archive/`.
  - **Proof:** n/a — evidence: archive directory.
  - **Verify:** `ls -d openspec/changes/archive/*-m0-toolchain` → one directory listed.

## 2. Spike S1

- [x] 2.1 Build each candidate (`json-ld` + `rdf-types`; `rdf-canon`; `ssi-rdf`) for `wasm32-unknown-unknown` and check `cargo tree -e features` for HTTP loaders; append results.
  - **Spec:** design.md D3 exit criteria 3 and 5 — per candidate: wasm32 build result, and whether any HTTP/loader feature (`reqwest`, `hyper`, `ureq`, `json-ld/reqwest`) appears in its feature tree with default features off.
  - **Proof:** n/a (spike) — evidence: table under design.md "Spike results" with crate, version, wasm32 ok/fail, loader features found.
  - **Verify:** `for c in json-ld rdf-canon ssi-rdf; do cargo build --locked --target wasm32-unknown-unknown --no-default-features -p spike-s1-$c; cargo tree -p spike-s1-$c -e features --no-default-features | grep -E 'reqwest|hyper|ureq'; done` → results match the table in "Spike results".
- [x] 2.2 Run the expansion and RDFC-1.0 suites against the candidates; check whether an HNDQ call bound can be enforced; append results and the choice.
  - **Spec:** design.md D3 exit criteria 1, 2, 4, 6 — pass counts for the pinned-context expansion profile and the RDFC-1.0 suite (incl. poison datasets), native/wasm32 byte identity, and an HNDQ bound hook; the chosen crates are named in "Spike results".
  - **Proof:** n/a (spike) — evidence: "Spike results" table with pass/total per suite and candidate.
  - **Verify:** `cargo test --locked -p spike-s1 -- --nocapture suites 2>&1 | grep -E 'expansion|rdfc' ` → pass/total lines equal to those recorded in "Spike results".
- [x] 2.3 If S1 fails for canonicalization: implement RDFC-1.0 in `cz-jsonld` per the fallback (split into its own tasks of at most half a day: blank-node issuer, first-degree hash, N-degree hash with bound, N-Quads output); write an ADR amending adr:0004 only if the decision changes.
  - **Spec:** design.md D3 fallback; [[openspec:pinned-jsonld#Canonicalization conformance]], [[openspec:pinned-jsonld#Canonicalization is bounded]] — the in-house canonicalizer passes the full pinned RDFC-1.0 suite and enforces `max_hndq_calls`.
  - **Proof:** n/a (ordinary capability) — evidence: either "S1 passed; fallback not needed" in "Spike results", or the follow-up tasks 2.3.1–2.3.4 checked with the suite green.
  - **Verify:** `grep -E 'fallback (not needed|implemented)' openspec/changes/m0-pinned-jsonld/design.md` → one match; if implemented, `cargo test --locked -p cz-jsonld --test rdfc_suite` → `test result: ok`.

## 3. Implementation (cz-jsonld)

- [x] 3.1 `ContextStore` trait (bytes only), `PinManifest` (compiled-in built-ins + optional caller manifest), `ContextMismatch`, `UnknownContext`; no HTTP loader.
  - **Spec:** [[openspec:pinned-jsonld#Contexts are pinned by hash]], [[openspec:pinned-jsonld#Unknown contexts are rejected]], design.md D1 — `ContextStore::get(&self, url) -> Option<&[u8]>` (now `Option<Cow<[u8]>>`, changed by m0-bindings for host callbacks); `PinManifest` maps URL → SHA-256 of raw bytes; a URL absent from the manifest → `JsonLdError::UnknownContext { url }`; bytes whose hash differs from the manifest → `JsonLdError::ContextMismatch { url }`; the store's own notion of a hash is never consulted.
  - **Proof:** n/a (ordinary capability) — evidence: `crates/cz-jsonld/tests/pinning.rs::{tampered_context, store_rewrites_its_own_hash, remote_context}`.
  - **Verify:** `cargo test --locked -p cz-jsonld --test pinning` → 4 passed (the three scenarios plus `builtin_pins_match_builtin_bytes`); `scripts/feature-check` → exit 0 (no loader feature in `cz-jsonld`; `chrono/clock` removed by `third_party/xsd-types`).
- [x] 3.2 `Limits` with defaults; byte and depth limits in parsing; context-count and quad limits in expansion; `InputTooLarge`.
  - **Spec:** [[openspec:pinned-jsonld#Inputs are bounded]], design.md D2 — defaults `max_bytes = 1 MiB`, `max_depth = 32` (64 before S1 measured stack use), `max_contexts = 16`, `max_quads = 100_000`; violations return `JsonLdError::InputTooLarge { limit: Bytes|Depth|Contexts|Quads }` before parsing past the limit.
  - **Proof:** n/a (ordinary capability) — evidence: `tests/limits.rs::{deeply_nested_document, oversized_document, too_many_contexts, too_many_quads}`.
  - **Verify:** `cargo test --locked -p cz-jsonld --test limits` → 6 passed (adds `too_many_*`, `poison_dataset`, `default_limits_are_documented`); the oversized test appends bytes that are not JSON after `max_bytes` and asserts `InputTooLarge { Bytes }`, not a parse error, so nothing past the limit was parsed.
- [x] 3.3 RDFC-1.0 wrapper with `max_hndq_calls` and `CanonicalizationLimit`.
  - **Spec:** [[openspec:pinned-jsonld#Canonicalization is bounded#Poison dataset]], design.md D2 — default `max_hndq_calls = 10_000`; exceeding it returns `JsonLdError::CanonicalizationLimit { calls }`.
  - **Proof:** n/a (ordinary capability) — evidence: `tests/limits.rs::poison_dataset` using the RDFC suite's poison inputs.
  - **Verify:** `timeout 60 cargo test --locked -p cz-jsonld --test limits poison_dataset` → passed within 60 s, asserting `CanonicalizationLimit`.
- [x] 3.4 Fuzz targets for `parse_document` and context decoding; register them in `fuzz/parsers.toml`.
  - **Spec:** [[openspec:build-toolchain#Parsers are fuzzed]] — entries `{ crate = "cz-jsonld", function = "parse_document", target = "jsonld_parse_document" }` and `{ …, function = "decode_context", target = "jsonld_decode_context" }`.
  - **Proof:** n/a — evidence: `fuzz/fuzz_targets/jsonld_*.rs`.
  - **Verify:** `scripts/parser-coverage && cargo fuzz run jsonld_parse_document -- -max_total_time=60` → coverage exit 0; fuzz run ends with no crash.

## 4. Conformance

- [x] 4.1 Run W3C JSON-LD 1.1 expansion tests (pinned-context profile); commit the exclusion list with a reason per test.
  - **Spec:** [[openspec:pinned-jsonld#Expansion conformance#Test suite run]] — `crates/cz-jsonld/tests/suites/expansion-exclusions.toml` lists `{ id, reason }` for every excluded test (remote documents beyond pinned contexts, or loader-only features); every other expansion test passes.
  - **Proof:** n/a (ordinary capability) — evidence: `tests/expansion_suite.rs` and the exclusion file.
  - **Verify:** `cargo test --locked -p cz-jsonld --test expansion_suite` → `test result: ok`, failures 0; `grep -c 'reason' crates/cz-jsonld/tests/suites/expansion-exclusions.toml` equals the number of exclusions.
- [x] 4.2 Run the W3C RDFC-1.0 test suite, including poison datasets, and the `eddsa-rdfc-2022` example vector.
  - **Spec:** [[openspec:pinned-jsonld#Canonicalization conformance#Data Integrity vector]] — every RDFC-1.0 test passes (poison tests expect `CanonicalizationLimit`); the EdDSA Cryptosuites v1.0 example credential's canonical N-Quads and SHA-256 equal the published values.
  - **Proof:** n/a (ordinary capability) — evidence: `tests/rdfc_suite.rs`, `tests/di_vector.rs::eddsa_rdfc_2022_example`.
  - **Verify:** `cargo test --locked -p cz-jsonld --test rdfc_suite --test di_vector` → both `test result: ok`.
- [x] 4.3 Native vs wasm32 byte-identity over the corpus, outputs and errors.
  - **Spec:** [[openspec:pinned-jsonld#Native and wasm32 agree#Cross-target corpus]] — for every corpus document, native and wasm32 produce identical canonical N-Quads or identical error values.
  - **Proof:** n/a (ordinary capability) — evidence: `tests/cross_target.rs` over the frozen corpus `tests/vectors/corpus.json` (556 documents: W3C toRdf inputs with their contexts, RDFC-1.0 inputs, the `eddsa-rdfc-2022` documents) and its results `tests/vectors/corpus-expected.txt`; both targets compare against the same file, since a wasm32 test cannot read a file written by the native run.
  - **Verify:** `cargo test --locked -p cz-jsonld --test cross_target && cargo test --locked -p cz-jsonld --target wasm32-unknown-unknown --test cross_target` → both pass; wasm run reports `0 mismatches`.
- [x] 4.4 Negative tests: tampered context, store rewrites its own hash, remote context (assert no network: the crate has no loader and the test runs with network denied), deeply nested and oversized documents.
  - **Spec:** scenarios [[openspec:pinned-jsonld#Contexts are pinned by hash#Tampered context]], [[openspec:pinned-jsonld#Contexts are pinned by hash#Store rewrites its own hash]], [[openspec:pinned-jsonld#Unknown contexts are rejected#Remote context]], [[openspec:pinned-jsonld#Inputs are bounded#Deeply nested document]], [[openspec:pinned-jsonld#Inputs are bounded#Oversized document]].
  - **Proof:** n/a (ordinary capability) — evidence: tests in `tests/pinning.rs` and `tests/limits.rs`; network-denied CI step.
  - **Verify:** `scripts/ci.sh` step "network denied": the built `pinning` and `limits` test binaries run under `unshare -rn` (Linux; `sudo unshare -n` where user namespaces are restricted) or `sandbox-exec -p '(version 1)(allow default)(deny network*)'` (macOS) → all pass with networking unavailable.

## 5. Annotations

- [x] 5.1 Annotate implementations with `@tg: implements:: [[openspec:pinned-jsonld#<Requirement>]]`.
  - **Spec:** all seven pinned-jsonld requirements have ≥ 1 `implements::` edge from `cz-jsonld` code.
  - **Proof:** n/a — evidence: `tg edges --type implements`.
  - **Verify:** `tg edges --type implements | grep -c 'openspec:pinned-jsonld#'` → ≥ 7.
- [x] 5.2 Annotate every scenario's test with `@tg: verifies:: [[openspec:pinned-jsonld#<Requirement>#<Scenario>]]`.
  - **Spec:** all nine pinned-jsonld scenarios have exactly one `verifies::` edge directly above their test.
  - **Proof:** n/a — evidence: `tg edges --type verifies`.
  - **Verify:** `tg trace pinned-jsonld --gaps` → no unverified scenario.

## 6. Docs and typed graph

- [x] 6.1 Add the `pinned-jsonld` section to `tg.md/architecture.md` and its `openspec:` frontmatter.
  - **Spec:** section with a leading paragraph ≤ 250 characters, `cites::`/`motivated_by::` edges to `[[decisions#Record plus projection]]`; `pinned-jsonld` in the file's `openspec:` list.
  - **Proof:** n/a — evidence: `tg section "architecture#Pinned JSON-LD"`.
  - **Verify:** `tg check && grep -n 'pinned-jsonld' tg.md/architecture.md` → checks pass; frontmatter line found.
- [x] 6.2 Record D1–D2 as `type: Decision` sections with options and `motivated_by::` edges; record `[[constraints#JSON-LD context resolution]]` `constrains::` `[[openspec:pinned-jsonld#Contexts are pinned by hash]]` {strength: must}.
  - **Spec:** two Decision sections ("Pin manifest separate from the context store", "JSON-LD limits") with chosen and rejected `<option>`s; one `constrains::` edge with `strength: must`.
  - **Proof:** n/a — evidence: `tg cypher` result.
  - **Verify:** `tg cypher "MATCH (c:Constraint)-[r:constrains]->(q) WHERE c.title = 'JSON-LD context resolution' RETURN q.title, r.strength"` → `Contexts are pinned by hash`, `must`; `tg ontology check` passes.
- [x] 6.3 Run `tg check`, `tg ontology check`, `tg trace pinned-jsonld --gaps`; close every gap.
  - **Spec:** zero broken links, zero ontology violations, zero gaps.
  - **Proof:** n/a — evidence: command output in the PR.
  - **Verify:** `tg check && tg ontology check && tg trace pinned-jsonld --gaps` → all exit 0, no gaps.

## 7. Final gate

- [x] 7.1 `openspec validate m0-pinned-jsonld --strict` passes.
  - **Spec:** OpenSpec format of this change.
  - **Proof:** n/a — evidence: validation output.
  - **Verify:** `openspec validate m0-pinned-jsonld --strict` → `Change 'm0-pinned-jsonld' is valid`.
- [x] 7.2 `scripts/ci.sh` green on macOS arm64 and Linux x86_64, including the wasm32 byte-identity run.
  - **Spec:** every pinned-jsonld requirement holds on both platforms and on wasm32.
  - **Proof:** n/a — evidence: green CI run on both matrix legs.
  - **Verify:** `scripts/ci.sh` → exit 0; `gh run list --workflow ci.yml --limit 1 --json conclusion -q '.[0].conclusion'` → `success`.
  - **Done:** run https://github.com/Volland/credenza/actions/runs/50677871916 (commit `ff7e136`), green on macos-15 and ubuntu-24.04.
- [x] 7.3 Update design.md "Spike results" and D4 with the pinned commits.
  - **Spec:** "Spike results" holds the S1 tables and choice; D4 holds the three pins (no placeholder text left).
  - **Proof:** n/a — evidence: design.md.
  - **Verify:** `grep -c '_To be filled' openspec/changes/m0-pinned-jsonld/design.md` → 0.
