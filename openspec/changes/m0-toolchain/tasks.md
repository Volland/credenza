## 1. Prerequisites outside this repository

- [x] 1.1 PREREQUISITE, owner shared with `../lean-tiramemsu`, outside this repository: confirm Lean v4.34.0 and Mathlib `5ed2965256430c3649e86755f9576b54eca72435` still build with lean-tiramemsu's manifest; record both in `lean/lakefile.lean`. Done when `lake build` of an empty `Credenza` succeeds with the pinned manifest.
  - **Spec:** [[openspec:build-toolchain#Pinned toolchains]] — `lean/lean-toolchain` contains exactly `leanprover/lean4:v4.34.0`; `lean/lakefile.lean` requires Mathlib at `rev := "5ed2965256430c3649e86755f9576b54eca72435"`; the same pair appears in `../lean-tiramemsu`'s `lean-toolchain` and `lake-manifest.json`.
  - **Proof:** n/a (ordinary capability) — evidence: committed `lean/lean-toolchain`, `lean/lake-manifest.json`; lean-tiramemsu commit recorded in `lean/lakefile.lean` comment.
  - **Verify:** `cat lean/lean-toolchain && grep 5ed2965256430c3649e86755f9576b54eca72435 lean/lake-manifest.json ../lean-tiramemsu/lake-manifest.json && (cd lean && lake build Credenza)` → toolchain line printed, both manifests match, `lake build` exits 0.
- [x] 1.2 PREREQUISITE, owner lean-tiramemsu maintainer, outside this repository: record the `../lean-tiramemsu` commit whose `tools/Policy` is ported (P6) in `lean/tools/Policy/README.md`.
  - **Spec:** design.md D5 — `lean/tools/Policy/README.md` names the full 40-hex commit of `../lean-tiramemsu` and the rule identifiers kept from it.
  - **Proof:** n/a (prerequisite) — evidence: the commit exists in `../lean-tiramemsu`.
  - **Verify:** `C=$(grep -oE '[0-9a-f]{40}' lean/tools/Policy/README.md | head -1) && git -C ../lean-tiramemsu cat-file -e "$C^{commit}" && git -C ../lean-tiramemsu ls-tree "$C" tools/Policy` → exit 0 and `tools/Policy` listed at that commit.

## 2. Rust workspace and baseline (build-toolchain)

- [x] 2.1 Create the workspace `Cargo.toml` (resolver 3, edition 2024, `rust-version = "1.91.1"`, `[workspace.lints]`), `rust-toolchain.toml` (1.91.1, clippy, rustfmt, target wasm32-unknown-unknown), `rustfmt.toml`, `clippy.toml` (test allowances). Done when `cargo check --workspace` passes.
  - **Spec:** [[openspec:build-toolchain#Pinned toolchains]], design.md D1/D2 — `rust-toolchain.toml` channel `1.91.1`, components `clippy`, `rustfmt`, target `wasm32-unknown-unknown`; workspace `resolver = "3"`, `edition = "2024"`; `clippy.toml` sets `allow-unwrap-in-tests`, `allow-expect-in-tests`, `allow-panic-in-tests`, `allow-indexing-slicing-in-tests`.
  - **Proof:** n/a (ordinary capability) — evidence: CI job `ci / check` on both runners.
  - **Verify:** `rustc --version && cargo check --workspace --locked` → prints `rustc 1.91.1`, exit 0.
- [x] 2.2 Create empty crates `cz-model`, `cz-authz`, `cz-crypto`, `cz-jsonld`, `cz-oracle` with `#![forbid(unsafe_code)]` and `lints.workspace = true`. Done when clippy with `-D warnings` passes.
  - **Spec:** [[openspec:build-toolchain#Safety baseline in every crate]] — every hand-written crate declares `#![forbid(unsafe_code)]` and inherits `[workspace.lints]` (`unsafe_code = "forbid"`, clippy `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `print_stdout` = deny). Exemption (adr:0021): only crates listed in `[workspace.metadata.credenza] generated-unsafe` (the binding crates `credenza-ffi` and `credenza-node`, added by `m0-bindings`) may omit `forbid(unsafe_code)`, and they may contain `unsafe` only in code expanded from the pinned UniFFI/napi-rs generators, never hand-written; the list is empty until `m0-bindings`.
  - **Proof:** n/a (ordinary capability) — evidence: `cargo clippy` log of CI job `ci / clippy`.
  - **Verify:** `for c in cz-model cz-authz cz-crypto cz-jsonld cz-oracle; do grep -q '#!\[forbid(unsafe_code)\]' crates/$c/src/lib.rs && grep -q 'workspace = true' crates/$c/Cargo.toml || echo MISSING $c; done; cargo clippy --workspace --all-targets --locked -- -D warnings` → no `MISSING` lines, exit 0.
- [x] 2.3 Add a seeded `unwrap` in a scratch library function and a seeded `unsafe` block and confirm clippy and the compiler fail; keep both as fixtures. Done when the failing runs are part of the pin-check fixture suite.
  - **Spec:** [[openspec:build-toolchain#Safety baseline in every crate#unwrap in library code]], [[openspec:build-toolchain#Safety baseline in every crate#unsafe block]] — a library `.unwrap()` fails clippy with `clippy::unwrap_used`; an `unsafe` block in a hand-written crate fails compilation with `usage of an unsafe block` (forbid). An `unsafe` token in the own source files of a `generated-unsafe` crate is rejected by the pin check (3.1, [[openspec:build-toolchain#Safety baseline in every crate#Hand-written unsafe in a binding crate]]).
  - **Proof:** n/a (ordinary capability) — evidence: fixtures `scripts/fixtures/lints/unwrap_lib/` and `scripts/fixtures/lints/unsafe_block/` (standalone crates outside the workspace members, built by the fixture runner).
  - **Verify:** `scripts/pin-check --self-test lints` → reports `unwrap_lib: clippy::unwrap_used (expected failure)` and `unsafe_block: forbid(unsafe_code) (expected failure)`, exit 0; removing either expected failure makes it exit 1.
- [x] 2.4 Add `deny.toml` (advisories deny, license allowlist, sources crates.io + named pinned git revs, ignores as `{id, reason}` + `# expires:`). Done when `cargo deny check` passes.
  - **Spec:** [[openspec:build-toolchain#Supply-chain gate]], design.md D3 — licenses allowlist MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Unicode-3.0, Zlib, CC0-1.0; `unknown-registry = "deny"`, `unknown-git = "deny"`; every `[advisories] ignore` entry is `{ id, reason }` followed by `# expires: YYYY-MM-DD`.
  - **Proof:** n/a (ordinary capability) — evidence: CI job `ci / deny`.
  - **Verify:** `cargo deny --locked check` → `advisories ok, bans ok, licenses ok, sources ok`, exit 0.
- [x] 2.5 Write the dependency-feature check: `cargo tree -e features` for each core crate fails on HTTP-client, `std::fs`-wrapping, process or clock features (deny list in `scripts/feature-denylist.txt`). Done when a seeded `reqwest` dependency in `cz-jsonld` makes it fail naming the crate and feature.
  - **Spec:** [[openspec:build-toolchain#Core crates are portable and effect-free#Network dependency slips in]] — for `cz-model`, `cz-authz`, `cz-crypto`, `cz-jsonld` built with `--no-default-features`, any crate or feature listed in `scripts/feature-denylist.txt` (e.g. `reqwest`, `hyper`, `ureq`, `tokio/fs`, `tokio/process`, `std-clock` features) in the feature tree fails with `forbidden dependency feature: <core crate> -> <crate>/<feature>`.
  - **Proof:** n/a (ordinary capability) — evidence: fixture `scripts/fixtures/features/cz-jsonld-reqwest.toml` (manifest patch adding `reqwest`).
  - **Verify:** `scripts/feature-check && scripts/feature-check --fixture scripts/fixtures/features/cz-jsonld-reqwest.toml; echo $?` → first run exit 0; fixture run prints `forbidden dependency feature: cz-jsonld -> reqwest/default` and exits 1.
- [x] 2.6 Add the wasm32 build of the four core crates with `--no-default-features` and a `wasm-bindgen-test` runner. Done when an empty test runs under wasm32 in CI.
  - **Spec:** [[openspec:build-toolchain#Core crates are portable and effect-free#wasm32 build]] — `cz-model`, `cz-authz`, `cz-crypto`, `cz-jsonld` compile for `wasm32-unknown-unknown` with default features off; one `#[wasm_bindgen_test]` per crate runs under `wasm-bindgen-test-runner` (pinned version).
  - **Proof:** n/a (ordinary capability) — evidence: CI job `ci / wasm32`.
  - **Verify:** `cargo build --locked --target wasm32-unknown-unknown --no-default-features -p cz-model -p cz-authz -p cz-crypto -p cz-jsonld && cargo test --locked --target wasm32-unknown-unknown --no-default-features -p cz-model` → both exit 0; test output shows `test result: ok`.

## 3. Pin check and parser registry (build-toolchain)

- [x] 3.1 Write `scripts/pin-check`: `Cargo.lock` committed and `--locked` clean, every crate inherits workspace lints, every crate not listed in `[workspace.metadata.credenza] generated-unsafe` has `forbid(unsafe_code)`, no `unsafe` token in the own source files of a listed crate, every Lake manifest entry has an exact `rev`, no `deny.toml` ignore past its expiry (CI UTC date). Done when each condition has a seeded failing fixture under `scripts/fixtures/pin-check/`.
  - **Spec:** [[openspec:build-toolchain#Pinned toolchains#Floating Lake dependency]], [[openspec:build-toolchain#Pinned toolchains#Lockfile missing]], [[openspec:build-toolchain#Supply-chain gate#Expired advisory ignore]], [[openspec:build-toolchain#Safety baseline in every crate#Hand-written unsafe in a binding crate]], design.md D3 — failure messages: `lake manifest entry without exact rev: <name>`, `Cargo.lock missing or stale`, `crate does not inherit workspace lints: <crate>`, `crate lacks forbid(unsafe_code): <crate>`, `hand-written unsafe in binding crate: <file>:<line>`, `expired advisory ignore: <id> (expired <date>)`. The exemption applies only to crates listed under `generated-unsafe` (adr:0021); macro-expanded generator output is not scanned, the crate's own `src/` files are.
  - **Proof:** n/a (ordinary capability) — evidence: fixtures `scripts/fixtures/pin-check/{floating-lake,missing-lock,no-workspace-lints,no-forbid,binding-handwritten-unsafe,expired-ignore,ignore-without-expiry}/` overlaid on `base/` (`binding-handwritten-unsafe` is a scratch crate listed as `generated-unsafe` with `unsafe {}` in `src/lib.rs:3`).
  - **Verify:** `scripts/pin-check && scripts/pin-check --self-test` → first exit 0; self-test prints one `expected failure: <message>` per fixture with the messages above and exits 0.
- [x] 3.2 Add `fuzz/parsers.toml` (empty) and the parser-coverage check (public `parse_*`/`decode_*`/`from_bytes*` in core crates ↔ registry ↔ existing fuzz targets). Done when a seeded unregistered `decode_x` fails the check naming it.
  - **Spec:** [[openspec:build-toolchain#Parsers are fuzzed#Fuzz target missing]], design.md D4 — every public function of a core crate named `parse_*`, `decode_*` or `from_bytes*` has an entry `{ crate, function, target }` in `fuzz/parsers.toml`, and each `target` exists under `fuzz/fuzz_targets/`; violations print `unregistered parser: <crate>::<function>` or `missing fuzz target: <target>`.
  - **Proof:** n/a (ordinary capability) — evidence: fixture `scripts/fixtures/parsers/unregistered-decode/` (adds `pub fn decode_x` to a scratch copy of `cz-crypto`).
  - **Verify:** `scripts/parser-coverage && scripts/parser-coverage --fixture scripts/fixtures/parsers/unregistered-decode; echo $?` → first exit 0; fixture run prints `unregistered parser: cz-crypto::decode_x` and exits 1.
- [x] 3.3 Add the nightly fuzz job running each registered target for a bounded time.
  - **Spec:** [[openspec:build-toolchain#Parsers are fuzzed]], design.md D4 — nightly CI job runs `cargo fuzz run <target> -- -max_total_time=300` for every target in `fuzz/parsers.toml`; any crash fails the job and uploads the crashing input.
  - **Proof:** n/a (ordinary capability) — evidence: CI job `nightly / fuzz` definition and its first run log.
  - **Verify:** `grep -n 'max_total_time=300' .github/workflows/nightly.yml && scripts/fuzz-all --dry-run` → the line is found; dry run lists every target from `fuzz/parsers.toml` (zero while the registry is empty) and exits 0.

## 4. Lean project and proof policy (proof-policy)

- [x] 4.1 Create `lean/lean-toolchain`, `lean/lakefile.lean` (libs `Credenza` srcDir `src`, `CredenzaProofs`, exe `policy-check`, `autoImplicit false`), commit `lake-manifest.json`. Done when `lake build` passes.
  - **Spec:** [[openspec:build-toolchain#Pinned toolchains]], design.md D1 — `lean_lib Credenza` with `srcDir := "src"`, `lean_lib CredenzaProofs`, `lean_exe «policy-check»`, `leanOptions := #[⟨`autoImplicit, false⟩]`; Mathlib required only by `CredenzaProofs`.
  - **Proof:** n/a (ordinary capability) — evidence: committed `lean/lake-manifest.json`.
  - **Verify:** `cd lean && lake build && grep -c autoImplicit lakefile.lean` → exit 0; count ≥ 1.
- [x] 4.2 Create `lean/policy/verified-modules.txt` (`Credenza.Authz`, `Credenza.Crypto`), `toolchain-imports.txt` (empty), `theorem-index.toml` (empty).
  - **Spec:** [[openspec:proof-policy#Verified modules are designated and total]], [[openspec:proof-policy#Theorem index for proven requirements]] — `verified-modules.txt` lists exactly the prefixes `Credenza.Authz` and `Credenza.Crypto`, one per line; the index parses as TOML with no entries.
  - **Proof:** n/a (ordinary capability) — evidence: the three committed files.
  - **Verify:** `cat lean/policy/verified-modules.txt && test ! -s lean/policy/toolchain-imports.txt && cd lean && lake exe policy-check` → two lines `Credenza.Authz`, `Credenza.Crypto`; policy-check exits 0 with `0 indexed requirements`.
- [x] 4.3 Port the environment rules of `policy-check`: no `sorryAx`, no project axioms, axiom set (rejects `Lean.ofReduceBool`, `Lean.trustCompiler`).
  - **Spec:** [[openspec:proof-policy#No unfinished proofs or user axioms#Sorry through a helper]], [[openspec:proof-policy#Axiom set of every theorem#Unexpected reduction axiom]], [[openspec:proof-policy#Axiom set of every theorem#Trusted compiler axiom]] — rules (ids as in lean-tiramemsu) `no-sorry`, `no-user-axiom`, `axiom-set`; allowed axioms exactly `propext`, `Classical.choice`, `Quot.sound`; a violation names the theorem and, for `sorry`, both the theorem and the helper.
  - **Proof:** n/a (tooling) — evidence: fixtures `lean/tools/Policy/Fixtures/Fixture/{SorryHelper,ProjectAxiom,OfReduceBool,TrustCompiler}.lean`.
  - **Verify:** `cd lean && lake exe policy-check --self-test no-sorry no-user-axiom axiom-set` → each fixture reported `rejected by <rule-id>` naming the declarations; exit 0.
- [x] 4.4 Port the verified-module rules: no partial/unsafe/opaque, csimp-backed overrides, import discipline.
  - **Spec:** [[openspec:proof-policy#Verified modules are designated and total#Partial resolver]], [[openspec:proof-policy#Verified modules are designated and total#Oracle shell may use Lean.Data.Json]], [[openspec:proof-policy#Overrides need an equality theorem#Override without csimp]] — rules `verified-total`, `verified-imports`, `override-csimp`; `tools/Oracle` modules are outside the verified set and may import `Lean.Data.Json`.
  - **Proof:** n/a (tooling) — evidence: fixtures `Fixtures/Fixture/{PartialDef,UnsafeDef,OpaqueDef,BadImport,ImplementedByNoCsimp}.lean` and the allowed fixtures `Fixtures/Fixture/{OracleJsonImport,CsimpOk}.lean`.
  - **Verify:** `cd lean && lake exe policy-check --self-test verified-total verified-imports override-csimp` → each violation fixture `rejected by <rule-id>` naming the declaration; `OracleJsonImport` reported `accepted`; exit 0.
- [x] 4.5 Port the source rules: no `native_decide`, `decide +native`, `bv_decide`.
  - **Spec:** [[openspec:proof-policy#No native evaluation in proofs#native_decide in a proof]] — rule `no-native-decide` (no `bv_decide` allowlist); the report names module and line.
  - **Proof:** n/a (tooling) — evidence: fixtures `Fixtures/Fixture/{NativeDecide,DecideNative,BvDecide}.lean`.
  - **Verify:** `cd lean && lake exe policy-check --self-test no-native-decide` → three fixtures `rejected by no-native-decide`, each violation naming `<module>:<line>`; exit 0.
- [x] 4.6 Port the theorem-index rule: parse `openspec/specs/**/spec.md` and `openspec/changes/*/specs/**/spec.md` for `Machine-checked` scenarios; strict, report and `--change <name> --strict` modes.
  - **Spec:** [[openspec:proof-policy#Theorem index for proven requirements#Unindexed proven requirement]], [[openspec:proof-policy#Theorem index for proven requirements#Pending change]] — rule `theorem-index`; strict for `openspec/specs`, report-only (lists `pending: <capability>#<Requirement>`) for active changes, failing for `--change <name> --strict`.
  - **Proof:** n/a (tooling) — evidence: fixtures `Fixtures/index/` (a spec tree with a project spec and a pending change, plus `index-*.toml` files).
  - **Verify:** `cd lean && lake exe policy-check --self-test theorem-index && lake exe policy-check; lake exe policy-check --change m0-authz-model --strict; echo $?` → self-test exit 0; default run lists pending entries and exits 0; strict change run exits 1 while theorems are unwritten.
- [x] 4.7 Add the `index-mentions-model` rule (indexed theorem's type uses a constant of a verified module).
  - **Spec:** [[openspec:proof-policy#Theorem index for proven requirements#Theorem unrelated to the model]], design.md D5 — an index entry whose theorem's type, via `Expr.getUsedConstants`, uses no constant declared in a verified module fails with `index-mentions-model: <entry> -> <theorem>`.
  - **Proof:** n/a (tooling) — evidence: fixture `Fixtures/index/index-true-theorem.toml` (entry pointing at `Fixture.TrueTheorem.trivial_true : True`).
  - **Verify:** `cd lean && lake exe policy-check --self-test index-mentions-model` → `rejected by index-mentions-model` naming the entry; exit 0.
- [x] 4.8 Add `Policy/Fixtures` with one seeded violation per rule (including `sorry` through a helper, `trustCompiler`, an index entry pointing at a `True` theorem) and the self-test. Done when the self-test rejects every fixture with its rule id.
  - **Spec:** [[openspec:proof-policy#Gates are self-tested#Seeded violation missed]] — every rule id has ≥ 1 fixture; the self-test fails with `seeded violation missed: <rule-id> (<fixture>)` if a fixture is accepted.
  - **Proof:** n/a (tooling) — evidence: `lean/tools/Policy/Fixtures/` and the self-test's rule-to-fixture table.
  - **Verify:** `cd lean && lake exe policy-check --self-test` → `N rules, N covered, 0 missed`, exit 0; deleting one fixture's violation makes it print `seeded violation missed: <rule-id>` and exit 1.

## 5. CI entry point (build-toolchain)

- [x] 5.1 Write `scripts/ci.sh` running, in order: pin check, fmt, clippy, test, deny, parser-coverage, wasm32 build, `lake build`, `policy-check` + self-test, oracle (skipped with a notice while `cz-oracle` has no harness). Done when it exits non-zero on the first failing step.
  - **Spec:** [[openspec:build-toolchain#Single CI entry point#Lean proof broken]] — `set -euo pipefail`; each step prints `== <step>` before running; on failure prints `FAILED at <step>` and exits non-zero without running later steps; the oracle step prints `oracle: skipped (no harness)` until `m0-authz-model`.
  - **Proof:** n/a (ordinary capability) — evidence: fixture `scripts/fixtures/ci/broken-theorem.lean` (copied into `CredenzaProofs` by the fixture run).
  - **Verify:** `scripts/ci.sh; echo $?` → exit 0 on a clean tree; `scripts/ci.sh --fixture broken-theorem; echo $?` → prints `FAILED at lake build`, exit ≠ 0, and no `== policy-check` line.
- [ ] 5.2 Add the CI workflow for macOS arm64 and Linux x86_64 with `.lake` and Mathlib caches.
  - **Spec:** [[openspec:build-toolchain#Single CI entry point]], design.md Risks — matrix `macos-15` (arm64; `macos-14` was retired by GitHub) and `ubuntu-24.04` (x86_64); caches keyed on `lean/lake-manifest.json` and `Cargo.lock`; Mathlib via `lake exe cache get`; single step `scripts/ci.sh`.
  - **Proof:** n/a (ordinary capability) — evidence: CI run URL with both matrix legs green.
  - **Verify:** `grep -E 'macos-15|ubuntu-24.04' .github/workflows/ci.yml && grep -c 'scripts/ci.sh' .github/workflows/ci.yml && gh run list --workflow ci.yml --limit 1 --json conclusion -q '.[0].conclusion'` → both runners found; count ≥ 1; `success`.

## 6. Annotations and tests

- [x] 6.1 Annotate `rust-toolchain.toml`/`scripts/pin-check` with `@tg: implements:: [[openspec:build-toolchain#Pinned toolchains]]`, the workspace lint table with `…#Safety baseline in every crate`, the feature check and wasm job with `…#Core crates are portable and effect-free`, `deny.toml` and the expiry check with `…#Supply-chain gate`, the parser-coverage check with `…#Parsers are fuzzed`, `scripts/ci.sh` with `…#Single CI entry point`.
  - **Spec:** all six build-toolchain requirements; the `generated-unsafe` check in `scripts/pin-check` carries `implements:: [[openspec:build-toolchain#Safety baseline in every crate]] {note: "generated FFI exemption"}`.
  - **Proof:** n/a — evidence: `tg edges --type implements` output.
  - **Verify:** `tg edges --type implements | grep -c 'openspec:build-toolchain'` → ≥ 6, and `tg trace build-toolchain --gaps` reports no unimplemented requirement.
- [x] 6.2 Annotate each pin-check and parser-coverage fixture test with `@tg: verifies:: [[openspec:build-toolchain#<Requirement>#<Scenario>]]` (Floating Lake dependency, Lockfile missing, unwrap in library code, unsafe block, Hand-written unsafe in a binding crate, Network dependency slips in, wasm32 build, Advisory published, Expired advisory ignore, Fuzz target missing, Lean proof broken).
  - **Spec:** each of the eleven build-toolchain scenarios has exactly one `verifies::` annotation directly above its test or fixture runner entry.
  - **Proof:** n/a — evidence: `tg edges --type verifies`.
  - **Verify:** `tg edges --type verifies | grep -c 'openspec:build-toolchain#'` → 11; `tg trace build-toolchain --gaps` → no unverified scenario.
- [x] 6.3 Annotate each `policy-check` rule with `@tg: implements:: [[openspec:proof-policy#<Requirement>]]` and each self-test fixture with `@tg: verifies:: [[openspec:proof-policy#<Requirement>#<Scenario>]]`.
  - **Spec:** all seven proof-policy requirements implemented; all eleven proof-policy scenarios verified.
  - **Proof:** n/a — evidence: `tg edges` output.
  - **Verify:** `tg trace proof-policy --gaps` → no gaps.

## 7. Docs and typed graph

- [x] 7.1 Create `tg.md/architecture.md` (`type: Concept`, `openspec: [build-toolchain, proof-policy]`) with one section per capability, each with `motivated_by`/`cites` edges to the decisions it realizes; add it to `tg.md/tg.md`.
  - **Spec:** each section has a leading paragraph ≤ 250 characters and typed edges only from `tg ontology`; `tg.md/tg.md` links `[[architecture]]`.
  - **Proof:** n/a — evidence: `tg section "architecture#Build toolchain"`.
  - **Verify:** `tg check && tg ontology check` → `All checks passed`, `All typed edges agree with the ontology`.
- [x] 7.2 Record design decisions D1–D5 as `type: Decision` sections (`tg.md/decisions-m0.md` or in `architecture.md`) with `motivated_by::` edges to `[[decisions#Lean-guided specification]]` / `[[decisions#Rust engineering baseline]]`, and the rejected options as `<option outcome="rejected">`.
  - **Spec:** five Decision sections, each with ≥ 1 `motivated_by::` edge and its options as `<option>` elements.
  - **Proof:** n/a — evidence: `tg cypher` query result.
  - **Verify:** `tg cypher "MATCH (d:Decision)-[:motivated_by]->(x) WHERE d.title IN ['Repository layout','Lint and safety baseline','Supply chain and pins','Parser-fuzzing registry','Proof policy'] RETURN count(DISTINCT d)"` → 5; `tg ontology check` passes.
- [x] 7.3 Add `lean/README.md`: the model, the theorem index, `index-mentions-model`, and how to add a Lean-guided requirement (types → definition → theorem → index → oracle case → Rust → differential test).
  - **Spec:** design.md D5 — README names the seven steps in that order and the allowed axiom set.
  - **Proof:** n/a — evidence: the file.
  - **Verify:** `grep -c -E 'theorem-index|index-mentions-model|propext' lean/README.md` → ≥ 3.
- [x] 7.4 Run `tg check`, `tg ontology check`, `tg trace build-toolchain --gaps` and `tg trace proof-policy --gaps`; close every gap.
  - **Spec:** zero broken links, zero ontology violations, zero gaps for both capabilities.
  - **Proof:** n/a — evidence: command output in the PR.
  - **Verify:** `tg check && tg ontology check && tg trace build-toolchain --gaps && tg trace proof-policy --gaps` → all exit 0 with no gaps listed.

## 8. Final gate

- [x] 8.1 `openspec validate m0-toolchain --strict` passes.
  - **Spec:** OpenSpec format of this change.
  - **Proof:** n/a — evidence: validation output.
  - **Verify:** `openspec validate m0-toolchain --strict` → `Change 'm0-toolchain' is valid`.
- [ ] 8.2 `scripts/ci.sh` green on macOS arm64 and Linux x86_64, including `lake exe policy-check --change m0-toolchain --strict`.
  - **Spec:** every build-toolchain and proof-policy requirement holds on both platforms.
  - **Proof:** n/a — evidence: green CI run on both matrix legs.
  - **Verify:** `scripts/ci.sh && (cd lean && lake exe policy-check --change m0-toolchain --strict)` → exit 0 locally; `gh run list --workflow ci.yml --limit 1 --json conclusion -q '.[0].conclusion'` → `success`.
