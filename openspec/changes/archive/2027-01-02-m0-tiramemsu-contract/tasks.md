Every task carries three lines. **Spec** names the requirement or scenario it realizes and the exact behaviour. **Proof** names the evidence artifact (this capability is ordinary; its strength rule reuses theorems proven in `hybrid-signatures`). **Verify** gives the command whose result decides "done". Change sets and bundles travel as TSP messages between VIDs (adr:0020); the transport itself is M3, and nothing here opens an HTTP endpoint.

## 1. Prerequisites outside this repository

- [x] 1.1 PREREQUISITE, owner tiramemsu maintainer, outside this repository: write, land and archive `add-filtered-export` in `../tiramemsu` (`export_changes` restricted to a named-graph set, default graph excluded, spanning closures excluded and reported, on SQLite and redb); record the commit here. Landed: `add-filtered-export` and `fix-filtered-export-membership` in `../tiramemsu`, pinned at `61f78207e26afb9b6a7cc43c14038513100a10a5`.
  - **Spec:** Proposal prerequisite P1; behaviour as `[[openspec:tiramemsu-contract#Filtered export is exact]]` requires.
  - **Proof:** n/a (prerequisite) — evidence: `../tiramemsu/openspec/changes/archive/*-add-filtered-export/` and the commit hash recorded in this task.
  - **Verify:** `ls ../tiramemsu/openspec/changes/archive | grep -c add-filtered-export` → 1; `git -C ../tiramemsu merge-base --is-ancestor <commit> HEAD` → exit 0.
- [x] 1.2 PREREQUISITE, owner tiramemsu maintainer, outside this repository: write, land and archive `add-signed-bundle-v2` in `../tiramemsu` (`tiramemsu-signed-bundle/2`, `alg` registry with `Ed25519+ML-DSA-65`, `/1` unchanged); record the commit here. Landed: `add-signed-bundle-v2`, contained in the same pin `61f78207e26afb9b6a7cc43c14038513100a10a5`.
  - **Spec:** Proposal prerequisite P2; behaviour as `[[openspec:tiramemsu-contract#Composite signed bundles]]` requires.
  - **Proof:** n/a (prerequisite) — evidence: archived change folder and recorded commit.
  - **Verify:** `ls ../tiramemsu/openspec/changes/archive | grep -c add-signed-bundle-v2` → 1; the recorded commit contains both P1 and P2: `git -C ../tiramemsu log --oneline <commit> | grep -cE 'filtered-export|signed-bundle-v2'` → ≥ 2.
- [x] 1.3 Confirm `m0-toolchain` and `m0-hybrid-crypto` are archived.
  - **Spec:** M0 sequence: composite signatures and `ProofTooWeak` come from `hybrid-signatures`.
  - **Proof:** n/a — evidence: archived change folders.
  - **Verify:** `ls openspec/changes/archive | grep -cE 'm0-toolchain|m0-hybrid-crypto'` → 2.

## 2. Contract crate

- [x] 2.1 Create `crates/cz-tiramemsu-contract` (`publish = false`) depending on tiramemsu by the commit recorded in 1.1/1.2; add the git source to `deny.toml`; test that both archived changes are present.
  - **Spec:** `[[openspec:tiramemsu-contract#Pinned tiramemsu commit#Revision without the prerequisites]]`. `tiramemsu = { git = "…", rev = "<40-hex>" }`; a test asserts the presence of the P1 API (`export_changes` with a named-graph filter) and the P2 API (`/2` envelope with `alg`), failing with a message naming the missing change.
  - **Proof:** n/a (ordinary) — evidence: `tests/prerequisites.rs`.
  - **Verify:** `cargo test -p cz-tiramemsu-contract prerequisites` → pass; `cargo deny check sources` → ok; `grep -E 'rev *= *"[0-9a-f]{40}"' crates/cz-tiramemsu-contract/Cargo.toml` → one match.
- [x] 2.2 Fixture builder: files on SQLite and redb with G1 (node), G2 (owner), default-graph statements and a closure spanning G1/G2.
  - **Spec:** Fixture for every scenario of `[[openspec:tiramemsu-contract#Filtered export is exact]]` and `…#Filtered merge reproduces the partition`: G1 changed in transactions 51 and 53, G2 in 52, a spanning closure, retractions of each kind, statements with valid times in the past.
  - **Proof:** n/a — evidence: `tests/fixtures.rs` builder, parameterized by backend.
  - **Verify:** `cargo test -p cz-tiramemsu-contract fixture_sanity` → both backends build identical (canonical id, content, valid time, retracted) sets.
- [x] 2.3 Filtered export tests: exact event set, default graph excluded, spanning closure excluded and reported, incremental cursor `(50, 53]`.
  - **Spec:** `[[openspec:tiramemsu-contract#Filtered export is exact]]` scenarios Owner-custody graph excluded, Closure spanning two graphs, Incremental cursor. Export for `{G1}` from `since_t = 50` → range `(50, 53]`, G1 events of 51 and 53 only, the spanning closure id in the report, zero G2 or default-graph statements.
  - **Proof:** n/a (ordinary) — evidence: contract tests `filtered_export_*` (confidentiality of owner custody, adr:0003).
  - **Verify:** `cargo test -p cz-tiramemsu-contract filtered_export` → pass on sqlite and redb.
- [x] 2.4 Filtered merge tests: (canonical id, content, valid time, retracted, kind) set equality; valid-time as-of reads at boundaries; `tm:mergedFrom` to the origin transaction; receiver transaction time; failed merge keeps the cursor.
  - **Spec:** `[[openspec:tiramemsu-contract#Filtered merge reproduces the partition]]` scenarios Round trip, Origin transaction kept, Failed merge keeps the cursor. Transaction axis: the receiver's own merge transaction; valid axis: unchanged from the source; cursor advances to `last_t` only on commit.
  - **Proof:** n/a (ordinary) — evidence: contract tests `filtered_merge_*`.
  - **Verify:** `cargo test -p cz-tiramemsu-contract filtered_merge` → pass on sqlite and redb, including the seeded commit-time failure leaving the cursor unchanged.
- [x] 2.5 Signed bundle tests: `/2` composite with each half corrupted; `/1` compatibility on tiramemsu's corpus.
  - **Spec:** `[[openspec:tiramemsu-contract#Composite signed bundles]]` scenarios v2 with one bad half, v1 still verifiable. Corrupted ML-DSA-65 or Ed25519 half → `SignatureInvalid`; `/1` corpus envelope → verifies with the same key id.
  - **Proof:** acceptance of both halves rests on `composite_needs_both` (m0-hybrid-crypto); here — evidence: contract tests `signed_bundle_*`.
  - **Verify:** `cargo test -p cz-tiramemsu-contract signed_bundle` → pass.

## 3. Bundle acceptance (cz-crypto::bundle)

- [x] 3.1 `accept_bundle`: key-driven acceptance per design D3; `ProofTooWeak` for downgraded envelopes from composite signers; `classical` tag for legacy peers.
  - **Spec:** `[[openspec:tiramemsu-contract#Bundle signatures are never downgraded#Classical envelope from a composite signer]]`. `accept_bundle(env: &Envelope, signer: &SignerKey) -> Result<Verified, BundleError>`: composite signer → only `/2` with `alg = "Ed25519+ML-DSA-65"`, else `ProofTooWeak`; classical signer → `/1` accepted, `Verified { strength: Classical }`.
  - **Proof:** the strength order reuses `accept_respects_order` (m0-hybrid-crypto); n/a otherwise — evidence: unit tests over every (signer kind × envelope version × alg) combination.
  - **Verify:** `cargo test -p cz-crypto bundle::accept` → the 2 × 3 combination table passes.
- [x] 3.2 `sign_bundle`: always `/2` composite.
  - **Spec:** `[[openspec:tiramemsu-contract#Bundle signatures are never downgraded#Credenza's own bundles]]`. `sign_bundle(changes, key: &CompositeSecretKey) -> Envelope` with `version = 2`, `alg = "Ed25519+ML-DSA-65"`; there is no API taking a classical-only key.
  - **Proof:** n/a (ordinary) — evidence: test plus API inspection.
  - **Verify:** `cargo test -p cz-crypto bundle::sign` → envelope version 2 and composite `alg`; `cargo public-api -p cz-crypto | grep -c 'fn sign_bundle'` → 1, with a `CompositeSecretKey` parameter.
- [x] 3.3 Tests: classical envelope from a composite signer; Credenza's own bundles are `/2` composite.
  - **Spec:** both scenarios of `[[openspec:tiramemsu-contract#Bundle signatures are never downgraded]]`, run against the pinned tiramemsu verifier (integration, not mocks).
  - **Proof:** n/a — evidence: `crates/cz-tiramemsu-contract/tests/downgrade.rs`.
  - **Verify:** `cargo test -p cz-tiramemsu-contract downgrade` → pass.
- [x] 3.4 Fuzz target for bundle envelope decoding; register it in `fuzz/parsers.toml`.
  - **Spec:** `[[openspec:build-toolchain#Parsers are fuzzed]]` for `decode_bundle_envelope`.
  - **Proof:** n/a — evidence: `fuzz/fuzz_targets/bundle_envelope.rs`.
  - **Verify:** `scripts/pin-check` → parser coverage ok; `cargo +nightly fuzz run bundle_envelope -- -max_total_time=60` → no crash.

## 4. Annotations

- [x] 4.1 Annotate `accept_bundle`/`sign_bundle` and the contract crate with `@tg: implements:: [[openspec:tiramemsu-contract#<Requirement>]]`.
  - **Spec:** all 5 requirements of `tiramemsu-contract`.
  - **Proof:** n/a — evidence: `implements` edges.
  - **Verify:** `tg trace tiramemsu-contract --gaps` → no unimplemented requirement.
- [x] 4.2 Annotate every scenario's test with `@tg: verifies:: [[openspec:tiramemsu-contract#<Requirement>#<Scenario>]]` {level: integration}.
  - **Spec:** all 11 scenarios of `specs/tiramemsu-contract/spec.md`.
  - **Proof:** n/a — evidence: `verifies` edges with `level: integration`.
  - **Verify:** `tg trace tiramemsu-contract --gaps` → no unverified scenario; `tg edges --type verifies | grep -c 'openspec:tiramemsu-contract#'` → ≥ 11.

## 5. Docs and typed graph

- [x] 5.1 Add the `tiramemsu-contract` section to `tg.md/architecture.md` and its `openspec:` frontmatter.
  - **Spec:** config rule "update the lat.md section that explains each capability".
  - **Proof:** n/a.
  - **Verify:** `tg section "architecture#tiramemsu-contract"` → found; `grep -A3 '^openspec:' tg.md/architecture.md | grep tiramemsu-contract` → match.
- [x] 5.2 Record D1–D3 as `type: Decision` sections with options and `motivated_by::` edges; record `[[constraints#Peer sync is file-wide]]` as lifted for named graphs by P1 (update the constraint's text with the pinned commit).
  - **Spec:** config design and tasks rules on decisions and constraints.
  - **Proof:** n/a.
  - **Verify:** `tg section "constraints#Peer sync is file-wide"` → text names the pinned commit; `tg ontology check` → passes.
- [x] 5.3 Run `tg check`, `tg ontology check`, `tg trace tiramemsu-contract --gaps`; close every gap.
  - **Spec:** config final tg rule.
  - **Proof:** n/a.
  - **Verify:** `tg check && tg ontology check && tg trace tiramemsu-contract --gaps` → all pass, gap list empty.

## 6. Final gate

- [x] 6.1 `openspec validate m0-tiramemsu-contract --strict` passes.
  - **Spec:** OpenSpec format rules for this change.
  - **Proof:** n/a.
  - **Verify:** `openspec validate m0-tiramemsu-contract --strict` → `Change 'm0-tiramemsu-contract' is valid`.
- [x] 6.2 `scripts/ci.sh` green on macOS arm64 and Linux x86_64.
  - **Spec:** `[[openspec:build-toolchain#Single CI entry point]]`.
  - **Proof:** n/a.
  - **Verify:** `scripts/ci.sh` → exit 0 on both runners (workflow run URLs recorded in the PR).
  - **Status:** local macOS arm64 `scripts/ci.sh` exit 0; GitHub `ci` run on pull request #1 (commit `9fee642`) succeeded on `macos-15` and `ubuntu-24.04`: https://github.com/Volland/credenza/actions/runs/53311076115
- [x] 6.3 Update the proposal's prerequisite table with the landed commits.
  - **Spec:** proposal prerequisites P1, P2.
  - **Proof:** n/a.
  - **Verify:** `grep -cE '[0-9a-f]{40}' openspec/changes/m0-tiramemsu-contract/proposal.md` → ≥ 1.
