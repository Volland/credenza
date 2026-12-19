# Design

## Context

See proposal.md (Why). The binding decisions are ADRs 0017 and 0018, summarized in `tg.md/decisions.md`. This design fixes the repository layout every M0 change builds into and the proof policy that decides when a requirement counts as proven.

Prior art reused from `../lean-tiramemsu`: the proof-policy checker and its rule identifiers, the `Machine-checked` scenario convention, `policy/theorem-index.toml`, the verified-module list and the Lean v4.34.0 / Mathlib pin. From `../tiramemsu`: the Rust 1.91.1 pin.

## Goals / Non-Goals

**Goals:**
- One command, `scripts/ci.sh`, that decides whether a commit is acceptable, the same locally and in CI.
- A proof policy under which "proven" means a machine-checked theorem about the definitions the oracle runs.

**Non-Goals:**
- Any authorization, crypto or JSON-LD logic.

## Decisions

### D1. Repository layout

```
Cargo.toml                 workspace, resolver 3, edition 2024, rust-version 1.91.1
rust-toolchain.toml        channel 1.91.1, components clippy rustfmt, target wasm32-unknown-unknown
clippy.toml  deny.toml  rustfmt.toml
fuzz/parsers.toml          registry of untrusted-input parsers and their fuzz targets
crates/
  cz-model/                serde types mirroring Lean structures (no logic)
  cz-authz/                decide, route, visible: pure, no I/O, wasm32
  cz-crypto/               composite signatures, X-Wing seal, multikey, JCS, KATs
  cz-jsonld/               pinned-context expansion + RDFC-1.0
  cz-oracle/               differential harness
  cz-tiramemsu-contract/   integration tests against pinned tiramemsu (added by m0-tiramemsu-contract)
lean/
  lean-toolchain           leanprover/lean4:v4.34.0
  lakefile.lean            Mathlib 5ed2965256430c3649e86755f9576b54eca72435 (proofs only)
  src/Credenza/            verified models (Init + Std only)
  CredenzaProofs/          theorems (may import Mathlib)
  tools/Oracle/            JSON codec + `cz-oracle` exe (added by m0-authz-model)
  tools/Policy/            `policy-check` exe, fixtures
  policy/                  verified-modules.txt theorem-index.toml toolchain-imports.txt
scripts/ci.sh              single CI entry point
```

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}

<option id="mono-repo" outcome="chosen">

One repository. The model *is* the spec of this repository's code: one repository keeps the theorem index, the specs and the oracle corpus in one commit.

</option>

<option id="split-repos" outcome="rejected">

Separate repositories for Lean and Rust, as tiramemsu and lean-tiramemsu are. That suits a port of an existing system, but here every spec change would need two coordinated commits.

</option>

### D2. Lint and safety baseline

Workspace lints in `Cargo.toml` (`[workspace.lints]`), inherited by every crate: `unsafe_code = "forbid"`; clippy `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `print_stdout` denied, with `#[cfg(test)]` and `tests/` allowed by `clippy.toml` (`allow-unwrap-in-tests`, `allow-expect-in-tests`, `allow-panic-in-tests`, `allow-indexing-slicing-in-tests`).

- motivated_by:: [[decisions#Rust engineering baseline]] {weight: primary}

<option id="workspace-lints" outcome="chosen">

Workspace-level lints: one place to change, and a new crate cannot opt out silently (it must write `lints.workspace = true`, which the pin check verifies).

</option>

<option id="per-crate-attrs" outcome="rejected">

`#![deny(...)]` attributes in each `lib.rs`: easy to forget in a new crate and not checkable without parsing Rust.

</option>

### D3. Supply chain and pins

- `deny.toml`: advisories `deny`; licenses allowlist (MIT, Apache-2.0, BSD-2/3-Clause, ISC, Unicode-3.0, Zlib, CC0-1.0); sources: crates.io plus pinned git revisions listed by name.
- Every `[advisories] ignore` entry is a table `{ id, reason }` followed by a comment `# expires: YYYY-MM-DD`. The pin check (a small script in `scripts/`) fails when the CI run's UTC date is past an expiry: `cargo deny` does not enforce expiries itself.
- The pin check also verifies: `Cargo.lock` committed and up to date (`cargo metadata --locked`), every crate has `lints.workspace = true`, every Lake manifest entry has an exact `rev`.

<option id="script-pin-check" outcome="chosen">

A shell/Python pin check in `scripts/`, run first in `ci.sh`.

</option>

<option id="deny-only" outcome="rejected">

Rely on `cargo deny` alone: it cannot check Lake manifests, lint inheritance or ignore expiries.

</option>

### D4. Parser-fuzzing registry

`fuzz/parsers.toml` lists `{ crate, function, target }`. A CI check (part of the pin check) lists public functions in core crates whose names start with `parse_`, `decode_` or `from_bytes` (using `cargo public-api` or rustdoc JSON) and fails when one is missing from the registry or a registered target does not exist. Nightly runs every target for a bounded time (default 5 minutes each).

<option id="registry" outcome="chosen">

Name-convention registry: mechanical, cheap, and reviewable in one file.

</option>

<option id="review-checklist" outcome="rejected">

A review checklist item: not mechanically checkable, so it decays.

</option>

### D5. Proof policy (`policy-check`)

Adapted from `../lean-tiramemsu/tools/Policy` (commit recorded per P6) with rule identifiers kept:
- no `sorryAx`; no project axioms
- theorem axioms within `propext`, `Classical.choice` and `Quot.sound` (so `Lean.ofReduceBool` and `Lean.trustCompiler` fail)
- verified modules: no `partial`, `unsafe` or `opaque`; `implemented_by`/`extern` only with `@[csimp]`; imports only Init, Std and verified modules
- no `native_decide`, `decide +native`, `bv_decide` (no allowlist)
- runtime import closure of `cz-oracle` (added in m0-authz-model) stays within verified modules plus `tools/Oracle`
- **theorem index**: strict for `openspec/specs/**`, report mode for active changes, `--change <name> --strict` before archive. New rule `index-mentions-model`: an indexed theorem's type must contain at least one constant declared in a verified module (`Expr.getUsedConstants` intersected with the verified modules' declarations), so a theorem unrelated to the model cannot mark a requirement proven.

The `Machine-checked` parser reads `#### Scenario: Machine-checked …` from both `openspec/specs/**/spec.md` and `openspec/changes/*/specs/**/spec.md`.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}

<option id="port-policy" outcome="chosen">

Port the existing checker: its rules are already self-tested in lean-tiramemsu.

</option>

<option id="lake-lint" outcome="rejected">

Rely on Lean linters and `#print axioms` in CI scripts: they check axioms but not module designation, imports, overrides or the index.

</option>

`index-mentions-model` is necessary but not sufficient: whether a theorem states the *whole* requirement is still a review question. The spec reviewer checks theorem statements against requirement text; the `m0-authz-model` design lists each theorem next to the clause it proves.

## Risks / Trade-offs

- **Lean build time in CI.** Mathlib is used only by `CredenzaProofs`. → Cache `.lake` and the Mathlib cache (`lake exe cache get`).
- **Porting drift from lean-tiramemsu.** → Pin the source commit (P6) and keep rule ids identical, so fixtures can be compared.
- **Public-API listing on stable Rust.** rustdoc JSON is unstable. → Use `cargo public-api` pinned, or fall back to a `syn`-based scan of `pub fn` in `src/`.

## Migration Plan

Greenfield; no migration. Rollback means reverting the change.

## Open Questions

- None blocking. The license allowlist may grow when `m0-hybrid-crypto` and `m0-pinned-jsonld` choose crates; each addition is reviewed in that change.
