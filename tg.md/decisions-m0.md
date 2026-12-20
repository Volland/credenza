---
type: Decision
status: accepted
date: 2026-12-19
---
# M0 toolchain decisions

Design decisions D1–D5 of the `m0-toolchain` change: how the repository is laid out and gated.

## Repository layout

One repository holds the Rust workspace, the Lean project, the specs and the oracle corpus, so a spec change and its proof land in one commit.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}

<option id="mono-repo" outcome="chosen">

One repository: the theorem index, the specs and the oracle corpus change together.

</option>

<option id="split-repos" outcome="rejected">

Separate Lean and Rust repositories, as tiramemsu and lean-tiramemsu are: every spec change would need two coordinated commits.

</option>

## Lint and safety baseline

Lints live in `[workspace.lints]`: `unsafe_code` forbidden and clippy `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `print_stdout` denied outside tests.

- motivated_by:: [[decisions#Rust engineering baseline]] {weight: primary}
- motivated_by:: [[decisions#Language bindings]] {note: "generated-unsafe exemption for binding crates"}

<option id="workspace-lints" outcome="chosen">

Workspace-level lints that every crate inherits with `lints.workspace = true`, checked by the pin check.

</option>

<option id="per-crate-attrs" outcome="rejected">

`#![deny(...)]` attributes per crate: easy to forget in a new crate and not checkable without parsing Rust.

</option>

## Supply chain and pins

`cargo deny` with an allowlist of licenses and sources, plus a pin check for what it cannot do: Lake revisions, lint inheritance and advisory-ignore expiries.

- motivated_by:: [[decisions#Rust engineering baseline]] {weight: primary}

<option id="script-pin-check" outcome="chosen">

A Python pin check in `scripts/`, run first in `scripts/ci.sh`, with a seeded fixture per failure.

</option>

<option id="deny-only" outcome="rejected">

`cargo deny` alone: it cannot check Lake manifests, lint inheritance or ignore expiries.

</option>

## Parser-fuzzing registry

Every public `parse_*`, `decode_*` or `from_bytes*` function of a core crate is listed in `fuzz/parsers.toml` with a cargo-fuzz target, run nightly for a bounded time.

- motivated_by:: [[decisions#Rust engineering baseline]] {weight: primary}

<option id="registry" outcome="chosen">

A name-convention registry: mechanical, cheap and reviewable in one file.

</option>

<option id="review-checklist" outcome="rejected">

A review checklist item: not mechanically checkable, so it decays.

</option>

## Proof policy

`policy-check`, ported from lean-tiramemsu with its rule identifiers, plus `index-mentions-model` so an indexed theorem must be about the verified model.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}

<option id="port-policy" outcome="chosen">

Port the existing checker: its rules are already self-tested in lean-tiramemsu.

</option>

<option id="lake-lint" outcome="rejected">

Lean linters and `#print axioms` in scripts: they check axioms but not module designation, imports, overrides or the index.

</option>
