---
status: accepted
date: 2026-12-22
decision-makers: [Volodymyr Pavlyshyn]
---
# The ingest pipeline is the single enforcement path for protocol rules

## Context and Problem Statement

ADR 0005 lowers protocol types, `$actions`, shapes and predicates to "one enforcement path: tiramemsu commit-time constraints". The product specification enforces them in the ingest pipeline instead: `decide` and `route` from the proven Lean model, issuer proofs and the shapes step all run before the commit. Commit-time constraints in tiramemsu cannot call `decide`, resolve keys or verify signatures. Statements merged by owner-sync do not pass through ingest, so as specified they would never be checked.

This record amends adr:0005 (where the compiled rules are enforced). It keeps adr:0005's layering, compilation and protocol identity as written.

## Considered Options

<option id="pipeline-and-merge-recheck" outcome="chosen">

The ingest pipeline is the single enforcement path. Every write to an owner store goes through it, and owner-sync re-runs the same compiled checks on every merged statement before the merge commits.

</option>

<option id="pipeline-and-commit-constraints" outcome="rejected">

Keep ADR 0005 literally: also install the compiled shape and custody rules as tiramemsu commit-time constraints. That needs constraint support in tiramemsu (a new prerequisite), and the same rules would have two encodings that could drift.

</option>

<option id="defer" outcome="rejected">

Leave the question open until `m3-sync`. Protocol definitions carved in M1 would then rest on an ADR the specs do not follow.

</option>

## Decision Outcome

Chosen option: "pipeline-and-merge-recheck". The rules the Lean model proves are the rules that run, in one place. Merges, the only writes that bypass ingest, get an explicit re-check.

- amends:: [[adr:0005]]

### Consequences

<consequence kind="good">

One encoding of every rule, the one the oracle compares with Lean.

</consequence>

<consequence kind="bad">

No storage-level backstop: a bug that writes to tiramemsu directly, outside `cz-ingest`, is caught only by the "Ingest is the only write path" tests.

</consequence>

<consequence kind="risk">

`m3-sync` must add the merge re-check requirement. Until it is carved, the requirement lives as a tagged open question in `product-spec`.

</consequence>

## More Information

Decided by the owner on 2026-12-22, when carving `m1-protocols-grants-policy` (product-spec task 3.2).
