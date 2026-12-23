# m1-protocols-grants-policy: implementation notes

Decisions taken while implementing, with their reasons.

## N1. SHACL cases vendored by subset (task 1.2)

`crates/cz-protocol/tests/shacl/` holds 23 core cases of `w3c/data-shapes` at commit
`81ce3541fe862689146945a6b65abb50f60f2b00`: every case of `data-shapes-test-suite/tests/core` whose
shapes use only the closed subset, plus cases that pick focus nodes with `sh:targetNode`. Only the
test harness understands `sh:targetNode`; install still refuses it as `UnsupportedShape`, because
the subset targets by class. Sequence and other complex paths, and every other constraint, are
left out. The W3C Software and Document License is vendored beside them.

## N2. Built on the archived m1-storage-ingest (task 1.1)

`m1-storage-ingest` is archived as `2026-12-23-m1-storage-ingest`. Its as-built notes (archive
`notes.md` N4–N10) fix the APIs this change builds on: `cz_ingest::CompiledInputs` and the JSON
`Inputs` of the facade are what task 5.13 replaces.
