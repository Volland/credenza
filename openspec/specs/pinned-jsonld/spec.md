# pinned-jsonld Specification

## Purpose

Defines deterministic, offline, bounded JSON-LD expansion and RDF Dataset Canonicalization with contexts pinned by content hash, so that the relay and the embedded core produce identical graphs and proofs from the same document, and an attacker-supplied document cannot exhaust either (adr:0004).

## Requirements

### Requirement: Contexts are pinned by hash
Expansion SHALL resolve each `@context` URL only through a context store, and SHALL accept a stored document only when the SHA-256 of its raw bytes equals the hash recorded for that URL in a pin manifest held separately from the store (compiled in, or a signed manifest passed by the caller); otherwise it SHALL fail with `ContextMismatch` naming the URL.

#### Scenario: Tampered context
- **WHEN** a context document in the store is modified after pinning
- **THEN** expansion fails with `ContextMismatch` naming the URL

#### Scenario: Store rewrites its own hash
- **WHEN** a context document in the store is modified and the store's own recorded hash is updated to match, but the pin manifest is unchanged
- **THEN** expansion fails with `ContextMismatch` naming the URL

### Requirement: Unknown contexts are rejected
Expansion SHALL fail with `UnknownContext` for a context URL absent from the pin manifest, and SHALL never perform network access.

#### Scenario: Remote context
- **WHEN** a document references a context URL that is not pinned
- **THEN** expansion fails with `UnknownContext` and no request is made

### Requirement: Inputs are bounded
Expansion SHALL fail with `InputTooLarge`, before doing work proportional to the excess, when a document exceeds the configured limits on bytes, JSON nesting depth, number of contexts or number of produced quads; the limits SHALL be parameters with documented defaults.

#### Scenario: Deeply nested document
- **WHEN** a document nests JSON objects deeper than the configured depth limit
- **THEN** expansion fails with `InputTooLarge` naming the depth limit

#### Scenario: Oversized document
- **WHEN** a document is larger than the configured byte limit
- **THEN** expansion fails with `InputTooLarge` without parsing the remainder

### Requirement: Canonicalization is bounded
RDFC-1.0 canonicalization SHALL fail with `CanonicalizationLimit` when the number of Hash N-Degree Quads invocations exceeds a configured bound, so that poison datasets terminate in bounded time.

#### Scenario: Poison dataset
- **WHEN** a dataset built to make Hash N-Degree Quads blow up exponentially is canonicalized with the default bound
- **THEN** canonicalization fails with `CanonicalizationLimit` within the CI test timeout

### Requirement: Expansion conformance
Expansion SHALL pass the W3C JSON-LD 1.1 expansion tests that use no remote documents beyond pinned contexts, with the list of excluded tests and the reason for each committed.

#### Scenario: Test suite run
- **WHEN** the expansion test suite runs
- **THEN** every included test passes

### Requirement: Canonicalization conformance
RDFC-1.0 canonicalization SHALL pass the W3C RDF Dataset Canonicalization test suite and SHALL produce the canonical N-Quads that `eddsa-rdfc-2022` signs, using the W3C Data Integrity EdDSA Cryptosuites v1.0 Recommendation pinned in design.

#### Scenario: Data Integrity vector
- **WHEN** the `eddsa-rdfc-2022` example credential of the pinned specification is canonicalized
- **THEN** the canonical N-Quads and their hash equal the published ones

### Requirement: Native and wasm32 agree
For every document of the conformance corpus, expansion and canonicalization SHALL produce byte-identical output on native and wasm32 builds, including the same error for every document that fails.

#### Scenario: Cross-target corpus
- **WHEN** the corpus is processed natively and under a wasm32 runner
- **THEN** every output or error pair is identical
