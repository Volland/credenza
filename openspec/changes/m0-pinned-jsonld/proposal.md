# Proposal

## Why

ADR 0004 stores each message as an immutable record whose verified JSON-LD is projected into a named graph, with contexts pinned and proofs checked at ingest. The relay and the embedded core must produce the same graph and the same canonical bytes from the same document, offline, on native and wasm32, or proofs verified in one place fail in the other. JSON-LD on wasm32 is the riskiest unknown of M0 (adr:0015). Canonicalization is also an attack surface: RDFC-1.0 has inputs that take exponential time, and ingest runs on attacker-supplied documents.

## What Changes

- **`cz-jsonld`.** Pinned-context JSON-LD expansion and RDFC-1.0 canonicalization with no network access, a pin manifest separate from the context store, input limits and a canonicalization work bound; identical output on native and wasm32.
- **Spike S1.** Choose the expansion and canonicalization crates against exit criteria; fall back to our own RDFC-1.0 if needed.

## M0 sequence

Third of five M0 changes, in parallel with `m0-hybrid-crypto`: `m0-toolchain` → `m0-authz-model` → **`m0-pinned-jsonld`** / `m0-hybrid-crypto` → `m0-tiramemsu-contract`. Depends only on `m0-toolchain`.

## Trust assumption

Not applicable to stored data in this change: nothing is stored. `cz-jsonld` processes plaintext documents wherever it runs; on the relay that is only node-custody content (adr:0003).

## Capabilities

### New Capabilities

- `pinned-jsonld`: deterministic, offline, bounded JSON-LD expansion and RDFC-1.0 canonicalization with pinned contexts. Ordinary capability: correctness comes from the W3C test suites and native/wasm agreement, because a Lean model of JSON-LD is out of scope.

### Modified Capabilities

None.

## Impact

**ADRs realized:** adr:0004 (the JSON-LD half). If S1 changes the decision, an ADR amending adr:0004 is added in this change.

**Docs (tg.md):**
- `[[decisions#Record plus projection]]`.
- New `pinned-jsonld` section in `tg.md/architecture.md`.

**Binding constraints:**
- `[[constraints#JSON-LD context resolution]]`
- `[[constraints#W3C Verifiable Credentials and Data Integrity]]`
- `[[constraints#WebAssembly host limits]]`

**Requirements added:**
- `[[openspec:pinned-jsonld#Contexts are pinned by hash]]`, `[[openspec:pinned-jsonld#Unknown contexts are rejected]]`, `[[openspec:pinned-jsonld#Inputs are bounded]]`, `[[openspec:pinned-jsonld#Canonicalization is bounded]]`, `[[openspec:pinned-jsonld#Expansion conformance]]`, `[[openspec:pinned-jsonld#Canonicalization conformance]]`, `[[openspec:pinned-jsonld#Native and wasm32 agree]]`

**Code:** fills `crates/cz-jsonld`; adds the W3C test suites as pinned test data.

**Prerequisites outside this repository:**

| # | What | Owner | Proof of landing |
|---|---|---|---|
| P7 | W3C JSON-LD 1.1 API test suite and RDF Dataset Canonicalization test suite at pinned commits; W3C Data Integrity EdDSA Cryptosuites v1.0 | W3C | commit hashes and spec URL/date pinned in `design.md` |

**Dependencies:** a JSON-LD processor and an RDFC-1.0 implementation chosen by S1 (candidates: `json-ld` with `rdf-types`; `rdf-canon` or `ssi-rdf`), `sha2`; pinned exactly.

**Rollback:** greenfield; revert the change.

## Non-goals

- Verifying Data Integrity proofs on credentials, and projection into tiramemsu: M1 ingest.
- Compaction, framing, and JSON-LD remote document loading: never in the core.
- A Lean model of JSON-LD or RDFC-1.0.
