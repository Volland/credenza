# Design

## Context

See proposal.md (Why). The binding decision is ADR 0004; the constraint is that JSON-LD contexts must never be fetched at run time. Layout, lints and the wasm32 build come from `m0-toolchain`.

## Goals / Non-Goals

**Goals:**
- Same bytes from the same document, offline, on native and wasm32.
- Bounded work on any input.

**Non-Goals:**
- Proof verification and projection (M1).

## Decisions

### D1. Pin manifest separate from the context store

- motivated_by:: [[constraints#JSON-LD context resolution]] {weight: primary}

```rust
pub trait ContextStore { fn get(&self, url: &str) -> Option<&[u8]>; }      // bytes only
pub struct PinManifest { /* url -> sha256(raw bytes) */ }                   // compiled in or signed
pub fn expand(doc: &[u8], store: &dyn ContextStore, pins: &PinManifest, limits: &Limits)
    -> Result<Dataset, JsonLdError>;
```

The hash covers the raw bytes of the context document as stored. Built-in contexts (VC v2, DI, Credenza's own) ship in a compiled-in manifest; M1 can pass an additional manifest signed by the owner (a protocol or policy record).

<option id="separate-manifest" outcome="chosen">

Hashes live outside the store. Tampering with the store cannot also update the pin.

</option>

<option id="store-with-hashes" outcome="rejected">

The store returns `(bytes, hash)`. Whoever can modify a document can also rewrite its hash, so the check proves nothing.

</option>

### D2. Limits

- motivated_by:: [[constraints#WebAssembly host limits]]

`Limits { max_bytes: 1 MiB, max_depth: 64, max_contexts: 16, max_quads: 100_000, max_hndq_calls: 10_000 }` (defaults; callers may lower or raise them). Byte and depth limits are enforced while parsing; the quad limit while expanding; `max_hndq_calls` counts Hash N-Degree Quads invocations in RDFC-1.0 and aborts with `CanonicalizationLimit`, as the RDFC-1.0 specification recommends for poison datasets.

<option id="explicit-limits" outcome="chosen">

Explicit, injectable limits with defaults sized for credentials and messages.

</option>

<option id="timeouts" outcome="rejected">

Wall-clock timeouts: core crates have no clock (adr:0018), and timeouts are not deterministic across targets.

</option>

### D3. Spike S1, JSON-LD on wasm32

- Candidates: `json-ld` (with `rdf-types`) for expansion; `rdf-canon` or `ssi-rdf` for RDFC-1.0.
- Exit criteria:
  - the W3C JSON-LD expansion tests in our profile pass (no remote documents, pinned contexts only)
  - the W3C RDFC-1.0 test suite passes, including its poison-dataset tests under `max_hndq_calls`
  - the crates build for `wasm32-unknown-unknown`
  - output and errors are byte-identical between native and wasm32 on the corpus
  - no HTTP loader is compiled in (checked by `cargo tree -e features`)
  - the canonicalizer exposes, or can be wrapped to enforce, an HNDQ call bound.
- Fallback: implement RDFC-1.0 ourselves (a well-specified algorithm with a full test suite) and keep the expansion crate. An ADR amending adr:0004 is written only if the decision itself changes.

### D4. Pinned specifications

_To be filled by task 1.1: JSON-LD 1.1 API test-suite commit, RDFC-1.0 test-suite commit, Data Integrity EdDSA Cryptosuites v1.0 URL and date._

## Risks / Trade-offs

- **JSON-LD crates fail S1.** → Fallback in D3. M1's ingest of Data Integrity credentials slips; everything else continues.
- **Limits reject legitimate large credentials.** → Defaults are parameters; M1 policy can raise them per protocol.
- **Native/wasm drift through floating-point or hash-map order** in a dependency. → Byte-identity test over the whole corpus on every CI run.

## Migration Plan

Greenfield; no migration. Rollback means reverting the change.

## Open Questions

- None blocking.

## Spike results

_To be filled by task 2.x._
