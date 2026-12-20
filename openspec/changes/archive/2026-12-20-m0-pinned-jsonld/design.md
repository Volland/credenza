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
pub trait ContextStore { fn get(&self, url: &str) -> Option<Cow<'_, [u8]>>; } // bytes only; Cow since m0-bindings (host callbacks return owned bytes)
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

`Limits { max_bytes: 1 MiB, max_depth: 32, max_contexts: 16, max_quads: 100_000, max_hndq_calls: 10_000 }` (defaults; callers may lower or raise them). `max_depth` was 64 until S1 measured stack use: `json-ld` expands recursively at about 18 KiB of stack per object nesting level (optimized), so a 1 MiB stack, wasm32's default, overflows past depth 56; 32 leaves headroom, and credentials nest far less. The JSON-LD crates are optimized in dev builds too, since unoptimized they need about 100 KiB per level. Byte and depth limits are enforced while parsing; the quad limit while expanding; `max_hndq_calls` counts Hash N-Degree Quads invocations in RDFC-1.0 and aborts with `CanonicalizationLimit`, as the RDFC-1.0 specification recommends for poison datasets.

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

Pinned 2026-12-20 (task 1.1); also in `crates/cz-jsonld/tests/suites/PINS`, and each suite is a shallow git submodule under `crates/cz-jsonld/tests/suites/` at its commit.

| Specification | Pin |
|---|---|
| JSON-LD 1.1 API test suite | `w3c/json-ld-api` @ `fd4f7eb41f679fb73a54923143c473c3a1d06093` (2026-11-18) |
| RDF Dataset Canonicalization (RDFC-1.0) test suite | `w3c/rdf-canon` @ `5ffaaa13c0e19a2a2f9e60d0ecd9efaf3edab633` (2026-11-14) |
| Data Integrity EdDSA Cryptosuites v1.0 | W3C Recommendation 15 May 2025, `https://www.w3.org/TR/2025/REC-vc-di-eddsa-20250515/` |

## Risks / Trade-offs

- **JSON-LD crates fail S1.** → Fallback in D3. M1's ingest of Data Integrity credentials slips; everything else continues.
- **Limits reject legitimate large credentials.** → Defaults are parameters; M1 policy can raise them per protocol.
- **Native/wasm drift through floating-point or hash-map order** in a dependency. → Byte-identity test over the whole corpus on every CI run.
- **Policy gaps in the chosen crates' own dependencies** (found in implementation, after S1). `json-ld` 0.21 pulls `im` 15 (MPL-2.0+) through `linked-data`, and `chrono/clock` through `xsd-types`; `cz-jsonld` cannot switch either off. → Minimal forks in `third_party/` via `[patch.crates-io]` (decision 2026-12-20: "patch both"): `linked-data` uses std `HashSet`, `xsd-types` drops chrono's clock and its `now` constructors. Neither path is reached by expansion. Each fork's `PATCHES.md` holds the diff; upstream issue drafts are in `upstream/`. Three "unmaintained" advisories under `json-ld` (`proc-macro-error`, `smallstr`, `chrono`) are ignored in `deny.toml` until 2027-06-30.

## Migration Plan

Greenfield; no migration. Rollback means reverting the change.

## Open Questions

- None blocking.

## Spike results

### S1, JSON-LD and RDFC-1.0 crates (2026-12-20)

Spike `spikes/s1` (the spikes workspace): one crate per candidate (`spike-s1-json-ld`, `spike-s1-rdf-canon`, `spike-s1-ssi-rdf`) and a runner (`spike-s1`) that runs the suites pinned in D4 from their submodules, offline. Rust 1.91.

**Builds and loaders (task 2.1).** `cargo build --locked --target wasm32-unknown-unknown -p spike-s1-<c>`; `cargo tree -e features --target wasm32-unknown-unknown | grep -E 'reqwest|hyper|ureq'`.

| Crate | Version | wasm32 | HTTP loader features |
|---|---|---|---|
| `json-ld` (+ `rdf-types` 0.22.5), default features off | 0.21.4 | ok | none (`reqwest` is an off-by-default feature) |
| `rdf-canon` (+ `oxrdf` 0.2.4, `oxttl` 0.1.8) | 0.15.3 | ok with `getrandom` 0.2's `custom` backend selected and left unregistered; without a backend, fails | none |
| `ssi-rdf` | 0.1.1 | fails (`getrandom` 0.2 through `linked-data` → `im`, and `ssi-crypto`) | none |

`getrandom` 0.2 reaches `rdf-canon` through `oxrdf`'s `rand`, used only by `BlankNode::default()`; canonicalization and N-Quads parsing never call it (in `rdf-canon` it appears only in tests; `oxttl` calls it for Turtle/N3 anonymous nodes). Selecting the `custom` backend without registering one therefore keeps randomness and JavaScript out of the wasm32 build with no `unsafe` (registering needs `#[no_mangle]`, which `unsafe_code = "forbid"` refuses): the unreachable call is dropped at link time, and a reachable one would surface as a missing import. The canonicalization tests below pass on wasm32 this way. With default features, `json-ld` 0.21 itself pulls `getrandom` (correcting m0-hybrid-crypto S3, which built it with defaults); with them off it does not. `json-ld` 0.23 needs Rust 1.96.

**Suites (task 2.2).** `cargo test --release --locked -p spike-s1 -- --nocapture suites`:

```
expansion json-ld 0.21.4: 378/380 passed (22 rejected under another error code), 9 skipped
rdfc rdf-canon 0.15.3: 86/86 passed (0 rejected under another error code), 0 skipped
rdfc ssi-rdf 0.1.1: 62/63 passed (0 rejected under another error code), 23 skipped
```

- *Expansion profile:* the loader serves only the suite's own files, mounted at its base IRI (standing in for pinned contexts); the 9 JSON-LD 1.0-only tests are skipped. Every negative test is rejected; 22 are rejected under a less specific W3C code (mostly `invalid context entry`), which counts as a pass (decision 2026-12-20: "reject = pass"; Credenza reports one invalid-document error). Two fail: `#t0122` is non-normative and its expected output (`"@id": null`) is not valid expanded JSON-LD; `#t0131` (an `@reverse` term with a property-based `@index` container) expands wrongly, a `json-ld` 0.21 bug. Both go on the exclusion list of task 4.1 with these reasons, and `cz-jsonld` rejects the `#t0131` construct rather than mis-expanding it.
- *RDFC-1.0:* `rdf-canon` passes every evaluation, map and negative test with `hndq_call_limit = 10_000`, including the poison datasets: tests 044–046 complete within the limit as the suite expects, and the negative poison test 074 stops with `HndqCallLimitExceeded`. The bound is a built-in option (`CanonicalizationOptions::hndq_call_limit`), so `max_hndq_calls` maps onto it directly. SHA-384 tests pass too (`canonicalize_quads_with::<Sha384>`, needed by `mldsa65-rdfc-2024`).
- `ssi-rdf` fails `#test060c` (N-Quads escaping), supports SHA-256 only and has no HNDQ bound: its negative poison test would not terminate and is skipped.
- *Native/wasm32:* `spikes/s1/rdf-canon/tests/wasm.rs` canonicalizes a cyclic dataset and bounds the poison dataset identically on both targets; m0-hybrid-crypto S3 ran `json-ld` to-RDF plus `rdf-canon` end to end on wasm32 (both Data Integrity proofs verify). The full byte-identity corpus is task 4.3.
- *Stack depth (implementation):* `json-ld` expands recursively, about 18 KiB of stack per object nesting level optimized (about 100 KiB unoptimized). On a 1 MiB stack (wasm32's default) the deepest object nesting that expands is 56, arrays 128 (`crates/cz-jsonld/examples/depth_probe.rs`). Hence `max_depth = 32` (D2) and `opt-level = 2` for the JSON-LD crates in dev builds.

**Choice.** Expansion and to-RDF: `json-ld` =0.21.4 with default features off (+ `rdf-types` =0.22.5, `iref` =3.2.2). Canonicalization: `rdf-canon` =0.15.3 (+ `oxrdf` =0.2.4), with `getrandom` 0.2's unregistered `custom` backend on wasm32. Every D3 exit criterion is met, with the two expansion exclusions above. S1 passed; fallback not needed (task 2.3): no in-house RDFC-1.0, and adr:0004 stands.
