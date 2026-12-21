---
type: Decision
status: accepted
date: 2026-12-20
openspec: [pinned-jsonld]
specs: ["adr:0004"]
---
# M0 pinned JSON-LD decisions

Design decisions of the `m0-pinned-jsonld` change: where context hashes live, what bounds a document, which crates expand and canonicalize, and how they are kept within policy.

## Pin manifest separate from the context store

A context is trusted only when the SHA-256 of its raw bytes equals the hash in a pin manifest that the context store cannot write; the store returns bytes and nothing else.

- motivated_by:: [[constraints#JSON-LD context resolution]] {weight: primary}
- motivated_by:: [[decisions#Record plus projection]]

<option id="separate-manifest" outcome="chosen">

`ContextStore::get(url) -> Option<Cow<[u8]>>` (borrowed for built-in stores, owned for host callbacks) and a `PinManifest` (URL → SHA-256) compiled in or supplied by the caller. A URL missing from the manifest is `UnknownContext`; bytes that hash differently are `ContextMismatch`, even when the store has updated its own record of the hash. The VC v2 and Data Integrity v2 contexts are built in.

</option>

<option id="store-hashes" outcome="rejected">

The store keeps each context's hash next to its bytes: whoever can rewrite a context can rewrite its hash too, so the check proves nothing.

</option>

<option id="fetch-and-cache" outcome="rejected">

Fetch unknown contexts and cache them: non-deterministic, an SSRF and poisoning path, and impossible in the sandboxed wasm32 build. `cz-jsonld` has no loader at all.

</option>

## JSON-LD limits

Every document is bounded before and during processing: 1 MiB, depth 32, 16 contexts, 100,000 quads, and 10,000 Hash N-Degree Quads calls in RDFC-1.0.

- motivated_by:: [[constraints#WebAssembly host limits]] {weight: primary, note: "1 MiB stack on wasm32"}
- motivated_by:: [[constraints#W3C Verifiable Credentials and Data Integrity]]

<option id="bounded" outcome="chosen">

`Limits` with those defaults; callers may change them. Bytes and depth are checked on the raw input before the parser runs, so an oversized or deeply nested input costs one bounded scan. Depth is 32, not the first plan's 64: `json-ld` expands recursively at about 18 KiB of stack per object level, so a 1 MiB stack overflows past depth 56 (measured with `crates/cz-jsonld/examples/depth_probe.rs`). The HNDQ bound turns RDFC-1.0 poison datasets into `CanonicalizationLimit`.

</option>

<option id="unbounded" outcome="rejected">

Rely on the caller's message-size limit: depth, context count and canonicalization cost are not proportional to size, and a poison dataset of a few hundred bytes runs for hours.

</option>

## JSON-LD and RDFC crates

Expansion and to-RDF use `json-ld` 0.21.4 with default features off; canonicalization uses `rdf-canon` 0.15.3, both pinned after spike S1.

- motivated_by:: [[constraints#W3C Verifiable Credentials and Data Integrity]] {weight: primary}
- motivated_by:: [[constraints#WebAssembly host limits]]

<option id="json-ld-rdf-canon" outcome="chosen">

`json-ld` passes 378 of 380 JSON-LD 1.1 expansion tests in S1 and builds for wasm32 without `getrandom`. `rdf-canon` passes all 86 RDFC-1.0 tests, takes the hash as a parameter (SHA-256 or SHA-384) and bounds Hash N-Degree Quads calls. Its `oxrdf` dependency reaches `getrandom` 0.2 only for random blank nodes, which Credenza never makes; on wasm32 the unregistered `custom` backend is selected and the call is dropped at link time, with no `unsafe`.

</option>

<option id="ssi-rdf" outcome="rejected">

`ssi-rdf`'s URDNA2015: no call bound (the poison test would not terminate), SHA-256 only, and it fails RDFC-1.0 test 060c on N-Quads escaping.

</option>

<option id="own-rdfc" outcome="rejected">

Implement RDFC-1.0 ourselves: the design's fallback, not needed once a crate passed the whole suite.

</option>

## Expansion conformance by rejection

A negative W3C expansion test passes when the document is rejected, whatever the error code; two positive tests are excluded with reasons, and the construct behind one of them is refused.

- motivated_by:: [[decisions-jsonld#JSON-LD and RDFC crates]]

<option id="reject-is-pass" outcome="chosen">

Rejection is what protects a verifier; `json-ld` 0.21 reports 22 negative tests under another W3C code. Excluded: `#t0122` (non-normative, expected output not valid expanded JSON-LD) and `#t0131` (an `@reverse` term with a property-based `@index` container, which `json-ld` 0.21 expands wrongly, so `cz-jsonld` refuses any context with that combination). JSON-LD 1.0-only tests are excluded too. The list is `crates/cz-jsonld/tests/suites/expansion-exclusions.toml`.

</option>

<option id="exact-codes" outcome="rejected">

Require the W3C error code: 22 failures in a crate we do not control, for no gain in safety.

</option>

## Patched json-ld dependencies

Four dependencies of `json-ld` 0.21 are replaced by minimal forks in `third_party/` so that `cargo deny`, the effect-free rule, a silent library and a panic-free parser hold without exceptions.

- motivated_by:: [[decisions-m0#Supply chain and pins]] {weight: primary}
- motivated_by:: [[decisions-m0#Repository layout]]

<option id="forks" outcome="chosen">

`[patch.crates-io]` with `third_party/linked-data` (std `HashSet` instead of `im`, which is MPL-2.0+) and `third_party/xsd-types` (`chrono` without `clock`, `now` constructors removed); neither code path is reached by expansion. `third_party/json-ld-context-processing` (added by m0-bindings, 2026-12-20) drops context-processing warnings instead of printing them to stderr with `eprintln!`, so an embedding app's logs never receive document fragments; `crates/cz-jsonld/tests/quiet.rs` checks it in a child process. `third_party/pct-str` (added 2026-12-21 after nightly fuzzing found a panic) compares, orders and hashes percent-encoded strings by their decoded bytes instead of unwrapping their UTF-8 decoding: `iref` builds them unchecked, and an IRI such as `http://a.example/p%88` is valid under RFC 3987 yet does not decode to UTF-8, so one such property key panicked expansion. Distinct invalid escapes stay distinct IRIs; `crates/cz-jsonld/tests/pct_encoding.rs` replays the fuzz input. Each fork's `PATCHES.md` holds its diff and the upstream change that ends it; issue drafts are in `openspec/changes/archive/2026-12-20-m0-pinned-jsonld/upstream/`.

Three advisories under `json-ld` say only "unmaintained" and have no fixed release: RUSTSEC-2024-0370 (`proc-macro-error`, build time only), RUSTSEC-2026-0215 (`smallstr`) and RUSTSEC-2026-0543 (`chrono`). They are ignored in `deny.toml` with reasons until 2027-06-30, when `scripts/pin-check` fails and the `json-ld` pin is reviewed.

</option>

<option id="policy-exceptions" outcome="rejected">

Allow MPL-2.0 for three crates and let `chrono/clock` through `feature-check`: no forks, but the effect-free rule would hold only by argument.

</option>

<option id="mpl-only" outcome="rejected">

Allow MPL-2.0 and patch only the clock: one fork fewer, one licence exception more.

</option>
