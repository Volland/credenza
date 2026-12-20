# Design

## Context

See proposal.md (Why). The binding decision is ADR 0016; the message signature it serves is ADR 0013. Layout, lints and the proof policy come from `m0-toolchain`; the oracle and its kind registry come from `m0-authz-model`.

## Goals / Non-Goals

**Goals:**
- One composite signature encoding and one seal construction, each with known-answer vectors on native and wasm32.
- An acceptance rule, proven in Lean and refined in Rust, that never lets a stripped, broken or unsupported proof raise or silently lower what Credenza believes about a credential.
- Answers to S2 and S3 that M2 and M1 can plan on, or recorded fallbacks.

**Non-Goals:**
- Modelling primitives in Lean. Crypto appears in the model only as `Bool` verification results.

## Decisions

### D1. Acceptance model (Lean, verified module `Credenza.Crypto.Accept`)

- motivated_by:: [[decisions#Hybrid post-quantum crypto]] {weight: primary}
- motivated_by:: [[decisions#Lean-guided specification]]

```lean
namespace Credenza.Crypto
structure CompositeCheck where ed25519 : Bool; mlDsa65 : Bool     -- both frames decoded
def acceptComposite (c : CompositeCheck) : Bool := c.ed25519 && c.mlDsa65

inductive PqClass | classical | postQuantum
inductive Check | verified | failed | unsupported
structure Proof where suite : String; cls : PqClass; check : Check
inductive Strength | classical | postQuantum | hybrid               -- strict order, derived `LT`
inductive Failure | signatureInvalid | noVerifiedProof | proofTooWeak
def strength (ps : List Proof) : Option Strength                    -- over verified proofs only
def acceptInbound (req : Strength) (ps : List Proof) : Except Failure Strength
```

`acceptInbound`: any `failed` → `signatureInvalid`; no `verified` → `noVerifiedProof`; `strength ps < req` → `proofTooWeak`; else the strength.

```lean
theorem composite_needs_both : acceptComposite c = true → c.ed25519 = true ∧ c.mlDsa65 = true
theorem failed_rejects       : (∃ p ∈ ps, p.check = .failed) → acceptInbound req ps = .error .signatureInvalid
theorem unsupported_ignored  : q.check = .unsupported → acceptInbound req (q :: ps) = acceptInbound req ps
theorem none_verified_rejects: (∀ p ∈ ps, p.check ≠ .verified) → (∀ p ∈ ps, p.check ≠ .failed) →
                               acceptInbound req ps = .error .noVerifiedProof
theorem strength_monotone    : (∀ p ∈ ps, p ∈ qs) → (∀ q ∈ qs, q.check ≠ .failed) →
                               strength ps ≤ strength qs
theorem accept_respects_order: acceptInbound req ps = .ok s → strength ps = some s ∧ req ≤ s
```

A missing frame is a decoding failure (`MalformedSignature`) outside the model; `CompositeCheck` exists only for decoded signatures. Rust mirrors the same shapes in `cz-crypto::accept` (`CompositeCheck { ed25519: bool, ml_dsa_65: bool }`), serialized with the same field names, so `accept` oracle cases compare one-to-one.

<option id="reject-known-ignore-unknown" outcome="chosen">

A failing proof of a supported suite rejects the set; an unsupported suite is ignored. A stripped or broken PQ proof can never silently downgrade a credential to `classical`, and unknown future suites do not break existing credentials.

</option>

<option id="ignore-failing" outcome="rejected">

Classify only by proofs that verify. An attacker who corrupts the PQ proof downgrades the credential without any signal.

</option>

<option id="reject-any" outcome="rejected">

Any failing or unsupported proof rejects. Breaks every credential carrying a suite Credenza does not implement.

</option>

### D2. Composite signature and key encoding

- motivated_by:: [[decisions#Hybrid post-quantum crypto]] {weight: primary}
- motivated_by:: [[constraints#JSON canonicalization]]
- motivated_by:: [[constraints#Tiramemsu never forgets]] {note: "the encoding is permanent once persisted"}

Revised 2026-12-20 after S3: the IETF option is chosen, because the draft became RFC 10073 before M1 persists any composite signature (the option's own re-evaluation condition).

- **Algorithm.** RFC 10073 `id-MLDSA65-Ed25519-SHA512` (OID 1.3.6.1.5.5.7.6.48) with `M = JCS(payload)` and the application context `ctx = "credenza/v1"`: `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)`, Prefix `"CompositeAlgorithmSignatures2025"`, Label `"COMPSIG-MLDSA65-Ed25519-SHA512"`. ML-DSA-65 signs `M'` with the Label as its FIPS 204 context (hedged in production, deterministic only in known-answer tests); Ed25519 (RFC 8032) signs `M'`.
- **Signature.** `multibase('u', mldsaSig ‖ ed25519Sig)` (base64url, no padding, 3309 + 64 bytes). Decoding is strict: prefix `u`, canonical base64url, exactly 3373 bytes.
- **Keys.** `multibase('z', frame(mldsa-65-pub, pk_ml) ‖ frame(ed25519-pub, pk_ed))`, `frame(c, b) = uvarint(c) ‖ uvarint(len b) ‖ b`, in RFC 10073 order; decoding is strict (two frames in order, fixed lengths, minimal varints, no trailing bytes). The RFC's raw key `pk_ml ‖ pk_ed` converts both ways.
- **Code table** (*Pinned code table* below): only the two key codes, both registered. Signatures carry no codes; RFC 10073 fixes their layout.
- **Verification** returns `CompositeCheck`; `acceptComposite` decides; comparisons of secret material use `subtle`.

<option id="own-framing" outcome="rejected">

Credenza's own `credenza/composite/v1` framing over JCS, each half a multicodec frame. Built and tested first; replaced once RFC 10073 was published, since it was never interoperable and its ML-DSA signature code was not registered.

</option>

<option id="ietf-composite" outcome="chosen">

RFC 10073 `id-MLDSA65-Ed25519-SHA512` (formerly draft-ietf-lamps-pq-composite-sigs) over JCS. Standard algorithm and published vectors; the signature needs only its fixed layout, not an X.509/ASN.1 stack, so it works in wasm32. Its prefix, label and context bind both halves to the composite, which is the domain separation the own framing provided.

</option>

<option id="di-proof-set" outcome="rejected">

Two independent Data Integrity proofs (`eddsa-rdfc-2022` + an ML-DSA suite) in a proof set. Right for credentials (S3 checks it), but nothing binds the two proofs together, so stripping one is possible; and it does not apply to non-credential objects such as bundles.

</option>

### D3. Seal

- motivated_by:: [[constraints#Post-quantum primitives]] {weight: primary}

X-Wing (draft-connolly-cfrg-xwing-kem, revision pinned below) in HPKE base mode (RFC 9180) with HKDF-SHA256 and ChaCha20-Poly1305, as an application-level seal for TSP payloads and change sets, and as TSP's KEM if S2 allows. Crates: RustCrypto `ml-kem`, `x25519-dalek`, `sha3` (X-Wing combiner), `hkdf`, `chacha20poly1305`; `hpke` if it implements the pinned X-Wing revision, otherwise a thin HPKE over those crates.

<option id="xwing-hpke" outcome="chosen">

X-Wing in HPKE: ADR 0016's choice, with a standard AEAD framing and test vectors.

</option>

<option id="custom-kem-combiner" outcome="rejected">

A home-made X25519 + ML-KEM combiner: violates "never hand-roll primitives" (config).

</option>

### D4. JCS

`serde_json_canonicalizer` pinned, checked against RFC 8785 vectors and against tiramemsu's signed-bundle canonical output on a shared corpus. Number handling follows RFC 8785 (ECMAScript formatting); inputs with numbers outside IEEE-754 double precision are rejected with `NonCanonicalNumber`.

<option id="crate" outcome="chosen">

Pinned crate plus vectors: small, audited surface.

</option>

<option id="own-jcs" outcome="rejected">

Our own JCS: number formatting is the hard part and is already solved.

</option>

### D5. Spikes and their exit criteria

Each spike ends with a short report under **Spike results**. A result that changes an ADR becomes a new ADR in this change with `amends::` to the original.

- **S2, `tsp_sdk`.** TSP is the only protocol between parties (adr:0020), so `tsp_sdk` must run wherever the core runs. Exit: builds for wasm32, `aarch64-apple-ios` and `aarch64-linux-android`; a two-party direct and nested round trip works natively; its KEM and signature suites are listed and the extension point for a new suite is known; its public types can be wrapped by the `credenza` facade for UniFFI and napi-rs (adr:0021) without exposing key bytes. Fallback if it has no PQ: Credenza seals the inner message with X-Wing before handing it to TSP (double seal) and contributes a hybrid suite upstream, recorded as an amendment of adr:0016 and adr:0011.
- **S3, ML-DSA in DI and `did:webvh`.** Pin the W3C quantum-safe cryptosuite draft (URL and date) and the multicodec key and signature codes. Exit: produce and verify a proof set `[eddsa-rdfc-2022, <ML-DSA suite>]` on a sample `CredenzaGrant` (with `m0-pinned-jsonld` once available, otherwise with the spike's own canonicalizer), and resolve a `did:webvh` log whose update key is composite, or record that the method needs an extension. Also record the state of the IETF composite draft (D2).

### Pinned code table

Source: multicodec `table.csv` at commit `7765808ce7d3c6a3d1eb11e549a579a506dafe0a` (2026-12-17). With RFC 10073 (D2, revised 2026-12-20) signatures carry no codes, so only the key codes are pinned and the proposed ML-DSA signature code (`upstream/multicodec-mldsa-sig.md`) is no longer needed by Credenza.

| Name | Use | Code | Status |
|---|---|---|---|
| `mldsa-65-pub` | composite key, first frame | `0x1211` | registered (draft) |
| `ed25519-pub` | composite key, second frame | `0xed` | registered (draft) |
| RFC 10073 `id-MLDSA65-Ed25519-SHA512` | composite signature (no code) | OID 1.3.6.1.5.5.7.6.48 | RFC 10073 (November 2026) |
| X-Wing KEM | seal (D3) | `draft-connolly-cfrg-xwing-kem-06` | pinned revision |

Frozen vectors: `crates/cz-crypto/tests/vectors/composite/v1.json` (task 5.10).

## Risks / Trade-offs

- **PQ crates and drafts change** (ML-DSA multikey codes, X-Wing revision, DI suite names). → Exact pins; a change means a new suite id or a `v2` tag; old suites stay verifiable (adr:0016).
- **Composite signatures follow RFC 10073 as published.** → Its published vectors run in the known-answer tests; a later revision would get a new context or version tag; old signatures stay verifiable (adr:0016).
- **Signature size** (~3.4 KB per ML-DSA-65 half). → Accepted by ADR 0013; no mitigation in M0.
- **Pre-1.0 RustCrypto PQ crates.** → Pinned exactly, ACVP vectors, `cargo deny` advisories.

## Migration Plan

Greenfield; no migration. Rollback means reverting the change.

## Open Questions

- Whether ML-DSA signing should be deterministic in production for reproducible signatures; hedged is the FIPS 204 default and is chosen until a reason appears.

## Spike results

### S3, ML-DSA in Data Integrity and `did:webvh` (2026-12-20)

Pinned drafts: W3C VCWG *Quantum-Resistant Cryptosuites* (`w3c/vc-di-quantum-resistant` @ `7024c66ebe50b07970b192f591174933a351ad0c`, 2026-12-14), suite `mldsa65-rdfc-2024`; `eddsa-rdfc-2022` from `w3c/vc-di-eddsa` @ `07cb4c563ede1ab4bbffeaeb3d233f9845beae11` (2026-12-15); did:webvh v1.0 (`identity.foundation/didwebvh/v1.0`, repository @ `b471e09b0f85f48bc3d42bdc325daad4c7dcf5be`, 2026-12-17). Spike: `spikes/s3` with `json-ld` 0.21.4 and `rdf-canon` 0.15.3 (the m0-pinned-jsonld candidates), contexts pinned by SHA-256 and loaded offline.

- **Proof set (task 2.1).** `cargo run -p s3-spike -- prove-verify spikes/s3/fixtures/credenza-grant.json` adds an `eddsa-rdfc-2022` and an `mldsa65-rdfc-2024` proof to a `CredenzaGrant` (spike context `urn:credenza:spike:grant:v0`) and prints `eddsa-rdfc-2022: verified`, `mldsa65-rdfc-2024: verified`. A changed scope breaks both; stripping the ML-DSA proof leaves the Ed25519 one valid (nothing binds a proof set, design D2), which the acceptance model's proof strength reports as `classical`. The tests run natively and on wasm32.
- **Vectors.** The published `eddsa-rdfc-2022` vector is reproduced exactly (canonical document, canonical proof configuration, hashData and the Ed25519 `proofValue`); the `mldsa65-rdfc-2024` vector's intermediates are reproduced and its signature verifies.
- **`mldsa65-rdfc-2024` as implemented by the draft.** Pure ML-DSA-65 with an empty context string; hashData is SHA-384(canonical proof configuration) ‖ SHA-384(canonical document); RDFC-1.0 labels blank nodes with **SHA-384**, not the default SHA-256, so a canonicalizer must take the hash as a parameter; `proofValue` is multibase `u` (base64url); keys are Multikey `0x1211` (prefix `0x9124`), `u`-encoded in the vectors.
- **JSON-LD stack.** With default features, `json-ld` 0.21 pulls `getrandom` 0.2 (through `linked-data` → `im` → `rand_core` 0.6), which needs a backend on wasm32; the spike used the `js` one. m0-pinned-jsonld S1 refined this: with default features off `json-ld` needs none, and the remaining `getrandom` comes from `oxrdf`'s `rand`, which canonicalization never calls. `json-ld` 0.23 needs Rust 1.96.
- **`did:webvh` (task 2.2).** v1.0 permits "exactly `eddsa-jcs-2022`" for log-entry and witness proofs, and a resolver MUST reject any other cryptosuite; `updateKeys` are therefore Ed25519 Multikeys. A composite or ML-DSA update key cannot appear in a conforming log: the method needs an extension (a method version that admits a post-quantum suite). The implementers' guide calls pre-rotation "post-quantum safe" because the next key is committed only by its hash, and suggests rotating to quantum-safe keys, which v1.0's normative text does not yet allow. Decision (2026-12-20, adr:0023, amends adr:0011): owner DIDs use a Credenza extension, `did:webvh:1.0+credenza-composite-v1`, with composite update keys and `credenza-composite-jcs-v1` log proofs; Credenza's resolver accepts it and standard 1.0 logs.
- **IETF composite signatures (task 2.3).** `draft-ietf-lamps-pq-composite-sigs` was published as **RFC 10073** (November 2026, revision -19, Standards Track): `id-MLDSA65-Ed25519-SHA512`, `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)`, ML-DSA-65 signs `M'` with context = Label, signature = raw `mldsaSig ‖ ed25519Sig` (3309 + 64 bytes), public key = `mldsaPK ‖ ed25519PK`. This meets D2's re-evaluation condition (an RFC before M1 persists a composite signature); decided 2026-12-20 to switch, with context `credenza/v1`. `cz-crypto` now passes RFC 10073 Appendix E (`kat_rfc10073_mldsa65_ed25519`: key from `sk`, both published signatures, context binding) and freezes its own vectors with the two registered key codes.

### S2, `tsp_sdk` (2026-12-20)

Pinned: `tsp_sdk = "=0.16.0"` (crates.io), `default-features = false, features = ["pq"]`, in `spikes/s2` (its own workspace, `spikes/Cargo.lock`). Without `async` it pulls no network stack (no reqwest, tokio, hyper or quinn).

- **Targets.** `cargo build -p s2-spike` succeeds for `wasm32-unknown-unknown`, `aarch64-apple-ios` (Mach-O arm64) and `aarch64-linux-android` (`cargo ndk -t arm64-v8a`, NDK 27.0.11718014), with Rust 1.91.1.
- **Round trips.** `cargo run -p s2-spike -- roundtrip --mode direct` and `--mode nested` print `delivered` natively, with the PQ suites (default) and with `--suite classical`; `tests/roundtrip.rs` runs both PQ round trips natively and on wasm32 (Node, `wasm-bindgen-test-runner`).
- **Suites.** Encryption: HPKE-Base with X25519 or `MLKEM768-X25519`, which is X-Wing (HPKE KEM `0x647a`, `hpke` 0.14.1), the same KEM as `cz-crypto::seal`; the libsodium sealed box. Signatures: `Ed25519` or `MlDsa65`, one per VID. No composite signature.
- **Extension point.** None for signatures: `VidSignatureKeyType`, the CESR `SignatureType` code (0, 1, 2) and the secure area's `KeyType` are closed enums, so a composite suite needs an upstream change to the wire format. Keys sit behind the `SecureArea` trait (`sign`, `key_agreement`, `kem_decapsulate`, nothing returns a key), but `SecureStore` is bound to the in-memory `SoftwareSecureArea`.
- **Hybrid suite.** KEM: hybrid and built in, so no double seal is needed for confidentiality. Signature: not pluggable.
- **Bindings (adr:0021).** `SecureStore` and `OwnedVid` are `Send + Sync` (checked at compile time), so the facade can hold a store per endpoint as a UniFFI/napi-rs object over the synchronous API. Received messages borrow the input buffer and must be copied into owned records at the boundary. `WalletState` export carries the secure area's keys, so the facade must not expose wallet export (adr:0014).
- **Observations.** Nested VIDs are generated with the build's default suites, not the parent's (with `pq`, ML-DSA-65 even under a classical parent). The SDK draws randomness from the OS (`OsRng`), unlike `cz-crypto`, which takes it from the caller. It uses an older RustCrypto generation than the core (`hpke` 0.14, `ed25519-dalek` 2.2, `rand` 0.8; `ml-dsa` resolves to the same 0.1.3), so the two coexist as duplicate crates.
