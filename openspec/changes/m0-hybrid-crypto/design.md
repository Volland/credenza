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

- **Message bytes.** `M = "credenza/composite/v1\0" ‖ JCS(payload)`.
- **Halves.** Ed25519: pure RFC 8032 over `M`. ML-DSA-65: pure FIPS 204 `ML-DSA.Sign` over `M` with an empty context string, hedged randomness in production, deterministic variant only in known-answer tests.
- **Frames.** `sig = multibase('z', frame(code_ed25519_sig, ed_sig) ‖ frame(code_mldsa65_sig, mldsa_sig))`, `frame(c, b) = uvarint(c) ‖ uvarint(len b) ‖ b`. Decoding is strict: exactly two frames, in that order, lengths equal to the algorithms' fixed sizes, no trailing bytes.
- **Keys.** The same framing over `(ed25519-pub, mldsa-65-pub)` with the key codes.
- **Code table** (pinned by S3 in `design.md` → *Pinned code table* below). `0xED` is the multicodec `ed25519-pub` code and is used only for keys; signature frames use signature codes. Until S3 pins them, tests use private-use codes and the vector check refuses to freeze any vector that uses them.
- **Verification** returns `CompositeCheck`; `acceptComposite` decides; comparisons of secret material use `subtle`.

<option id="own-framing" outcome="chosen">

Credenza's own `credenza/composite/v1` framing over JCS. It matches the JSON + JCS encoding of tiramemsu signed bundles and ADR 0013, works for every object Credenza signs (messages, grants, bundles, change sets) and needs no X.509/ASN.1 stack in wasm32. The name always carries the `credenza/…/v1` tag so it is never mistaken for the IETF scheme.

</option>

<option id="ietf-composite" outcome="deferred">

The IETF LAMPS composite ML-DSA-65+Ed25519 signature (draft-ietf-lamps-pq-composite-sigs). Standard identifiers and interop, but it is an X.509/CMS-oriented draft still changing, and its pre-hash and prefix rules differ. Re-evaluate at S3: if it is an RFC before M1 persists the first composite signature, switching costs only the vectors.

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

Source: multicodec `table.csv` at commit `7765808ce7d3c6a3d1eb11e549a579a506dafe0a` (2026-12-17). Decided 2026-12-20: the missing ML-DSA signature code is registered upstream (draft PR in `upstream/multicodec-mldsa-sig.md`) rather than reusing key codes or keeping a Credenza-only code.

| Name | Use | Code | Status |
|---|---|---|---|
| `ed25519-pub` | composite key, classical half | `0xed` | registered (draft) |
| `mldsa-65-pub` | composite key, post-quantum half | `0x1211` | registered (draft) |
| `eddsa` (varsig) | composite signature, classical half | `0xd0ed` | registered (draft) |
| `mldsa-65-sig` (varsig) | composite signature, post-quantum half | `0xd01211` proposed; `0x301211` private-use until merged | pending upstream |

Until `mldsa-65-sig` is registered, `CODES.ml_dsa_65_sig` is private-use and task 5.10 cannot freeze vectors.

## Risks / Trade-offs

- **PQ crates and drafts change** (ML-DSA multikey codes, X-Wing revision, DI suite names). → Exact pins; a change means a new suite id or a `v2` tag; old suites stay verifiable (adr:0016).
- **Own composite encoding is not interoperable.** → `credenza/…/v1` naming; IETF option re-evaluated at S3 before anything is persisted.
- **Signature size** (~3.4 KB per ML-DSA-65 half). → Accepted by ADR 0013; no mitigation in M0.
- **Pre-1.0 RustCrypto PQ crates.** → Pinned exactly, ACVP vectors, `cargo deny` advisories.

## Migration Plan

Greenfield; no migration. Rollback means reverting the change.

## Open Questions

- Whether ML-DSA signing should be deterministic in production for reproducible signatures; hedged is the FIPS 204 default and is chosen until a reason appears.

## Spike results

### S2, `tsp_sdk` (2026-12-20)

Pinned: `tsp_sdk = "=0.16.0"` (crates.io), `default-features = false, features = ["pq"]`, in `spikes/s2` (its own workspace, `spikes/Cargo.lock`). Without `async` it pulls no network stack (no reqwest, tokio, hyper or quinn).

- **Targets.** `cargo build -p s2-spike` succeeds for `wasm32-unknown-unknown`, `aarch64-apple-ios` (Mach-O arm64) and `aarch64-linux-android` (`cargo ndk -t arm64-v8a`, NDK 27.0.11718014), with Rust 1.91.1.
- **Round trips.** `cargo run -p s2-spike -- roundtrip --mode direct` and `--mode nested` print `delivered` natively, with the PQ suites (default) and with `--suite classical`; `tests/roundtrip.rs` runs both PQ round trips natively and on wasm32 (Node, `wasm-bindgen-test-runner`).
- **Suites.** Encryption: HPKE-Base with X25519 or `MLKEM768-X25519`, which is X-Wing (HPKE KEM `0x647a`, `hpke` 0.14.1), the same KEM as `cz-crypto::seal`; the libsodium sealed box. Signatures: `Ed25519` or `MlDsa65`, one per VID. No composite signature.
- **Extension point.** None for signatures: `VidSignatureKeyType`, the CESR `SignatureType` code (0, 1, 2) and the secure area's `KeyType` are closed enums, so a composite suite needs an upstream change to the wire format. Keys sit behind the `SecureArea` trait (`sign`, `key_agreement`, `kem_decapsulate`, nothing returns a key), but `SecureStore` is bound to the in-memory `SoftwareSecureArea`.
- **Hybrid suite.** KEM: hybrid and built in, so no double seal is needed for confidentiality. Signature: not pluggable.
- **Bindings (adr:0021).** `SecureStore` and `OwnedVid` are `Send + Sync` (checked at compile time), so the facade can hold a store per endpoint as a UniFFI/napi-rs object over the synchronous API. Received messages borrow the input buffer and must be copied into owned records at the boundary. `WalletState` export carries the secure area's keys, so the facade must not expose wallet export (adr:0014).
- **Observations.** Nested VIDs are generated with the build's default suites, not the parent's (with `pq`, ML-DSA-65 even under a classical parent). The SDK draws randomness from the OS (`OsRng`), unlike `cz-crypto`, which takes it from the caller. It uses an older RustCrypto generation than the core (`hpke` 0.14, `ed25519-dalek` 2.2, `rand` 0.8; `ml-dsa` resolves to the same 0.1.3), so the two coexist as duplicate crates.
