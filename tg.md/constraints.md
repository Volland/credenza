---
type: Constraint
---
# Constraints

External rules Credenza must respect: standards it speaks, laws it is subject to and limits of the engine it builds on. Nobody here chose them, so decisions bend to them.

## TSP wire protocol

The Trust Spanning Protocol (Trust over IP) defines envelopes, sealing, signing, nested and routed modes, and the relationship handshake between VIDs.

Source: ToIP Trust Spanning Protocol specification.

- constrains:: [[adr:0003]] {strength: must}
- constrains:: [[adr:0009]] {strength: must, note: "relationship handshake before first contact"}
- constrains:: [[adr:0011]] {strength: must}
- constrains:: [[openspec:authorization-model#Relay never projects owner-custody messages]] {strength: must, note: "sealed to the owner means the relay cannot read it"}

## W3C Verifiable Credentials and Data Integrity

VC Data Model 2.0 with Data Integrity proofs computed over the RDFC-1.0 canonical form; a credential must be re-verifiable from its original form.

Source: W3C VC Data Model 2.0, VC Data Integrity 1.0, RDF Dataset Canonicalization 1.0.

- constrains:: [[adr:0004]] {strength: must}
- constrains:: [[adr:0006]] {strength: must}

## JSON-LD context resolution

JSON-LD 1.1 expansion needs every `@context`; resolving them over the network is non-deterministic and an SSRF and poisoning risk.

Source: W3C JSON-LD 1.1 Processing Algorithms.

- constrains:: [[adr:0004]] {strength: must, note: "pinned contexts, no fetch"}
- constrains:: [[openspec:pinned-jsonld#Contexts are pinned by hash]] {strength: must}
- constrains:: [[decisions-jsonld#Pin manifest separate from the context store]] {strength: must}

## JSON canonicalization

Signed JSON objects are canonicalized with RFC 8785 (JCS) so that key order and whitespace never change a signature.

Source: RFC 8785.

- constrains:: [[adr:0013]] {strength: must}

## did:webvh

The did:webvh method gives a verifiable, hash-chained history log with pre-rotation; Credenza relies on it for bitemporal key resolution.

Source: did:webvh specification (DIF).

- constrains:: [[adr:0011]] {strength: must}

## Post-quantum primitives

ML-KEM and ML-DSA are standardized in FIPS 203 and 204; X-Wing is an IETF draft hybrid KEM; the composite ML-DSA signature is RFC 10073; the W3C ML-DSA cryptosuite and ML-DSA multikey codecs are drafts.

Source: NIST FIPS 203, FIPS 204, RFC 10073 (composite ML-DSA, November 2026), draft-connolly-cfrg-xwing-kem, W3C quantum-resistant cryptosuites draft (`w3c/vc-di-quantum-resistant` @ 7024c66e, 2026-12-14, suite `mldsa65-rdfc-2024`).

- constrains:: [[adr:0016]] {strength: must, note: "drafts pinned; new suite id on change"}
- constrains:: [[decisions-crypto#X-Wing seal]] {strength: must, note: "draft-connolly-cfrg-xwing-kem-06, KEM id 0x647a"}
- constrains:: [[decisions-crypto#Composite signature encoding]] {strength: must, note: "RFC 10073 id-MLDSA65-Ed25519-SHA512"}

## Right to erasure

Data protection law (GDPR Art. 17 and similar) lets a data subject demand erasure of personal data, which an append-only store must honour without deleting rows.

Source: GDPR Article 17.

- constrains:: [[adr:0007]] {strength: must, note: "crypto-shredding and blob deletion"}

## Tiramemsu single writer

A tiramemsu file has exactly one writer at a time; concurrent writers to one file serialize.

Source: tiramemsu transactions spec (../tiramemsu/openspec/specs/transactions).

- constrains:: [[adr:0002]] {strength: must}

## Tiramemsu never forgets

SQLite triggers in every tiramemsu file reject DELETE and second changes of a row; forgetting is retraction and erasure is crypto-shredding.

Source: tiramemsu never-forget and crypto-shredding specs.

- constrains:: [[adr:0007]] {strength: must}
- constrains:: [[adr:0006]] {strength: must, note: "revoked writes are flagged, not removed"}

## Tiramemsu leases carry no value

A tiramemsu lease is `(holder, claimed_at, expires_at)` on `(subject, key)`, with no value field, and tiramemsu judges its liveness by expiry alone.

Source: tiramemsu leases (v0.15.1), `tm_core::lease`.

- constrains:: [[openspec:mailbox#Leases are exclusive and expire at node time]] {strength: must, note: "what a lease means is encoded in its holder IRI"}
- constrains:: [[openspec:mailbox#Leases end when their grant is revoked]] {strength: must, note: "revocation is checked by the mailbox, not by tiramemsu"}

## Peer sync is file-wide

Tiramemsu peer sync exported a whole file; partial replication needs a filtered export, which tiramemsu now has for named graphs.

Lifted for named graphs at the pinned tiramemsu revision `61f78207e26afb9b6a7cc43c14038513100a10a5` (`add-filtered-export`, `fix-filtered-export-membership`): an export restricted to a set of named graphs excludes the default graph and reports the closures that span the boundary. An export without a graph filter is still the whole file.

Source: tiramemsu memory-merge spec, add-redb-peer-sync change.

- constrains:: [[adr:0010]] {strength: must}

## TSP SDK transports

`tsp_sdk` 0.16 carries TSP over `tcp`, `tls`, `quic` and `http(s)`, all behind its `async` feature, which does not build for `wasm32-unknown-unknown`.

Source: `tsp_sdk` 0.16.0 `src/transport/` and a `cargo check --target wasm32-unknown-unknown` with `features = ["pq", "async"]` on 2026-12-20, which fails in `mio` (pulled in by tokio's `net`).

The `http(s)` transport sends a message as a `POST` of its CESR bytes, receives over Server-Sent Events (CESR-T base64url events, resumed with a `Last-Event-ID` cursor) with a WebSocket fallback, and acknowledges with a cumulative ack request.

- constrains:: [[decisions-transport#Browser TSP carrier]] {strength: must}
- constrains:: [[decisions-transport#Relays publish an HTTPS TSP endpoint]] {strength: should}

Its `async` feature also cannot be built beside tiramemsu: aries-askar's `libsqlite3-sys` 0.30 clashes with tiramemsu's 0.38 (m2-tsp-identity, 2026-12-24), so `cz-tsp` implements the native carriers on the same wire.

- constrains:: [[decisions-tsp#Transport is a byte carrier the host can supply]] {strength: must}

## WebAssembly host limits

In wasm32 there is no filesystem, socket or system clock in the core; keys are non-extractable WebCrypto keys and storage is OPFS.

Source: WebAssembly and browser platform.

- constrains:: [[adr:0018]] {strength: must}
- constrains:: [[adr:0014]] {strength: should}

## Mobile platforms

iOS and Android run the embedded core inside apps: native code only (no JIT, no wasm runtime required), limited background execution, platform keystores whose hardware keys support only classical algorithms, and wake-ups only through APNs or FCM.

Source: Apple App Store Review Guidelines and iOS platform documentation; Android platform and Keystore documentation.

- constrains:: [[openspec:language-bindings#Every target platform builds and passes a smoke test]] {strength: must}
