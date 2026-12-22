---
type: Decision
status: accepted
date: 2026-12-19
---
# Decisions

The architecture of Credenza as a graph of decisions: each section states the choice in one paragraph, cites its ADR and names what motivated it.

## File per owner VID

One tiramemsu file per owner VID; the core is an embeddable library and the relay hosts many cores.

- cites:: [[adr:0002]] {intent: citesAsSourceDocument}
- motivated_by:: [[constraints#Tiramemsu single writer]] {weight: primary}
- motivated_by:: [[constraints#Right to erasure]] {weight: secondary, note: "per-file erasure"}
- motivated_by:: [[glossary#Owner VID]]

## Node VID and custody

The relay acts under its own node VID with a delegation grant; each protocol declares `custody: node | owner`, and owner keys never reach the relay.

- cites:: [[adr:0003]] {intent: citesAsSourceDocument}
- motivated_by:: [[constraints#TSP wire protocol]] {weight: primary}
- motivated_by:: [[decisions#File per owner VID]]
- motivated_by:: [[glossary#Custody]]

## Record plus projection

Each message is an immutable record whose verified JSON-LD is projected into a named graph named by the record; contexts are pinned and proofs checked at ingest.

- cites:: [[adr:0004]] {intent: citesAsSourceDocument}
- motivated_by:: [[constraints#W3C Verifiable Credentials and Data Integrity]] {weight: primary}
- motivated_by:: [[constraints#JSON-LD context resolution]] {weight: primary}
- motivated_by:: [[glossary#Record]]
- motivated_by:: [[glossary#Projection]]

## Layered protocols

Protocols are signed JSON-LD documents with types, structure and `$actions`, SHACL shapes and named Datalog predicates, compiled to one commit-time enforcement path.

- cites:: [[adr:0005]] {intent: citesAsSourceDocument}
- motivated_by:: [[decisions#Record plus projection]]
- motivated_by:: [[glossary#Protocol]]

## Grants as VCs

Grants are VCs with attenuation-only delegation chains, local revocation that cascades, and an `admittedUnder` layer on every admission; revoked writes are kept and flagged.

- cites:: [[adr:0006]] {intent: citesAsSourceDocument}
- motivated_by:: [[constraints#W3C Verifiable Credentials and Data Integrity]]
- motivated_by:: [[constraints#Tiramemsu never forgets]] {note: "flag, never remove"}
- motivated_by:: [[glossary#Grant]]
- motivated_by:: [[glossary#Attenuation]]
- motivated_by:: [[glossary#Admission]]

## Receipts and blobs

Receipts live in the graph and payload bytes in a content-addressed blob store; each protocol declares retention, and node-readable content is crypto-shredded.

- cites:: [[adr:0007]] {intent: citesAsSourceDocument}
- motivated_by:: [[constraints#Tiramemsu never forgets]] {weight: primary}
- motivated_by:: [[constraints#Right to erasure]] {weight: primary}
- motivated_by:: [[glossary#Receipt]]

## Tiered queries

Remote parties get a records API and protocol-declared named queries; scoped raw queries come later; grantee views are clipped to the grant's start.

- cites:: [[adr:0008]] {intent: citesAsSourceDocument}
- motivated_by:: [[decisions#Record plus projection]]
- motivated_by:: [[glossary#Grantee view]]

## Restrict-only policy

Owner policy is a signed record evaluated at three stages that can only restrict; every refusal is recorded; first contact needs a TSP relationship.

- cites:: [[adr:0009]] {intent: citesAsSourceDocument}
- motivated_by:: [[constraints#TSP wire protocol]]
- motivated_by:: [[decisions#Layered protocols]] {note: "same predicate engine"}
- motivated_by:: [[glossary#Policy]]
- motivated_by:: [[glossary#Stage]]

## Partial replication

The owner core is the canonical replica; the relay is a partial peer synced by signed, filtered change sets over TSP; the owner wins conflicts.

- cites:: [[adr:0010]] {intent: citesAsSourceDocument}
- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}
- motivated_by:: [[constraints#Peer sync is file-wide]]
- motivated_by:: [[glossary#Change set]]

## VID methods and TSP stack

Owners use did:webvh, nodes did:web or did:webvh, agents and relationships did:peer:2; resolved DID documents are cached bitemporally; tsp_sdk is the TSP stack.

- cites:: [[adr:0011]] {intent: citesAsSourceDocument}
- motivated_by:: [[constraints#did:webvh]] {weight: primary}
- motivated_by:: [[constraints#TSP wire protocol]]

## Mailbox delivery

Delivery is at-least-once with hash dedup, a per-owner cursor, pull, subscribe and optional push, per-sender FIFO, ack-driven retention and volatile leases.

- cites:: [[adr:0012]] {intent: citesAsSourceDocument}
- motivated_by:: [[decisions#Receipts and blobs]]
- motivated_by:: [[glossary#Mailbox sequence]]
- motivated_by:: [[glossary#Lease]]

## Author-signed messages

Every message is signed by its author over JCS independently of TSP; the author must be the sender unless the sender holds a relay grant.

- cites:: [[adr:0013]] {intent: citesAsSourceDocument}
- motivated_by:: [[constraints#JSON canonicalization]]
- motivated_by:: [[decisions#Partial replication]] {note: "synced records stay verifiable"}

## Relay grants

Author binding passes when the author is the sender, the sender holds an owner-rooted delegation with `process`, or the author issued the sender a single-link `relay` grant; relay grants never authorize a write.

- cites:: [[adr:0019]] {intent: citesAsSourceDocument}
- amends:: [[decisions#Author-signed messages]]
- amends:: [[decisions#Grants as VCs]]
- motivated_by:: [[decisions#Node VID and custody]] {weight: primary, note: "relay forwards under the node delegation"}
- motivated_by:: [[glossary#Relay grant]]

## Agents as delegated VIDs

Agents act under their own VIDs and grants; owner keys stay in a separate keystore; admin tools need `--allow-admin` and human confirmation.

- cites:: [[adr:0014]] {intent: citesAsSourceDocument}
- motivated_by:: [[decisions#Grants as VCs]] {weight: primary}
- motivated_by:: [[glossary#Agent VID]]

## Milestone plan

M0 foundations and Lean model, M1 embedded core, M2 TSP and relay, M3 MCP and sync; one proof suite family in v1.

- cites:: [[adr:0015]] {intent: citesAsSourceDocument}

## Hybrid post-quantum crypto

X-Wing for every seal and composite Ed25519 plus ML-DSA-65 for every signature Credenza makes; inbound classical VC proofs are accepted and tagged.

- cites:: [[adr:0016]] {intent: citesAsSourceDocument}
- motivated_by:: [[constraints#Post-quantum primitives]] {weight: primary}
- motivated_by:: [[constraints#Tiramemsu never forgets]] {note: "signatures must outlive classical crypto"}
- motivated_by:: [[glossary#Composite signature]]
- motivated_by:: [[glossary#Proof strength]]

## Lean-guided specification

Critical-path behaviour is modelled and proven in Lean 4 first; the Rust implementation is checked against the model by a differential oracle.

- cites:: [[adr:0017]] {intent: citesAsSourceDocument}
- motivated_by:: [[decisions#Grants as VCs]]
- motivated_by:: [[decisions#Restrict-only policy]]
- motivated_by:: [[decisions#Node VID and custody]]

## Rust engineering baseline

One pinned, panic-free, unsafe-free Rust workspace whose core crates do no I/O and build for wasm32, with audited crypto crates and cargo-deny.

- cites:: [[adr:0018]] {intent: citesAsSourceDocument}
- motivated_by:: [[constraints#WebAssembly host limits]] {weight: primary}

## TSP only

Every exchange between parties is a TSP message between VIDs; no REST or other store API exists, local adapters act as agent VIDs, and only DID resolution and content-free mobile push use other protocols.

- cites:: [[adr:0020]] {intent: citesAsSourceDocument}
- amends:: [[decisions#VID methods and TSP stack]]
- amends:: [[decisions#Agents as delegated VIDs]]
- motivated_by:: [[constraints#TSP wire protocol]] {weight: primary}
- motivated_by:: [[decisions#Restrict-only policy]] {note: "one envelope and admission path for every request"}

ADR 0020 was accepted on 2026-12-21, once `m0-bindings` shipped bindings with no network API.

## ML-DSA-65 TSP envelopes

TSP envelopes are sealed with X-Wing and signed with ML-DSA-65 through `tsp_sdk`'s post-quantum suites; the composite signature lives on the author-signed inner message until TSP has a composite type.

- cites:: [[adr:0022]] {intent: citesAsSourceDocument}
- amends:: [[decisions#Hybrid post-quantum crypto]]
- amends:: [[decisions#VID methods and TSP stack]]
- motivated_by:: [[constraints#TSP wire protocol]] {weight: primary, note: "no composite signature code in tsp_sdk 0.16"}
- motivated_by:: [[decisions#Author-signed messages]]

## Composite did:webvh extension

Owner did:webvh logs use a Credenza extension (`did:webvh:1.0+credenza-composite-v1`) whose update keys and log proofs are composite, because did:webvh 1.0 admits only `eddsa-jcs-2022`.

- cites:: [[adr:0023]] {intent: citesAsSourceDocument}
- amends:: [[decisions#VID methods and TSP stack]]
- motivated_by:: [[decisions#Hybrid post-quantum crypto]] {weight: primary, note: "root keys are composite"}
- motivated_by:: [[constraints#did:webvh]] {note: "v1.0 permits exactly eddsa-jcs-2022"}

ADR 0023 was accepted on 2026-12-22, when owner DID creation moved into M1 with `m1-storage-ingest`.

## Single enforcement path

The ingest pipeline is the only place protocol rules are enforced; they are not also installed as tiramemsu commit-time constraints, and owner-sync re-checks merged statements instead.

- cites:: [[adr:0024]] {intent: citesAsSourceDocument}
- amends:: [[decisions#Layered protocols]]
- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary, note: "the rules the model proves are the rules that run"}

ADR 0024 was accepted on 2026-12-22, when carving `m1-protocols-grants-policy`.

## Language bindings

One UniFFI facade generates Swift, Kotlin and Python bindings and napi-rs exposes it to Node; bindings are thin, never pass secret bytes and are the only crates allowed generated unsafe code.

- cites:: [[adr:0021]] {intent: citesAsSourceDocument}
- amends:: [[decisions#Rust engineering baseline]]
- motivated_by:: [[constraints#Mobile platforms]] {weight: primary}
- motivated_by:: [[decisions#Agents as delegated VIDs]] {note: "owner keys stay in the platform keystore"}

ADR 0021 was accepted on 2026-12-21, after `m0-bindings` built and smoke-tested every artifact and checked each rule mechanically.
