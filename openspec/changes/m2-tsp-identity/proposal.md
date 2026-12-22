# Proposal

## Why

At the end of M1, an owner store runs in one process. It ingests, enforces and answers queries, but it cannot talk to anyone. Credenza's premise is that every exchange between parties is a TSP message between VIDs, and nothing else (adr:0020). This change adds that layer: TSP envelopes sealed by custody, the canonical Credenza payload, CID-addressed data and chunks, routing through the owner's relay, and identity resolution over HTTPS with bitemporal keys. It is the first M2 change, and the relay, relationships and mailbox build on it.

## What Changes

- **identity-resolution:**
  - Per-role DID methods: `did:webvh` for owners, `did:web` for nodes, `did:peer:2` for pairwise identifiers.
  - HTTPS GET resolution as the only network exchange besides push, cached and expired by node time.
  - Two verification clocks: messages are checked at receipt; grants and credentials at their proof's `created` time, bounded by receipt.
  - Hybrid verification methods, `CredenzaTSPRoute` route entries, and typed, bounded failures.
- **tsp-messaging:**
  - TSP as the only party-to-party protocol, with two confined exceptions: DID resolution and content-free push wake tokens.
  - The JCS payload with a detached composite author signature, and data referenced by CID and chunked above the inline limit.
  - Sealing follows custody; nested delivery through the relay.
  - Routes come from the owner's DID document.
  - Envelopes are bounded and replays are idempotent; stage-one policy sees only the envelope.
  - Browser carriers resume from a stored cursor.

The requirements were carved from `product-spec` unchanged (`scripts/carve-check m2-tsp-identity`).

## M2 sequence

First of three M2 changes: **`m2-tsp-identity`** → `m2-relay-relationships` → `m2-mailbox`. It needs the M1 changes, `m1-storage-ingest` in particular (for `cz-identity`, design D18).

## Capabilities

### New Capabilities

- `identity-resolution` (its remaining 9 requirements; the five M1 requirements are in `m1-storage-ingest`). Ordinary capability. Its results feed `proofOk` and `authorSigOk` of the proven `decide`.
- `tsp-messaging` (all 15 requirements). Ordinary capability. `sealedTo` and `authorSigOk` are checked differentially through the M0 `decide` and `route` kinds.

### Modified Capabilities

None. `hybrid-signatures` (envelope and author suites) and `authorization-model` are used, not changed.

## Impact

**ADRs realized:**
- adr:0011 (VID methods and bitemporal keys, as written);
- adr:0013 (mailbox delivery's TSP layer);
- adr:0016 and adr:0022 (hybrid suites; 0022, the ML-DSA-65 envelope signature, is still proposed);
- adr:0020 (TSP is the only transport);
- adr:0023 (composite owner logs).

No ADR is contradicted.

**Docs (tg.md):**
- `[[decisions#TSP only]]`, `[[decisions#VID methods and TSP stack]]`, `[[decisions#ML-DSA-65 TSP envelopes]]` and `[[decisions#Composite did:webvh extension]]`.
- `tg.md/decisions-transport.md`, accepted at archive (design D20).
- New `identity-resolution` and `tsp-messaging` sections in `tg.md/architecture.md`.

**Binding constraints:**
- `[[constraints#TSP wire protocol]]`
- `[[constraints#TSP SDK transports]]`
- `[[constraints#did:webvh]]`
- `[[constraints#WebAssembly host limits]]`
- `[[constraints#Post-quantum primitives]]`
- `[[constraints#Mobile platforms]]` (push)

**Requirements added:**
- `identity-resolution`: `[[openspec:identity-resolution#DID methods follow the role]]`, `[[openspec:identity-resolution#Resolution is the only HTTPS exchange]]`, `[[openspec:identity-resolution#Messages verify against the key valid at receipt]]`, `[[openspec:identity-resolution#Credential proofs verify against the key valid at creation]]`, `[[openspec:identity-resolution#Verification methods are hybrid]]`, `[[openspec:identity-resolution#Routes are published in the owner document]]`, `[[openspec:identity-resolution#Resolution results expire by node time]]`, `[[openspec:identity-resolution#Resolution failures are typed and bounded]]`, `[[openspec:identity-resolution#Pairwise identifiers come from the handshake]]`
- `tsp-messaging`: `[[openspec:tsp-messaging#TSP is the only party-to-party protocol]]`, `[[openspec:tsp-messaging#Only two exceptions use other transports]]`, `[[openspec:tsp-messaging#Push wake tokens carry no content]]`, `[[openspec:tsp-messaging#Payload is a canonical Credenza message]]`, `[[openspec:tsp-messaging#Messages carry a detached composite author signature]]`, `[[openspec:tsp-messaging#Payload data is referenced by CID]]`, `[[openspec:tsp-messaging#Large data travels in CID-addressed chunks]]`, `[[openspec:tsp-messaging#Sealing follows custody]]`, `[[openspec:tsp-messaging#sealedTo comes from the envelope]]`, `[[openspec:tsp-messaging#Owner-custody messages travel nested through the relay]]`, `[[openspec:tsp-messaging#Routes come from the owner's DID document]]`, `[[openspec:tsp-messaging#Browser carriers resume from a stored cursor]]`, `[[openspec:tsp-messaging#Envelopes are bounded]]`, `[[openspec:tsp-messaging#Replays are idempotent]]`, `[[openspec:tsp-messaging#Stage-one policy sees only envelope fields]]`

**Code:**
- New crates: `cz-tsp`, `cz-resolve` and `cz-push`.
- `cz-identity` is extended, and `cz-model::wire` is added.
- The JavaScript carrier glue goes into the browser package.
- The dependency-feature deny list moves to three allowed crates.

**Prerequisites outside this repository:**

| # | What | Owner | Proof of landing |
|---|---|---|---|
| P10 | `tsp_sdk` with relationship control, nested and routed modes, at a pinned version | OpenWallet Foundation TSP maintainers | `tsp_sdk =0.16.0` in `Cargo.toml`; spike S2 report |

**Dependencies:**
- `tsp_sdk` (`pq` feature).
- An HTTP client in `cz-resolve`, and HTTP/2 in `cz-push`, both chosen in task 1.3 under `cargo deny`.
- The M0 and M1 crates.

**Rollback:** revert the change. Stores from M1 are unaffected: resolution only adds DID versions.

## Non-goals

- The relay host, relationships and their control messages: `m2-relay-relationships`.
- Mailbox delivery, pull and ack: `m2-mailbox`.
- Required did:webvh witnesses (design D6) and interop with TSP implementations that do not read `CredenzaTSPRoute` (design D7).
