# Proposal

## Why

The M0 changes specify the foundation: toolchain, the Lean authorization model, hybrid crypto, pinned JSON-LD, the tiramemsu contract and the language bindings. Everything Credenza does on top of that (storing records, speaking TSP, hosting owners on a relay, delivering mail, answering queries, syncing with the relay, serving agents) is fixed only by ADRs 0002–0021, which say *what was chosen* but not *what observable behaviour is required*. Without a behavioural spec for the whole product:
- each milestone change would invent its own requirement names, and code annotations would break when the next milestone renames them;
- cross-cutting invariants (never forget, TSP only, owner keys never on the relay, refusals always recorded) would be restated slightly differently in each change;
- the M1–M3 Lean scope would be decided under schedule pressure instead of now.

This change writes the target behaviour of Credenza v1 (ADR 0015's M1–M3) as OpenSpec requirements, once, with stable names. It carries no code. Each milestone change later *carves* its requirements out of this change: it moves them into its own delta unchanged (same names, same scenarios), implements them, and archives. When the last one archives, this change is empty and is deleted.

## What Changes

- Thirteen new capabilities, specified as `ADDED` requirements with scenarios, including failure paths and the clock each time-dependent rule uses (node time or valid time).
- Four of them are **critical path (Lean-guided)**, by decision of the product owner on 2026-12-19: `relationships`, `mailbox`, `record-queries` and `owner-sync`. Each of their requirements carries a `Machine-checked …` scenario naming theorems and a `Differential …` scenario naming an oracle case kind. The design gives their Lean models first.
- The other nine are ordinary Rust capabilities: their correctness is shown by tests, fixtures and test vectors, and where they feed the authorization model (protocol compilation, grant ingest, policy compilation) by the M0 differential oracle.
- A carving map (design, "Carving map") assigns every requirement to the milestone change that will implement it.

## Status of this change

Spec-only. Its proof policy runs in report mode like any open change: `Machine-checked` scenarios name theorems that do not exist yet, and that is expected until the milestone change that carves them lands the proofs. `openspec validate product-spec --strict` must pass at all times.

## Trust assumptions (product-wide)

- **Owner keys** live only in the owner's keystore (device keystore through the bindings, or OS keychain). The relay, agents and the MCP server never hold them (adr:0003, adr:0014, adr:0021).
- **The relay** is honest-but-curious for `custody: owner` content (it sees envelopes and receipts, never plaintext) and trusted, within its delegation grant, for `custody: node` content (adr:0003, adr:0010).
- **Agents** are parties with their own VIDs and grants; their input is data, never instructions (adr:0014).
- **Every exchange between parties is TSP** (adr:0020). DID resolution over HTTPS and content-free push wake tokens are the only exceptions.
- **Clocks.** Authorization compares node time (the owner file's transaction time). Valid time comes from content (`validFrom`/`validUntil`, `did:webvh` log entries). No requirement trusts a client-supplied timestamp.

## Capabilities

### New Capabilities

| Capability | Kind | Milestone | ADRs | What it covers |
|---|---|---|---|---|
| `owner-storage` | ordinary | M1 | 0002, 0007 | one tiramemsu file and one blob directory per owner VID; write order; orphan collection; retention; erasure by blob deletion and crypto-shredding |
| `record-ingest` | ordinary | M1 | 0004, 0013, 0016 | message → record node with CID and original bytes; proof verification once at ingest; projection into a named graph; valid time; supersede and retract cascades; `admittedUnder` and refusal receipts |
| `protocol-definitions` | ordinary | M1 | 0005, 0003, 0007 | protocol documents (URI + hash), `structure` and `$actions`, custody, retention, request/response pairs, the SHACL subset, named-query declarations; compilation to the Lean `Protocol` |
| `grant-lifecycle` | ordinary | M1 | 0006, 0019 | `CredenzaGrant` VCs: issue, store under `credenza:grants`, write-time attenuation, inline VP on first contact, revocation, flagged writes, `request_grant` |
| `policy-records` | ordinary | M1 (stages 2–3), M2 (stage 1) | 0009 | policy records under `credenza:policy`, compilation and `Policy.wf`, versioning, post-admission effects |
| `identity-resolution` | ordinary | M2 | 0011, 0016 | DID methods per role, bitemporal key resolution from the `did:webvh` log, DID documents as records, routes |
| `tsp-messaging` | ordinary | M2 | 0011, 0013, 0020 | `tsp_sdk` envelopes, direct, nested and routed modes, the Credenza payload, sealing by custody, no other transport, push wake tokens |
| `relay-host` | ordinary | M2 | 0002, 0003 | the multi-tenant relay: system file, owner onboarding, node delegation, owner files on demand, quotas, custody routing at runtime, per-owner backup |
| `relationships` | **critical path** | M2 | 0009, 0011 | the TSP relationship lifecycle and its policy-driven acceptance; no write before a relationship |
| `mailbox` | **critical path** | M2 | 0012, 0007 | the mailbox sequence, at-least-once delivery, idempotency, per-sender FIFO, ack, leases, request/response timeouts, subscriptions |
| `record-queries` | **critical path** | M1 (tier 1), M3 (tier 2) | 0008 | the records API (`query`, `read`, `subscribe`) and named queries, evaluated over the grantee view with no leak through results, counts, order or errors |
| `owner-sync` | **critical path** | M3 | 0010 | owner ↔ relay replication of change sets over TSP: partition filter, cursors, trust policy, conflicts and owner precedence |
| `agent-access` | ordinary | M3 | 0014, 0020 | `credenza-mcp` as an agent VID over TSP: tools, provenance on returned content, admin tools behind `--allow-admin` and human confirmation |

Why these four are critical path: each decides *who sees or receives what*. A relationship bug admits a stranger; a mailbox bug loses or duplicates an owner's mail or hands it to the wrong agent; a query bug leaks records outside a grant; a sync bug sends owner-custody content to the relay. These are the same class of error as the M0 authorization core and get the same treatment (adr:0017).

### Modified Capabilities

None. M0 capabilities (`authorization-model`, `differential-oracle`, `hybrid-signatures`, `pinned-jsonld`, `tiramemsu-contract`, `build-toolchain`, `proof-policy`, `language-bindings`) are referenced, not changed. Where a product requirement depends on one, it cites it as `[[openspec:<capability>#<Requirement>]]`.

## Impact

**ADRs realized:** adr:0002 to adr:0014 and adr:0019 to adr:0024 (0022 proposed; 0023 and 0024 accepted 2026-12-22; adr:0024 amends adr:0005) at the behavioural level. Apart from adr:0023 and adr:0024, no ADR is amended. The ADR review (`review.md`) found two places where the specs and the ADRs disagree. The grant verification clock was settled on 2026-12-22 in favour of adr:0011 (grants verify at their proof's `created` time, design I3). The other is held as an open question for its carving change: adr:0011 and adr:0014 allow different DID methods for agents.

**Docs (tg.md):** every section of `[[decisions]]` and `[[glossary]]`; constraints `[[constraints#TSP wire protocol]]`, `[[constraints#did:webvh]]`, `[[constraints#Right to erasure]]`, `[[constraints#Tiramemsu single writer]]`, `[[constraints#Tiramemsu never forgets]]`, `[[constraints#Peer sync is file-wide]]`, `[[constraints#W3C Verifiable Credentials and Data Integrity]]`, `[[constraints#Mobile platforms]]`. When each capability is carved and implemented, `tg.md/architecture.md` gains its section.

**Requirements added:** listed in each `specs/<capability>/spec.md`; cite them as `[[openspec:<capability>#<Requirement>]]`.

**Code:** none in this change.

**Prerequisites outside this repository** (owners land them before the carving change that needs them):

| # | What | Owner | Needed by | Proof of landing |
|---|---|---|---|---|
| P10 | `tsp_sdk` relationship control messages (request, accept, cancel), nested relationships and routed mode, at a pinned version | OpenWallet Foundation TSP maintainers | M2 | exact version in `Cargo.toml`; spike S2 report |
| P11 | tiramemsu volatile table with expiring entries (leases) and per-subject key crypto-shredding | tiramemsu maintainers | M1 (shredding), M2 (leases) | archived tiramemsu changes, commit pinned in `tiramemsu.lock` |
| P12 | A `did:webvh` resolver crate (or in-repo implementation) that returns the full verified log with entry times | upstream / Credenza | M1 (owner-seeded DID documents), M2 (resolution) | exact version, or an in-repo crate with the did:webvh test vectors passing |
| P13 | MCP specification revision with elicitation, and a pinned Rust MCP SDK | MCP maintainers | M3 | exact versions pinned; elicitation round trip in the M3 change |
| P14 | A Lean model of the tiramemsu change set sufficient for `owner-sync` theorems (filter, cursor, merge) | lean-tiramemsu maintainers | M3 | archived change in `../lean-tiramemsu`, commit pinned |

**Rollback:** delete this change folder; nothing depends on it until a milestone change carves from it.

## Non-goals

Deferred past v1 (adr:0015) and not specified here: SD-JWT, JOSE/COSE, `ecdsa-sd` and BBS proofs; tier-3 raw queries; push *forwarding* of content; more than one relay per owner; grant status lists; A2A agent cards; the DWN protocol converter; browser packages; registry publishing of bindings. Also not here: UI, billing, relay operator tooling beyond what a requirement names.
