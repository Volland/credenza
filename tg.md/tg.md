# Project

This directory defines the high-level concepts, business logic and architecture of the project in markdown, managed with the `tg` CLI (compatible with lat.md). Run `tg check` to validate it.

- [[code-ontology]] — shared vocabulary of intent types and typed edges between intent and code
- [[decisions]] — Credenza's architecture decisions, each citing its ADR and its motivations
- [[constraints]] — external standards, laws and engine limits that bind the design
- [[glossary]] — terms with one exact meaning in specs, Lean and Rust
- [[architecture]] — how the repository is built and checked, one section per capability
- [[decisions-m0]] — design decisions of the M0 toolchain change
- [[decisions-authz]] — design decisions of the M0 authorization-model change
- [[decisions-crypto]] — design decisions of the M0 hybrid-crypto change
- [[decisions-jsonld]] — design decisions of the M0 pinned JSON-LD change
- [[decisions-bindings]] — decisions made while building the M0 language bindings
- [[decisions-transport]] — proposed decisions on how TSP travels on each host, browser included
- [[decisions-relay]] — Decisions of `m2-relay-relationships`; so far those made while building the Lean relationship machine: one-level nesting, cascading cancels, named rules for unlisted cells.
- [[decisions-storage]] — Decisions of `m1-storage-ingest`: owner stores, encrypted blobs, the ingest pipeline and did:webvh verification.
- [[decisions-mailbox]] — Decisions of `m2-mailbox`: sequence = transaction number, receipts as entries, process for ack and claim, grant-named leases, timeouts as entries, `unfetchedTtl`, and the store and relay bindings.
- [[decisions-named-queries]] — Decisions of `m3-named-queries`: a SPARQL text subset, approval by query hash, rows over budget are an error with `LIMIT` checked at install, fixed budget ceilings and the cost model.
- [[decisions-sync]] — Decisions of `m3-sync`: merged statements are re-checked, the erasure log reaches the relay, cursors are per peer, receipts sync to the owner and statement ids are content hashes.
- [[decisions-tiramemsu]] — Decisions of `m0-tiramemsu-contract`: contract tests here, spanning closures excluded and reported, and bundle acceptance driven by the signer's key.
- [[decisions-mcp]] — Decisions of `m3-mcp`: a CLI keystore signer, a fixed ten-tool list and `did:peer:2` only for agent VIDs.
- [[decisions-protocols]] — Decisions of `m1-protocols-grants-policy`: protocol documents, grant credentials, policy records and how they compile to the M0 model.
- [[decisions-queries]] — Decisions of `m1-records-api`: grantee views, uniform not-found, key cursors, deterministic budgets, subscriptions and the Lean query model.
- [[decisions-tsp]] — Decisions of `m2-tsp-identity`: per-role DID methods, HTTPS resolution, two verification clocks, the Credenza payload, sealing by custody, chunks, replay and carriers.
