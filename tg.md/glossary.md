---
type: Concept
---
# Glossary

Terms with one exact meaning in Credenza. Use them in specs, Lean names and Rust types alike.

## Owner VID

The verifiable identifier (did:webvh) that owns one tiramemsu file, its protocols, grants and policy; the root of every delegation grant chain.

- defines:: [[adr:0002]]

## Node VID

The relay's own identifier; it reads `custody: node` messages under a delegation grant from the owner and never holds owner keys.

- defines:: [[adr:0003]]

## Agent VID

An identifier of one agent acting for an owner, with its own keys and a grant; never the owner itself.

- defines:: [[adr:0014]]

## Custody

Who may decrypt a protocol's payloads: `node` (the relay, under delegation) or `owner` (only the owner core; the relay stores ciphertext).

- defines:: [[adr:0003]]

## Record

An immutable, author-signed message admitted into an owner's store: CID, protocol and hash, author, bytes in the blob store, proof result.

- defines:: [[adr:0004]]

## Projection

The named graph, named by its record, holding the expanded JSON-LD quads of a verified record.

- defines:: [[adr:0004]]

## Protocol

A signed JSON-LD document of types, structure with `$actions`, named predicates and named queries, identified by URI plus content hash.

- defines:: [[adr:0005]]

## Grant

A `CredenzaGrant` VC giving a grantee VID a scope (protocol, path, actions, filter, validity, conditions, delegation depth) over an owner's store.

- defines:: [[adr:0006]]

## Relay grant

A grant of kind `relay`, issued by a message's author to its sender with action `process`, that binds the author to the sender; it is never part of a delegation chain and never authorizes a write.

- defines:: [[adr:0019]]

## Node time

The node-assigned receive time of a message, increasing within each owner file; grant windows, revocations and grantee views are compared against it, never against client-supplied timestamps.

- defines:: [[adr:0006]] {note: "validity and revocation are judged at node time"}

## Attenuation

The rule that each link of a grant chain has a scope contained in its parent's scope and a smaller delegation depth.

- defines:: [[adr:0006]]

## Admission

The decision to accept a message into the store, always with a witness: the protocol action or grant chain it was admitted under.

- defines:: [[adr:0006]]

## Policy

The owner's signed, restrict-only rules, evaluated at the envelope, admission and post-admission stages.

- defines:: [[adr:0009]]

## Stage

One of the three policy evaluation points: envelope (before decryption), admission, post-admission. Every refusal names its stage and rule.

- defines:: [[adr:0009]]

## Receipt

A graph statement that a message arrived, was refused, acked or timed out, with sender, CID, size and times; it outlives the payload.

- defines:: [[adr:0007]]

## Mailbox sequence

The per-owner monotonic cursor over receipts: the tiramemsu transaction number of each entry's arrival or timeout. Numbers only increase, and gaps are allowed.

- defines:: [[adr:0012]]
- defines:: [[openspec:mailbox#The mailbox sequence is the transaction number]]

## Lease

A short, exclusive claim on a mailbox entry by the owner or one grantee, held in the tiramemsu volatile table so it leaves no history. Its holder IRI names the grant, and it ends at expiry or when that grant's chain is revoked.

- defines:: [[adr:0012]]
- defines:: [[openspec:mailbox#Leases are exclusive and expire at node time]]

## Pull filter

A narrowing of a mailbox pull or subscription to at most one protocol and one sender. It runs after `mayPull`, so it can hide entries but never show one the grant does not allow.

- defines:: [[openspec:mailbox#Pull returns visible entries after the cursor]]

## Mailbox operation payload

A `pull`, `ack`, `claim`, `release` or `subscribe` sent over TSP as a `credenza/mailbox/v1` payload. The TSP sender acts, the operation is answered with a reply sealed back to it, and the operation is never stored.

- defines:: [[openspec:tsp-messaging#Mailbox operations are typed TSP payloads]]

## Change set

A tiramemsu `export_changes` result, filtered to the relay's partition and wrapped in a signed bundle, sent between owner and node over TSP.

- defines:: [[adr:0010]]

## Composite signature

An Ed25519 signature and an ML-DSA-65 signature over the same bytes; valid only when both halves verify.

- defines:: [[adr:0016]]

## Proof strength

The layer on a verified record saying whether its issuer proof was `hybrid`, `post-quantum` or `classical`; policy can require more than classical.

- defines:: [[adr:0016]]

## Grantee view

The view a grantee's reads and named queries run on: only readable records' graphs, clipped in transaction time to the grant's start unless `history: true`.

- defines:: [[adr:0008]]
- defines:: [[openspec:record-queries#Responses depend only on the grantee view]]
- cites:: [[decisions-queries#The view is computed first, and evaluation only ever sees it]] {intent: citesAsSourceDocument}

## Relationship state

The per-peer state of `Credenza.Relationship`: `none`, `requested`, `pending`, `accepted`, `declined` or `cancelled`; only `accepted` admits writes from that peer.

- defines:: [[adr:0009]]

## Acceptance mode

How a pending inbound relationship is decided: `auto`, `vp-gated` (a verified presentation matching a predicate) or `owner-approved`.

- defines:: [[adr:0009]]

## Mailbox entry

The receipt of one accepted arrival, or a request's timeout, at one mailbox sequence number; acks and retention change only its `acked` and `blob` fields, never remove it.

- defines:: [[adr:0012]]
- defines:: [[openspec:mailbox#Every accepted arrival has exactly one entry]]

## Named query

A parameterized query declared in a protocol and approved by the owner, run with a fixed query budget against the grantee view only.

- defines:: [[adr:0008]]

## Query budget

The row, step and binding limits a query runs under, all counted by the model; exceeding one is a deterministic `BudgetExceeded` naming the limit.

- defines:: [[adr:0008]]
- cites:: [[decisions-queries#Deterministic budgets]] {intent: citesAsSourceDocument}

## Relay partition

What the relay holds of an owner: system protocols, `custody: node` record graphs and receipts, never `custody: owner` content.

- defines:: [[adr:0010]]

## Wake token

The opaque, content-free push payload (APNs or FCM) that tells a device to pull its mail over TSP: 16 random bytes, redeemable once.

- defines:: [[adr:0020]]
- defines:: [[openspec:tsp-messaging#Push wake tokens carry no content]]
- cites:: [[decisions-tsp#Push lives in cz-push]] {intent: citesAsSourceDocument}

## System file

The relay's own store of routing table, quotas and owner registry; it holds no owner content.

- defines:: [[adr:0002]]

## Owner store

One owner VID's tiramemsu file plus its encrypted blob directory, both named by the hex SHA-256 of the VID; opened by one writer at a time.

- defines:: [[openspec:owner-storage#One store per owner VID]]
- cites:: [[decisions-storage#Store naming by VID hash]] {intent: citesAsSourceDocument}

## Data-subject key

The per-subject key tiramemsu seals sensitive literals under; destroying it erases every sealed value of that subject while all rows stay.

- cites:: [[decisions-storage#Erasure and expiry are key shredding plus blob deletion]] {intent: citesAsSourceDocument}

## Erasure log

The owner's append-only list of signed erasure requests, kept outside backups and re-applied by restore, so a restored backup never brings erased content back.

- defines:: [[openspec:owner-storage#Erasures survive restore]]
- cites:: [[decisions-storage#Erasure log of signed requests, replayed on restore]] {intent: citesAsSourceDocument}

## Key cursor

The order key `(addedAt, id)` of the last row a page returned, sent back to fetch the next page; it names only a row the caller has already seen and stays stable as records are added.

- defines:: [[openspec:record-queries#Pagination is stable under appends]]
- cites:: [[decisions-queries#Order key (addedAt, id) and key cursors]] {intent: citesAsSourceDocument}

## Uniform not-found

The single `NotFound` answer, byte-identical, that a read gives for a record that is missing, invisible, retracted or outside the grant window, so a read never reveals existence.

- defines:: [[openspec:record-queries#Read hides existence]]
- cites:: [[decisions-queries#Uniform not-found]] {intent: citesAsSourceDocument}

## Named query

A parameterised `SELECT` template that a protocol declares under `queries`, written in a small SPARQL text subset. A grantee runs it by id and arguments, only after the owner approves its hash, and it sees only the grantee view.

- defines:: [[decisions-named-queries#Named queries use a SPARQL text subset]]
- defines:: [[openspec:protocol-definitions#Named queries are declared with budgets]]
- cites:: [[decisions-named-queries#Approval binds to the hash of the query alone]] {intent: citesAsSourceDocument}

## Query budget

The three limits a named query declares and install checks: `maxRows`, `maxSteps` and `maxBindings`, at most 10,000, 1,000,000 and 100,000. Counting is deterministic, so every host fails at the same point.

- defines:: [[decisions-named-queries#Budget ceilings are fixed by the protocol rules]]
- defines:: [[openspec:record-queries#Query budgets are deterministic]]
- cites:: [[decisions-named-queries#The cost model is part of the Lean model]] {intent: citesAsSourceDocument}
