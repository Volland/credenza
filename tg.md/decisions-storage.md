---
type: Decision
status: accepted
date: 2026-12-23
openspec: [owner-storage, record-ingest, identity-resolution]
---
# M1 storage and ingest decisions

Design decisions D1–D19 of the `m1-storage-ingest` change: how owner stores, blobs, ingest and did:webvh verification are built.

## Store naming by VID hash

File and blob directory are named by the lowercase hex SHA-256 of the owner VID string, with the VID itself recorded inside the store. The relay's system file maps VIDs to stores.

- motivated_by:: [[decisions#File per owner VID]] {weight: primary}

<option id="vid-hash-names" outcome="chosen">

Fixed-length, separator-free names that work on every filesystem and in OPFS, and that reveal nothing about the VID in a directory listing.

</option>

<option id="escaped-vid-names" outcome="rejected">

Percent-escaped VIDs as file names. Readable, but `did:webvh` VIDs can exceed path-length limits on some platforms, and escaping rules differ between hosts.

</option>

## Blobs encrypted under the record's content key

Blob bytes are encrypted at rest with ChaCha20-Poly1305 under a per-record content key that tiramemsu seals under the record's data-subject key, using the CID as associated data.

The CID stays the CID of the plaintext, because ADR 0004 names records by their original bytes.

- motivated_by:: [[decisions#Receipts and blobs]] {weight: primary}
- motivated_by:: [[constraints#Right to erasure]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="encrypt-blobs" outcome="chosen">

One shred erases the content everywhere it was copied, including backups and the relay's partition. Erasure no longer depends on every copy of a blob being found and deleted.

</option>

<option id="plaintext-blobs" outcome="rejected">

Plain blobs, deleted on erasure. Copies in backups would survive erasure, which fails the right-to-erasure constraint for any backup kept past the erasure.

</option>

## Write order: blob first, orphan collection on open

As ADR 0007 requires. Collection runs under the write lock before the first write, so it cannot race ingest.

- motivated_by:: [[decisions#Receipts and blobs]]
- motivated_by:: [[constraints#Tiramemsu single writer]]

<option id="collect-on-open" outcome="chosen">

Simple, and correct because only one writer exists.

</option>

<option id="refcount-journal" outcome="rejected">

A write-ahead journal of pending blobs. It adds a second log to keep consistent with tiramemsu, for no gain over a scan on open.

</option>

## Erasure and expiry are key shredding plus blob deletion

The record node, CID and layers stay, and `erasedAt`/`expiredAt` are new statements.

- motivated_by:: [[constraints#Right to erasure]] {weight: primary}
- motivated_by:: [[constraints#Tiramemsu never forgets]]

## Erasure log of signed requests, replayed on restore

Every admitted erasure request (an owner-signed message) is also appended to an erasure log beside the store, outside every backup.

Restore re-applies the log before the store opens, so an old backup cannot bring back a shredded key. The log holds no content, only the signed requests, so keeping it is consistent with never forgetting provenance. Until `m3-sync` replicates the log to the relay, a restore on a new device has only the log it is given. Settled with the owner on 2026-12-22.

- motivated_by:: [[constraints#Right to erasure]] {weight: primary}
- motivated_by:: [[constraints#Tiramemsu never forgets]]
- motivated_by:: [[decisions#Receipts and blobs]]

<option id="erasure-log-replay" outcome="chosen">

Erasures become recorded, verifiable facts (each entry is the owner's signed request), and restore re-applies them idempotently.

</option>

<option id="keys-outside-backup" outcome="rejected">

Keep content keys in a separate key file wrapped by the owner keystore. That file needs its own durable copy, which reintroduces the same problem.

</option>

<option id="backup-epoch-keys" outcome="rejected">

Encrypt backups under an epoch key destroyed at each erasure. One erasure would make every older backup useless.

</option>

## Host traits for native and wasm32

`StoreHost` (open, lock, snapshot) and `BlobStore` (put, get, delete, list). A native filesystem host, and a wasm32 host over the Origin Private File System.

- motivated_by:: [[constraints#WebAssembly host limits]] {weight: primary}
- motivated_by:: [[decisions#Rust engineering baseline]]

## One pipeline with a fixed step order

decode → bind data → author signature → `decide`/`route` → issuer proofs → shapes → blob → commit.

Signature and data checks come before `decide`, because `decide` takes `authorSigOk` as input. Proof verification and shapes come after `decide`, so that unauthorized senders cannot make the node spend CPU on RDFC.

- motivated_by:: [[decisions#Record plus projection]] {weight: primary}
- motivated_by:: [[decisions#Author-signed messages]]
- motivated_by:: [[decisions#Lean-guided specification]]

<option id="proofs-after-decide" outcome="chosen">

Expensive canonicalization runs only for authorized messages.

</option>

<option id="proofs-before-decide" outcome="rejected">

Verify everything first. This is a denial-of-service lever: any related party could force RDFC work on the owner's store.

</option>

## Record id = CID of the signed message

The data CID is a separate statement. Re-delivery of the same message is idempotent (`Existing`). Refused messages are re-evaluated on every delivery, because state changes (an accepted relationship, a new grant) can turn a refusal into an admission.

- motivated_by:: [[decisions#Mailbox delivery]]
- motivated_by:: [[decisions#Restrict-only policy]]

<option id="reevaluate-refusals" outcome="chosen">

Every refusal is recorded, and a later admission is still possible. Envelope-policy rate limits bound the cost.

</option>

<option id="cache-refusals" outcome="rejected">

Cache refusals by hash. A message refused before its sender's relationship was accepted would stay refused forever.

</option>

## Author key resolved at node time

Ingest checks the author signature against the verification method valid at the message's node time, taken from the stored DID-document records. `dateCreated` is client-supplied and never trusted for key selection.

- motivated_by:: [[decisions#VID methods and TSP stack]]
- motivated_by:: [[decisions#Hybrid post-quantum crypto]]

## Owner-seeded DID documents in M1

In M1, with no network, an author's DID document is known only when the owner imports it; ingest refuses an unknown author with `author-unresolvable`.

M1 has no network, so the owner imports authors' `did:webvh` logs (or `did:peer:2` identifiers) into the store. Imports go through the same log verifier and storage as M2 resolution, so the identity-resolution requirements for log verification, pre-rotation, stored versions and forks are carved into `m1-storage-ingest`; M2 adds fetching over HTTPS. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#VID methods and TSP stack]] {weight: primary}
- motivated_by:: [[decisions#Author-signed messages]]

<option id="owner-seeds-dids" outcome="chosen">

Real third parties can write in M1, and nothing verified in M1 is verified differently in M2.

</option>

<option id="peer-only-m1" outcome="rejected">

Accept only the owner and `did:peer:2` authors in M1. Authors on `did:web(vh)` could not write until M2.

</option>

<option id="fixture-resolver" outcome="rejected">

An injected in-memory resolver for tests only. M1 could not ingest from real third parties.

</option>

## Size limits

The inner message stays at most 16 KiB (it holds only metadata and a CID).

Blob `maxSize` defaults to 1 MiB, and a protocol type may declare its own up to a hard ceiling of 64 MiB. The numbers are revisited after M1 profiling. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Receipts and blobs]]

## Unverified credentials only when opted in

A failed proof always refuses. A credential with no verified proof is refused, unless its type sets `allowUnverified`. In that case it is projected and flagged, and default queries exclude it.

- motivated_by:: [[decisions#Record plus projection]]
- motivated_by:: [[constraints#W3C Verifiable Credentials and Data Integrity]]

<option id="flagged-projection" outcome="chosen">

ADR 0004 allows storing unverified credentials under a flag. Projecting them keeps queries uniform, and the flag keeps them out of default views.

</option>

<option id="store-unprojected" outcome="rejected">

Store unverified credentials as blobs only. Protocols that opt in could not then query them at all.

</option>

## Graph name urn:cz:record:<cid>

One named graph per record, and the cascade retracts exactly that graph. Child records are never cascaded.

- motivated_by:: [[decisions#Record plus projection]]

<option id="no-child-cascade" outcome="chosen">

Replies belong to their authors. Deleting a thread does not delete other parties' records. A protocol that wants a cascade can express it later as a post-admission effect.

</option>

<option id="child-cascade" outcome="rejected">

DWN-style pruning. This lets one author retract other authors' records.

</option>

## Resolved versions are records with valid time

Each verified `did:webvh` entry becomes a record under `credenza:dids` with valid time from `versionTime`; key lookup is a `valid_at` view.

- motivated_by:: [[decisions#Record plus projection]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="dids-as-records" outcome="chosen">

Bitemporal key resolution is a plain query, and history survives the DID host going away.

</option>

<option id="cache-only" outcome="rejected">

An expiring cache. Past signatures could not be explained after the host disappears.

</option>

## Logs only grow

A shorter or divergent log is a fork: fail, keep stored versions, notify.

- motivated_by:: [[constraints#did:webvh]]

<option id="append-only-check" outcome="chosen">

Compare the stored prefix entry by entry before accepting new entries.

</option>

<option id="latest-wins" outcome="rejected">

Replace with whatever the host serves. A compromised host could rewrite history.

</option>

## Pin tiramemsu for M1 before the contract lands

M1 pins tiramemsu at a main-line revision containing crypto-shredding, without waiting for the `m0-tiramemsu-contract` prerequisites.

M1 pins tiramemsu at an exact revision that contains the archived `add-crypto-shredding` (commit `dc6914b`, or a later one on its main line). `m0-tiramemsu-contract` raises the pin when filtered export and signed bundles v2 land. M1 uses only what is already archived there: files, named graphs, valid time, never-forget triggers, the volatile-free write path and per-subject shredding.

- motivated_by:: [[constraints#Tiramemsu never forgets]]
- motivated_by:: [[constraints#Right to erasure]] {weight: primary}

<option id="pin-shredding-revision" outcome="chosen">

M1 starts now. The contract's prerequisites matter only to M3 sync, and raising a pin later is a one-line change checked by the contract tests.

</option>

<option id="wait-for-contract" outcome="rejected">

Start M1 only after `m0-tiramemsu-contract` archives. That blocks all of M1 on two tiramemsu changes that M1 does not use.

</option>

`m2-relay-relationships` task 1.3 raised the pin to `67d546c`, the tiramemsu v0.15.1 release, for the P11 leases (archived `add-volatile-leases`). It descends from the M1 pin. Its release branch had not been merged into tiramemsu `main` when it was pinned.

## did:webvh verification in-repo (cz-identity)

P12 is met by an in-repo, pure crate, `cz-identity`, that verifies standard did:webvh 1.0 logs and the adr:0023 composite extension with no I/O.

P12 is met by an in-repo, pure crate, `cz-identity`: `WebvhLog::verify` checks SCID, the entry-hash chain, entry and witness proofs, `versionTime` order and pre-rotation, for both standard did:webvh 1.0 (`eddsa-jcs-2022`) and the adr:0023 extension (`credenza-composite-jcs-v1`). It has no I/O, so the same verifier serves owner-seeded imports now and HTTPS resolution in M2.

- motivated_by:: [[decisions#Composite did:webvh extension]] {weight: primary}
- motivated_by:: [[constraints#did:webvh]]
- motivated_by:: [[constraints#WebAssembly host limits]]

<option id="in-repo-verifier" outcome="chosen">

The composite extension exists only in Credenza, so an upstream resolver could not verify owner logs anyway. A pure crate builds for wasm32 and is fuzzable.

</option>

<option id="upstream-resolver" outcome="rejected">

An upstream did:webvh resolver crate. It would verify only standard logs and bring an HTTP client into the core. It may still serve as a cross-check in tests for standard logs.

</option>

## Compiled protocol, grant and policy inputs until M1's second change

Until `m1-protocols-grants-policy` lands, ingest takes its compiled protocol, grant and policy inputs through a `CompiledInputs` trait, built by test builders.

`ingest` takes the M0 model's compiled values (`Protocol`, `Grant`, `Policy`) plus a per-type `TypeRules { dataFormats, contexts, maxSize, retention, custody, allowUnverified, requiredStrength }` from a `CompiledInputs` provider. In this change, tests build them directly. `m1-protocols-grants-policy` adds the documents and credentials that compile into them, and the shapes step is a no-op until it adds shapes.

- motivated_by:: [[decisions#Lean-guided specification]]
- motivated_by:: [[decisions#Layered protocols]]

<option id="compiled-inputs" outcome="chosen">

`decide` already takes compiled values, and the M0 oracle corpora use them, so the replay test runs from day one.

</option>

<option id="protocols-first" outcome="rejected">

Carve protocols before ingest. Protocol install itself writes records, which needs ingest.

</option>

## Local entry in M1, same signed form as TSP

Before M2 there is no TSP. `ingest` receives the signed form `{"type":"credenza/message/v1","message":M,"authorSig":S,"data"?}` through the local API, with the TSP sender equal to the author.

M2 wraps that same form in TSP envelopes, so nothing stored in M1 changes meaning in M2.

- motivated_by:: [[decisions#Author-signed messages]] {weight: primary}
- motivated_by:: [[decisions#TSP only]]
