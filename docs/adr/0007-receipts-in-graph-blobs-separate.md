---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# Receipts in the graph, payload bytes in a content-addressed blob store, retention per protocol

## Context and Problem Statement

Tiramemsu never deletes rows. A mailbox is high-churn and disposable, `custody: owner` ciphertext is useless after it's acked, and large payloads would bloat the term dictionary. Crypto-shredding only works for keys the store holds.

## Considered Options

<option id="all-in-graph" outcome="rejected">

Everything in the graph, with ack meaning retract. Ciphertext stays forever and storage grows without bound.

</option>

<option id="split" outcome="chosen">

The graph holds receipt statements (sender VID, CID, size, `receivedAt`, TTL, protocol hint). Bytes live in a content-addressed blob directory beside each owner file. Ack means a graph retraction plus a blob delete.

</option>

<option id="volatile-queue" outcome="rejected">

Use tiramemsu's volatile table as the queue. It's meant for small upserted values, with no ordering and no blobs.

</option>

## Decision Outcome

Chosen option: "split", with each protocol declaring `retention: forever | ttl | until-ack`:

- `custody: owner`: the blob is deleted on ack or TTL. The receipt stays.
- `custody: node`: the projected graph is sealed with the record as the data subject. `ttl` and `until-ack` shred the record key and delete the blob, while structure and provenance stay.
- Owner-requested erasure works the same way for any record.
- Write order: blob first, then the graph commit. Orphan blobs are collected on startup.

### Consequences

<consequence kind="good">

"Never forget" stays true for structure and provenance and honest about content.

</consequence>

<consequence kind="bad">

Each owner is now a file plus a blob directory, and the two must be kept consistent and backed up together.

</consequence>
