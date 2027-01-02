## Context

`m3-sync` moves statements. Record data and DID documents are blobs encrypted under the record's
data-subject key (`owner-storage` "Blob content is encrypted under the record key"). The D2 re-check
needs the DID documents, and a relay is useless for node-custody records without their content.

## Decisions

### D1: The ciphertext and its key travel together

A blob payload carries the stored ciphertext, the CID (its associated data) and the content key, in
a sealed TSP message. The receiver does not re-encrypt: it stores the ciphertext as it is and the
key as the record's `contentKey` statement, which tiramemsu seals under the record's subject key on
the receiver's side. Rejected: plaintext over TSP with re-encryption under a receiver key, which the
owner chose against because the ciphertext then differs between the two stores.

### D2: One erasure destroys both copies

The receiver holds the same key, so the erasure log entry that destroys the key on the owner
destroys it on the relay when the log reaches it (`m3-sync` D3). The key is never written outside
the store's sealed statement and is zeroized after use.

### D3: Offers are computed from the partition

The sender lists the `dataCid` values referenced by the exported relay-partition statements, and the
receiver's pull names the CIDs it lacks (`wantBlobs`), so a resumed sync sends each blob once.

### D4: Re-check after the blobs

The D2 re-check of `m3-sync` runs between the blob store and the statement merge, over the stored
DID documents and the record data.

## Risks

- The key travels: TSP sealing between the two VIDs is its only protection, and a relay that later
  leaks a key exposes a node-custody blob. Owner-custody keys never travel (D3 of the spec).
- Large blobs: one payload per blob, with the TSP payload ceiling of the M2 mailbox, so a blob over
  the ceiling needs chunking (out of scope; refused with `sync/blob-too-large`).
