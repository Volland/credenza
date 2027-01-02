## Why

A change set carries statements only. Record data and DID documents live in encrypted blobs beside
the graph (`dataCid`, `cz_store::read_data`), so a receiver of a change set holds the structure of a
record but not its content, and cannot run the `m3-sync` D2 re-check: the author signature is
verified against a DID document that is itself a blob (`cz_ingest::did::document_at`).

## What Changes

- A new TSP payload `credenza/sync/blob/v1` carries one blob: its CID, its stored ciphertext and its
  content key, inside the sealed TSP message between the owner and node VIDs. Nothing travels
  outside TSP.
- The sender offers only blobs of the relay partition: node-custody records, receipts and system
  records such as DID versions. An owner-custody blob is never offered, and a receiver refuses one
  with `sync/owner-custody`.
- The receiver decrypts with the carried key, verifies `Cid::of(plaintext) == cid`, stores the
  ciphertext and the key as the record's content key, and only then merges the statements that
  reference the CID (blob before graph). Erasure, which already destroys the record key, therefore
  makes the relay's copy unreadable when the erasure log reaches it.
- The D2 re-check runs over blobs and statements together: the author signature of each merged
  record against the DID documents now held, and the data binding `dataCid`.
- A pull names the CIDs a receiver lacks (`credenza/sync/pull/v1` gains a `wantBlobs` list), so a
  resumed sync transfers each blob once.

## Impact

- Capabilities: `owner-sync` (ADDED: blob transfer, blob before merge, blob custody).
- Code: `cz-sync` (`wire`, `store`), `cz-store` (blob write by CID for a merge), `cz-ingest`
  (`recheck` over merged records).
- Lean: the model gains the set of blob CIDs a side holds, so the partition theorem covers blobs.
- Unblocks `m3-sync` tasks 5.3 and 5.5.
