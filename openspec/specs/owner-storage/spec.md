# owner-storage Specification

## Purpose

How each owner's data is kept: one tiramemsu file and one encrypted blob directory per owner VID, written by one writer at a time, crash-safe, with retention, erasure by key shredding, an erasure log that survives restore, and the same behaviour on native hosts and in the browser.

## Requirements

### Requirement: One store per owner VID
Each owner VID SHALL have exactly one tiramemsu file and one content-addressed blob directory, both named by the lowercase hex SHA-256 of the owner VID string. No operation SHALL write a statement or blob of one owner into another owner's store, and no query SHALL span two owner stores. Opening a store that does not exist SHALL fail with `OwnerNotFound` unless the caller asked to create it. Milestone: M1.

#### Scenario: Two owners are isolated
- **WHEN** owners `did:webvh:a` and `did:webvh:b` each ingest one record in the same process
- **THEN** each store holds exactly its own record node, receipt and blob
- **AND** a records query opened on `did:webvh:a` returns nothing written by `did:webvh:b`

#### Scenario: Unknown owner is not created implicitly
- **WHEN** a host opens the store for an owner VID that has no file, without the `create` flag
- **THEN** the call fails with `OwnerNotFound` and no file or directory is created

#### Scenario: Store names do not depend on VID syntax
- **WHEN** an owner VID contains `/`, `:` and `%` characters
- **THEN** its file and blob directory names are 64 hex characters and contain no path separator

### Requirement: Store layout is versioned
Every owner store SHALL record its layout version as a system statement written when the store is created. Opening a store whose layout version is higher than the running core supports SHALL fail with `UnsupportedLayout { found, supported }` without writing anything; a lower version SHALL be opened only through an explicit, logged migration, never silently. Milestone: M1.

#### Scenario: Newer layout is refused
- **WHEN** a core supporting layout 1 opens a store that records layout 2
- **THEN** the call fails with `UnsupportedLayout { found: 2, supported: 1 }`
- **AND** the file's last transaction number is unchanged

#### Scenario: New store records its layout
- **WHEN** a store is created
- **THEN** its first transaction contains the layout version statement and nothing else

### Requirement: Single writer per owner store
Write transactions on one owner store SHALL be serialized. A second process that opens the same store for writing SHALL fail with `StoreLocked` within 5 seconds instead of waiting indefinitely; readers SHALL see a consistent snapshot as of a committed transaction and never a partial one. Milestone: M1.

#### Scenario: Second writer process is refused
- **WHEN** process A holds the store open for writing and process B opens it for writing
- **THEN** B fails with `StoreLocked` within 5 seconds and A's writes continue

#### Scenario: Concurrent writers in one process serialize
- **WHEN** two tasks in one process ingest 100 messages each into the same store
- **THEN** all 200 are committed, transaction numbers are strictly increasing and no ingest fails

#### Scenario: Reader sees whole transactions
- **WHEN** a reader queries while a writer commits a record together with its projection
- **THEN** the reader sees either both the record node and its projected graph or neither

### Requirement: Blobs are content addressed
A blob SHALL be stored under the CIDv1 (codec `raw`, multihash sha2-256, multibase base32 lower) of its plaintext bytes. Writing a blob whose CID already exists SHALL be a no-op. Every read SHALL recompute the hash after decryption and fail with `BlobCorrupt { cid }` on mismatch, never returning the bytes. Milestone: M1.

#### Scenario: Duplicate blob write is a no-op
- **WHEN** the same 10 KiB payload is written twice
- **THEN** one blob file exists and both writes return the same CID

#### Scenario: Corrupted blob is detected
- **WHEN** one byte of a stored blob file is flipped on disk and the blob is read
- **THEN** the read fails with `BlobCorrupt` naming the CID and returns no bytes

### Requirement: Blob content is encrypted under the record key
Blob bytes at rest SHALL be encrypted with ChaCha20-Poly1305 under the content key of the record that references them (its tiramemsu data-subject key), with the CID as associated data, so that shredding the record key also makes any copy of the blob, including copies in backups, unreadable. Receipt-only blobs SHALL use the receipt's subject key. Milestone: M1.

#### Scenario: Blob file holds no plaintext
- **WHEN** a record with data `{"name":"Alice Example"}` is ingested and its blob file is scanned
- **THEN** the byte string `Alice Example` does not occur in the file

#### Scenario: Swapped blob fails authentication
- **WHEN** the encrypted blob files of two records are swapped on disk and one is read
- **THEN** the read fails with `BlobCorrupt` because the associated data does not match

### Requirement: Blob before graph
The core SHALL write and durably flush a blob before it commits any statement that references the blob's CID, so that after any crash every committed reference to a non-erased blob resolves to a stored blob. A crash between the two steps SHALL leave at most an unreferenced blob and no statement. Milestone: M1.

#### Scenario: Crash after blob write
- **WHEN** the process is killed after the blob is flushed and before the graph commit, and the store is reopened
- **THEN** no record or receipt references the CID, and the blob is an orphan

#### Scenario: Committed references always resolve
- **WHEN** a crash-injection test kills ingest at each of its write points 1,000 times and reopens the store each time
- **THEN** every CID referenced by a committed, non-erased record or receipt resolves to a readable blob

### Requirement: Orphan blobs are collected on open
On opening a store for writing, before the first write, the core SHALL delete every blob that no committed statement references, and SHALL report the number deleted and their total size. Collection SHALL run under the write lock so that it never races an ingest. Milestone: M1.

#### Scenario: Orphan is removed
- **WHEN** a store with one orphan blob of 4 KiB is opened for writing
- **THEN** the orphan is deleted and the open reports `orphansCollected: 1, bytes: 4096`

#### Scenario: Referenced blobs survive collection
- **WHEN** a store with 50 referenced blobs and no orphans is opened for writing
- **THEN** all 50 blobs remain and the open reports `orphansCollected: 0`

### Requirement: Retention expiry erases content only
Each record and receipt SHALL carry the retention of its protocol type: `forever`, `ttl` or `until-ack`. When a `ttl` elapses in node time, or an `until-ack` item is acked, the core SHALL delete the blob and shred the record's content key in one transaction that records `expiredAt` (node time), and SHALL keep the record node, receipt, CID, author, provenance and admission layers. Milestone: M1.

#### Scenario: TTL expiry
- **WHEN** a record with retention `ttl: PT1H` was received at node time T and the expiry sweep runs at T + 1h
- **THEN** its blob is deleted, its content key is shredded and `expiredAt` is recorded
- **AND** the record node, its CID and its `admittedUnder` layer are still returned by a provenance query

#### Scenario: Not yet expired
- **WHEN** the expiry sweep runs at T + 59m for the same record
- **THEN** nothing about the record changes

#### Scenario: Forever is never swept
- **WHEN** a record with retention `forever` is 10 years old in node time and the sweep runs
- **THEN** its blob and content key are untouched

### Requirement: Owner-requested erasure
The owner, and only the owner VID, SHALL be able to erase any record: the core SHALL delete its blob, shred its content key so its projected literals become unreadable, and record `erasedAt` (node time) and the erasure request's CID, keeping the record's structure and provenance. Erasure SHALL be irreversible; a request from any other VID SHALL be refused with rule `erase-not-owner`. Milestone: M1.

#### Scenario: Owner erases a credential
- **WHEN** the owner erases a record holding a verifiable credential
- **THEN** reading its data fails with `ContentErased` and its projected literals read as erased
- **AND** a provenance query still returns its CID, author, `receivedAt`, `admittedUnder` and `erasedAt`

#### Scenario: Grantee cannot erase
- **WHEN** a grantee with `delete` on the record's path sends an erasure request
- **THEN** it is refused at stage `admission` with rule `erase-not-owner` and a refusal receipt is written

#### Scenario: Later backups hold no erased content
- **WHEN** a backup is taken after the erasure and restored
- **THEN** it contains neither the record's blob nor its content key, and reading the data fails with `ContentErased`

### Requirement: Structure is never deleted
No API of the core SHALL delete or modify a committed statement; retraction, supersession, expiry and erasure SHALL be expressed as new statements or key shredding. A direct SQL `DELETE` or `UPDATE` on a statement row SHALL be rejected by the tiramemsu triggers. Milestone: M1.

#### Scenario: Direct delete is rejected
- **WHEN** a test opens the owner file with SQLite directly and runs `DELETE` on a statement row
- **THEN** the statement fails and the row count is unchanged

#### Scenario: Retraction keeps history
- **WHEN** a record is retracted at transaction t and the graph is read as of t − 1
- **THEN** the record's projected statements are returned as they were before the retraction

### Requirement: Backups are consistent units
A backup of an owner SHALL contain a snapshot of the tiramemsu file as of one committed transaction t and every blob referenced by a non-erased, non-expired statement as of t. Restore SHALL verify every such blob exists and decrypts with a matching hash, and SHALL fail with `BackupIncomplete { missing }` without opening the store otherwise. Milestone: M1.

#### Scenario: Blob missing from backup
- **WHEN** a backup is restored after one referenced blob was removed from it
- **THEN** restore fails with `BackupIncomplete` naming that CID and the restored store is not opened

#### Scenario: Backup during writes
- **WHEN** a backup runs while 1,000 messages are ingested concurrently and is restored
- **THEN** restore succeeds and the restored store equals the source as of the backup's transaction t

### Requirement: Erasures survive restore
Each admitted erasure request SHALL also be appended, as its signed message bytes, to the owner's erasure log, a file beside the store that no backup contains. Restore SHALL take an erasure log and re-apply every request in it whose record is in the snapshot before the restored store opens; a request whose author signature fails SHALL stop the restore with `ErasureLogInvalid { entry }`. Milestone: M1.

#### Scenario: Backup older than an erasure
- **WHEN** a backup taken at transaction 100 is restored with the erasure log after the record it holds was erased at transaction 120
- **THEN** reading the record's data fails with `ContentErased` and its `erasedAt` is the original erasure's node time

#### Scenario: Tampered erasure log
- **WHEN** an entry of the erasure log has a modified byte
- **THEN** restore fails with `ErasureLogInvalid` naming that entry and the restored store is not opened

### Requirement: Same storage behaviour on native and wasm32
The storage layer SHALL reach files and blobs only through the `StoreHost` and `BlobStore` traits, with a native filesystem host and a wasm32 host over the browser's Origin Private File System. The storage test suite SHALL run unchanged against both hosts, and the wasm32 build SHALL have no other file or network access. Milestone: M1.

#### Scenario: Suite passes on both hosts
- **WHEN** the storage test suite runs natively and in a headless browser under wasm32
- **THEN** both runs pass the same test list

#### Scenario: Quota exceeded in the browser
- **WHEN** the wasm32 host reports that the origin quota is exhausted during a blob write
- **THEN** the ingest fails with `StorageFull`, nothing is committed and the store remains usable
