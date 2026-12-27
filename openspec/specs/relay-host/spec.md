# relay-host Specification

## Purpose

How a relay hosts many owners: one core instance per owner file, opened on demand, beside a system file that holds only routing, quotas, registry and tombstones; onboarding over TSP with a node delegation grant that bounds node-custody processing; envelope-stage quotas that count refused messages; custody routing that refines `route`; tenant isolation, no owner keys on the relay, consistent per-owner backups, crash recovery that keeps write order, and export and offboarding that leave only a tombstone.

## Requirements

### Requirement: One core instance per owner file
`credenza-relay` SHALL host each owner as one tiramemsu file and one blob directory, opened by one embedded core instance with the same code as the owner's device core, with exactly one writer per file. Every message, query and sync exchange for an owner SHALL be served by that owner's instance only. Milestone: M2.

#### Scenario: Two owners, two files
- **WHEN** the relay hosts owners `did:webvh:…:alice` and `did:webvh:…:bob`
- **THEN** it holds two owner files and two blob directories under paths derived from a hash of each owner VID, and no statement about Alice exists in Bob's file

#### Scenario: Single writer
- **WHEN** two messages for the same owner arrive concurrently
- **THEN** they are applied in one order by the owner's single writer, and each gets a distinct, increasing node time

### Requirement: The system file holds only routing, quotas and registry
The relay SHALL keep a separate system file containing the owner registry (owner VID, file location, node delegation grant id, onboarding and offboarding times), tombstones of offboarded owners, per-owner quota settings and counters, and the routing table from receiver VID to owner. It SHALL NOT contain record content, projections, receipts or any owner-custody bytes. Milestone: M2.

#### Scenario: System file contents
- **WHEN** the system file is dumped after 1000 messages for 10 owners
- **THEN** it contains registry, quota and routing statements only, and no CID, protocol path or payload of any owner message

#### Scenario: Routing lookup
- **WHEN** a message arrives for an agent VID registered under owner Alice
- **THEN** the routing table maps it to Alice's instance without opening any other owner file

### Requirement: Owners onboard over TSP with a node delegation
An owner SHALL become hosted only by sending the relay's node VID, over a TSP relationship, an `onboard` request carrying a `CredenzaGrant` issued by the owner to the node VID with `process` and `read` on the node-custody protocols the owner chooses. The relay SHALL verify the grant at ingest and create the owner file and registry entry in one step, or refuse with `(admission, "onboard-invalid")`. Milestone: M2.

#### Scenario: Successful onboarding
- **WHEN** an owner with an accepted relationship sends `onboard` with a valid delegation grant for protocol `P`
- **THEN** the relay creates the owner file, stores the grant under `credenza:grants`, adds a registry entry, and replies with the owner's assigned TSP endpoint

#### Scenario: Grant not issued by the owner
- **WHEN** the delegation grant's issuer is not the onboarding owner VID
- **THEN** onboarding is refused with `(admission, "onboard-invalid")` and no file is created

#### Scenario: Repeated onboarding
- **WHEN** an already hosted owner sends `onboard` again with a new grant
- **THEN** no second file is created; the new grant is stored and the owner's existing file is kept

### Requirement: Node-custody processing is bounded by the delegation grant
The relay SHALL process, project and serve a node-custody message only when the owner's node delegation grant, valid at the message's node time, covers its protocol and path with `process`. Otherwise it SHALL route the message as `receiptOnly`. After the grant is revoked at node time `t`, the relay SHALL not process or serve node-custody records at any node time `≥ t`. Milestone: M2.

#### Scenario: Protocol outside the delegation
- **WHEN** a node-custody message arrives for protocol `Q` and the delegation covers only `P`
- **THEN** the relay records a receipt and holds the message for the owner, without projecting it

#### Scenario: Delegation revoked
- **WHEN** the owner revokes the node delegation at node time 500
- **THEN** a node-custody message at time 501 is held as `receiptOnly`, and a grantee read of a node-custody record at time 502 is refused with `(admission, "no-authority")`

### Requirement: Owner files open on demand
The relay SHALL open an owner file when a message, query or sync exchange for that owner arrives, and keep at most `maxOpenOwners` (default 1024) files open, closing the least recently used idle file. Closing SHALL flush and release the file cleanly; reopening SHALL be invisible to correspondents except for latency. A file SHALL NOT be closed while it has an open transaction or a live subscription. Milestone: M2.

#### Scenario: Eviction
- **WHEN** `maxOpenOwners` is 2, owners A and B are open and idle, and a message for C arrives
- **THEN** the least recently used of A and B is closed, C is opened, and the message for C is processed

#### Scenario: Busy files are not evicted
- **WHEN** every open file has a live subscription and a message for a new owner arrives
- **THEN** the relay opens the new file above the limit, logs a capacity warning, and evicts as soon as a file becomes idle

#### Scenario: Reopen preserves state
- **WHEN** an owner file is closed and reopened
- **THEN** its mailbox sequence, records and grants are unchanged and the next node time is greater than every node time before closing

### Requirement: Quotas are enforced at the envelope stage
For each owner the relay SHALL enforce, before decryption, a storage quota in bytes (file plus blobs), a message quota per rolling 24 hours of node time, and a per-sender rate limit. Exceeding them SHALL refuse with `(envelope, "quota-bytes")`, `(envelope, "quota-messages")` or `(envelope, "rate-limit")` and write a refusal receipt. Messages from the owner VID SHALL count toward quotas but never be refused by the rate limit. Milestone: M2.

#### Scenario: Storage quota full
- **WHEN** an owner has a 100 MiB quota with 99.9 MiB used and a 200 KiB message arrives
- **THEN** it is refused with `(envelope, "quota-bytes")` and a receipt records sender, size and node time

#### Scenario: Per-sender rate limit
- **WHEN** one sender exceeds 60 messages in one minute of node time to the same owner
- **THEN** the 61st is refused with `(envelope, "rate-limit")` and messages from other senders are unaffected

#### Scenario: Owner is not rate limited
- **WHEN** the owner syncs 10000 change-set messages in one minute
- **THEN** none is refused by the rate limit, and their bytes count toward the storage quota

### Requirement: Custody routing implements route
For every inbound message the relay SHALL compute its outcome with the refinement of `route relay` from authorization-model: envelope-stage checks only for messages sealed to the owner or of an owner-custody type, giving `receiptOnly`; the full `decide` and projection for node-custody messages. The outcome SHALL be recorded as a receipt naming the stage and rule of any refusal. Milestone: M2.

#### Scenario: Owner-custody message
- **WHEN** a message sealed to the owner VID passes envelope policy
- **THEN** the outcome is `receiptOnly`, a receipt is written and the opaque message is held in the owner's mailbox

#### Scenario: Node-custody message admitted
- **WHEN** a node-custody message from a related sender with a valid grant passes every stage
- **THEN** the outcome is `projected w`, the record and its projection are written to the owner file, and `admittedUnder` names `w`

#### Scenario: Differential with the model
- **WHEN** the authorization-model oracle corpus of kind `route` is replayed through the relay's routing entry point with in-memory owner files
- **THEN** every outcome equals the Lean model's

### Requirement: The relay never holds owner keys
The relay SHALL hold no private key of any owner VID or owner-custody seal, and SHALL have no code path that decrypts an owner-custody inner message. Its keystore SHALL contain only node VID keys. Onboarding, sync and admin flows SHALL never request or accept owner private keys. Milestone: M2.

#### Scenario: Keystore audit
- **WHEN** the relay keystore is listed after onboarding 10 owners
- **THEN** it contains only key pairs whose public keys appear in the node VID's DID document

#### Scenario: Owner key offered
- **WHEN** an onboarding request includes a field carrying private key material
- **THEN** the payload is refused with `(admission, "payload-malformed")` because no such field exists, and nothing is stored

### Requirement: Tenants are isolated
No operation for one owner SHALL read, write, open or enumerate another owner's file or blobs. A message, query or sync for an owner VID the relay does not host SHALL be refused with `(envelope, "unknown-owner")`, and that refusal SHALL be identical, in bytes and in the absence of any receipt, for a VID that was never hosted and for one that offboarded. Milestone: M2.

#### Scenario: Cross-tenant query is impossible
- **WHEN** a grantee of owner A sends a query naming a record CID that exists only in owner B's file
- **THEN** the result is the same as for a CID that exists nowhere

#### Scenario: Unknown owner
- **WHEN** a message arrives for a VID that is not in the routing table
- **THEN** it is refused with `(envelope, "unknown-owner")`, logged in the system file without the payload, and no owner file is opened

### Requirement: System protocols are owner-authored only
Records under system protocols (`credenza:grants`, `credenza:policy`, `credenza:protocols` and `credenza:relationships`) in an owner file on the relay SHALL be admitted only when authored by the owner VID and signed with its key valid at node time; messages from any other author to these protocols SHALL be refused with `(admission, "system-protocol")`. Milestone: M2.

#### Scenario: Agent tries to install a protocol
- **WHEN** an agent with a broad grant sends a record to `credenza:protocols`
- **THEN** it is refused with `(admission, "system-protocol")`

#### Scenario: Owner installs a policy
- **WHEN** the owner sends a signed policy record to `credenza:policy`
- **THEN** it is admitted with witness `owner` and the new policy applies to messages with a greater node time

### Requirement: Per-owner backups are consistent
The relay SHALL back up each owner as a pair (owner file snapshot, blob set) taken at one node time, such that restoring the pair yields a store where every blob referenced by a live record exists. Backups SHALL be encrypted at rest under a relay backup key and SHALL be restorable per owner without touching other owners. Milestone: M2.

#### Scenario: Backup under load
- **WHEN** a backup of owner A is taken while messages for A are being written
- **THEN** the restored file's last node time is `t`, and every blob referenced by records up to `t` is in the restored blob set

#### Scenario: Restore one owner
- **WHEN** owner A's file is corrupted and restored from last night's backup
- **THEN** no other owner's file is touched, and A's sync cursor with the owner is rewound so the owner can re-send what the relay lost (owner-sync)

### Requirement: Crash recovery keeps write order
After a crash, the relay SHALL recover each owner file to its last committed transaction, delete blobs written by uncommitted transactions (orphans) on open, and keep the mailbox sequence and node time increasing. A message whose commit did not happen SHALL be absent, and redelivery SHALL admit it once. Milestone: M2.

#### Scenario: Crash between blob and commit
- **WHEN** the process is killed after a blob is written and before its graph commit
- **THEN** on reopening the owner file the orphan blob is deleted, no record refers to it, and a redelivered message is admitted normally

#### Scenario: Crash after commit
- **WHEN** the process is killed right after a commit
- **THEN** the record is present after restart, and a redelivery of the same message is a duplicate

### Requirement: Owners can export and leave
An owner SHALL be able to request, over TSP, an export of its relay-held partition as composite-signed change-set bundles, and to offboard. Offboarding SHALL revoke the node delegation, stop accepting messages for the owner from that node time, keep receipts available to the owner for a 30-day grace period, then delete the owner file, blobs and backups and remove the registry and routing entries. Milestone: M2.

#### Scenario: Export
- **WHEN** the owner requests an export
- **THEN** the relay sends every change set of the owner's relay partition since transaction 0 as signed bundles over TSP, and the owner's core can import them

#### Scenario: Offboarding grace period
- **WHEN** an owner offboards at node time `t` and a message for it arrives during the grace period
- **THEN** it is refused with `(envelope, "unknown-owner")`, and after 30 days the files, blobs and backups are deleted and the system file keeps only the owner's tombstone, which no routing or refusal reads

### Requirement: Node acceptance forms a node-VID relationship
When the node accepts a relationship for the owner (`nodeMayAccept`), the relay SHALL form the TSP relationship between the peer and the node VID, never using an owner key, and record `accepted` in the owner's book; the owner's core SHALL form the nested owner-to-peer relationship over it the next time it is online. Until then the peer SHALL be able to send node-custody types only. Milestone: M2.

#### Scenario: Node accepts while the owner is offline
- **WHEN** the policy sets `nodeMayAccept` with mode `auto`, the owner is offline, and Bob sends a relationship request
- **THEN** the relay forms a Bob-to-node-VID relationship, Bob is `accepted` in the owner's book, and Bob's node-custody writes are admitted

#### Scenario: Owner completes the nested relationship
- **WHEN** the owner's core next comes online
- **THEN** it forms the nested owner-to-Bob relationship over the node relationship, after which Bob can send owner-custody messages

### Requirement: Refused messages count toward the message quota
A message that passes the envelope stage SHALL count toward the owner's rolling message quota whether or not it is admitted; the counter SHALL live in the system file, outside the owner transaction, so a rolled-back admission does not undo it. Milestone: M2.

#### Scenario: Refused after decryption still counts
- **WHEN** a node-custody message passes the envelope stage and is refused at admission with `no-authority`
- **THEN** the owner's rolling message count increases by one, and the counter in the system file is unaffected by the rolled-back owner transaction

### Requirement: Offboarded owners leave only a tombstone
After the grace period, the system file SHALL keep for an offboarded owner only a tombstone `HMAC-SHA-256(relay tombstone key, owner VID)` with the offboarding and deletion node times. No routing, refusal or quota decision SHALL read tombstones, so an unknown-owner refusal stays identical for never-hosted and offboarded VIDs. Milestone: M2.

#### Scenario: Tombstone after deletion
- **WHEN** an owner's 30-day grace period ends
- **THEN** the system file holds exactly one tombstone for it, containing no VID in clear, and no registry or routing entry

#### Scenario: Operator checks a departure
- **WHEN** the operator computes the HMAC of a VID with the tombstone key
- **THEN** it can confirm whether and when that VID offboarded, and a message for that VID is still refused exactly as for a never-hosted VID
