# Design

## Context

The owner's file and the relay's file must stay two views of one history for the relay partition: system protocols, `custody: node` records and receipts. Owner-custody content must never reach the relay. Tiramemsu peer sync exports a whole file today, so partial replication rests on a filtered export that `m0-tiramemsu-contract` lands (P1, P2) and on a Lean model of change sets (P14). `product-spec` specified the thirteen requirements of `owner-sync`; this change carves them, adds two (D2, D3) and builds `cz-sync`.

## Goals / Non-Goals

**Goals**
- Export and import of change sets between the owner VID and its node VID over TSP, partitioned by part, signed with the composite bundle, gap-free and idempotent.
- Deterministic conflict handling by origin, convergence, erasure that propagates and survives replay, and a gate on the owner's node delegation.
- Every merged statement re-checked by the receiver's ingest rules (adr:0024).

**Non-Goals**
- More than one node VID per owner, version vectors, and any sync with an agent.
- Changing tiramemsu: filtered export, merge and the signed bundle are prerequisites (`m0-tiramemsu-contract`).
- The relay's mailbox, receipts format or the TSP layer: this change consumes them.

## Decisions

All questions were settled with the recommended defaults on 2026-12-30; the owner may amend any of them while this change is open.

### D1. Carried from `product-spec`

The five decisions below were written with the capability and are unchanged: partition by part enforced on both ends, origin precedence, gap-free cursors, the delegation as the sync gate, and the TSP transport.

**Partition by part, enforced on both ends.** Every statement belongs to one part:
- `system`: owner-authored system protocol records (protocols, grants, policy, the node delegation);
- `nodeRecord`: `custody: node` record graphs;
- `receipt`;
- `ownerRecord`: `custody: owner` record graphs.

The relay partition is every part except `ownerRecord`. The exporter filters by part. The importer checks the part again and refuses the whole change set if any statement violates it. A bug or a compromised key on one side therefore cannot move owner-custody content to the relay.

- motivated_by:: [[decisions#Partial replication]] {weight: primary}
- motivated_by:: [[decisions#Node VID and custody]]
- motivated_by:: [[constraints#Peer sync is file-wide]]

<option id="filter-both-ends" outcome="chosen">

Filter on export, and check again on import (`relay_import_rejects_owner_custody`).

</option>

<option id="filter-export-only" outcome="rejected">

Trust the exporter. A single exporter bug would leak owner content to the relay.

</option>

**Origin precedence, not last-writer-wins.** Conflicts resolve to the owner's value. Conflicts are recorded and listed by `View::conflicts`, never dropped.

- motivated_by:: [[decisions#Partial replication]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="owner-precedence" outcome="chosen">

Owner over node, by origin (ADR 0010). It is deterministic and needs no clock comparison between machines.

</option>

<option id="lww" outcome="rejected">

Last-writer-wins by timestamp. It compares two machines' clocks, and a relay with a skewed clock would win.

</option>

<option id="crdt" outcome="rejected">

Per-field CRDTs. Too much machinery for one owner and one relay, and tiramemsu statements are not CRDT values.

</option>

**Gap-free cursors.** Each side keeps one inbound cursor per peer, in the peer's transaction time. A change set must start at or before the cursor (`since ≤ cursor`), so it either overlaps what was already merged or continues from it, and a gap is refused. Overlap is safe because merge is idempotent.

- motivated_by:: [[decisions#Partial replication]]
- motivated_by:: [[constraints#Tiramemsu single writer]]

<option id="gapless" outcome="chosen">

Refuse gaps (`sync/cursor-gap`) and accept overlap. Lost change sets are re-requested from the cursor.

</option>

<option id="vector-clock" outcome="rejected">

Version vectors. One peer per owner in v1 makes them unnecessary, and the per-node-VID origin leaves room to add them later.

</option>

**The delegation is the sync gate.** Sync is allowed only while the owner's node delegation grant is valid at the side's own node time, judged with the M0 chain rules. Each side applies a revocation from the node time at which it recorded it, so the owner stops first and the relay stops once it has merged the revocation.

- motivated_by:: [[decisions#Node VID and custody]]
- motivated_by:: [[decisions#Grants as VCs]]

**Transport.** A change set is a Credenza payload of type `credenza/sync/changeset/v1` inside a TSP message, sent direct between the owner VID and the node VID. The bundle is the composite-signed `tiramemsu-signed-bundle/2`. Requests for re-sending use `credenza/sync/pull/v1 {since}`.

- motivated_by:: [[decisions#TSP only]]
- motivated_by:: [[decisions#Hybrid post-quantum crypto]]

### D2. Merged statements are re-checked by the receiver

Every statement of an imported change set passes the receiver's compiled protocol rules, shapes, predicates, grant and policy checks before the merge commits (adr:0024: merged change sets are the one write path that bypasses ingest). A failing statement refuses the whole change set with `sync/ingest-check`. This adds the requirement "Merged statements pass the ingest checks".

- motivated_by:: [[decisions#Lean-guided specification]]

<option id="recheck" outcome="chosen">

Re-check on merge. A compromised or buggy peer cannot write what ingest would refuse.

</option>

<option id="trust-peer" outcome="rejected">

Trust the signed peer. It makes one stolen key enough to bypass every protocol rule.

</option>

### D3. The erasure log is exported as system statements

The owner's signed erasure requests go to the relay in the owner's change set, and the relay returns them on request so a restore on a new device replays erasures made after its backup (`owner-storage`, "Erasures survive restore"). This is a new requirement, "The erasure log reaches the relay", not an extension of "Erasure propagates through sync", because it moves requests and not record erasures.

<option id="new-requirement" outcome="chosen">

A separate requirement with its own theorems and oracle trace.

</option>

<option id="extend-propagation" outcome="rejected">

Fold it into "Erasure propagates through sync". That requirement is about records in the partition, and the log covers owner-custody records too.

</option>

### D4. Cursors are per peer, so a new node VID starts from 0

A re-issued delegation to the same node VID continues from the existing cursor. A different node VID is a different peer with no cursor, so the owner exports its relay partition from 0. No special rule is needed beyond the per-peer cursor.

<option id="per-peer" outcome="chosen">

Per-peer cursor.

</option>

<option id="always-from-zero" outcome="rejected">

Re-export from 0 after every re-issue. It repeats work for no gain, since merge is idempotent.

</option>

### D5. Receipts sync to the owner

Every receipt the relay records, including stage-1 refusals of `custody: owner` traffic, is a `receipt` statement in the relay → owner change set, so the owner has one history.

<option id="receipts-sync" outcome="chosen">

Receipts in the change set.

</option>

<option id="mailbox-only" outcome="rejected">

Receipts only in the mailbox and the relay system file: the owner would learn of refusals only by asking.

</option>

### D6. Erasure does not touch receipts

A shred of owner-custody content changes nothing in the relay's receipts, because receipts hold no content.

### D7. Statement ids are content hashes

`Stmt.sid` is the hash of (graph, op, origin, originTx). P14 must model this; `merge_idempotent` cannot be proven without it. This is a prerequisite on `lean-tiramemsu`, not a choice made here.

## Capability model

### owner-sync

#### Lean model

The model depends on prerequisite P14: an abstract Lean model of tiramemsu change sets (export range and filter, merge at receiver transaction time, `tm:mergedFrom`). `Credenza.Sync` uses its `Stmt`/`ChangeSet` shape, restated here as the interface the theorems use.

```lean
namespace Credenza.Sync
open Credenza.Authz

inductive Origin | owner | node                 deriving DecidableEq
inductive Part | system | nodeRecord | receipt | ownerRecord   deriving DecidableEq
inductive Op | assert (key val : String) | retract (key : String) | shred
structure Stmt where
  sid : Hash                       -- content id of (graph, op, origin, originTx); idempotence key
  graph : Hash; part : Part; op : Op
  origin : Origin; originTx : Time -- origin side's transaction time
  valid : Option Nat × Option Nat  -- valid-time interval, preserved by merge
structure Merged where stmt : Stmt; localTx : Time; bundle : Hash   -- tm:mergedFrom evidence
structure Side where
  role : Origin; me : Vid; peer : Vid; peerKey : String
  authz : State                    -- for the delegation gate (node grant id below)
  delegation : Hash
  stmts : List Merged; last : Time; cursorIn : Time
structure ChangeSet where
  sender : Vid; signer : Vid; sigOk : Bool; keyAt : String   -- key that verified, valid at signing (valid time)
  since : Time; upto : Time; bundle : Hash; stmts : List Stmt

def inRelayPartition (st : Stmt) : Bool := st.part ≠ .ownerRecord
def allowedFrom : Origin → Part → Bool
  | .owner, p => p ≠ .ownerRecord
  | .node,  p => p = .nodeRecord ∨ p = .receipt
def exportOwner (o : Side) (c : Time) : ChangeSet       -- stmts with c < localTx ≤ o.last ∧ inRelayPartition
def exportRelay (r : Side) (c : Time) : ChangeSet       -- stmts with c < localTx ≤ r.last ∧ origin = node ∧ allowedFrom .node
def gateOpen (sd : Side) (t : Time) : Bool              -- delegation chain valid at t (Authz chain rules)
inductive ImportResult | ok (sd : Side) | refused (rule : String)
def importCS (sd : Side) (cs : ChangeSet) (t : Time) : ImportResult
  -- order: delegation-revoked, unknown-peer, untrusted-signer, bundle-signature, cursor-gap,
  --        owner-custody (relay side), forbidden-part (owner side); then merge in one transaction
def merge (sd : Side) (cs : ChangeSet) (t : Time) : Side   -- add stmts whose sid is new, localTx := t
def resolve (ms : List Merged) : List (Hash × String × Option String)   -- per (graph,key): owner-origin value wins, else node
def conflicts (ms : List Merged) : List Conflict
def partition (sd : Side) : List Merged := sd.stmts.filter (inRelayPartition ·.stmt)
def contentReadable (sd : Side) (g : Hash) : Bool := ¬ ∃ m ∈ sd.stmts, m.stmt.graph = g ∧ m.stmt.op = .shred

-- Theorems (CredenzaProofs.Sync)
theorem export_excludes_owner_custody : st ∈ (exportOwner o c).stmts → st.part ≠ .ownerRecord
theorem relay_import_rejects_owner_custody : sd.role = .node → (∃ st ∈ cs.stmts, st.part = .ownerRecord) →
  PassesAuth sd cs t → importCS sd cs t = .refused "sync/owner-custody"
theorem relay_never_holds_owner_custody : sd.role = .node → NoOwnerCustody sd →
  importCS sd cs t = .ok sd' → NoOwnerCustody sd'
theorem export_exact : st ∈ (exportOwner o c).stmts ↔
  ∃ m ∈ o.stmts, m.stmt = st ∧ c < m.localTx ∧ m.localTx ≤ o.last ∧ inRelayPartition st
theorem relay_export_parts : st ∈ (exportRelay r c).stmts → st.origin = .node ∧ (st.part = .nodeRecord ∨ st.part = .receipt)
theorem owner_rejects_node_system : sd.role = .owner → (∃ st ∈ cs.stmts, ¬ allowedFrom .node st.part) →
  PassesAuth sd cs t → importCS sd cs t = .refused "sync/forbidden-part"
theorem import_requires_peer : gateOpen sd t → cs.sender ≠ sd.peer → importCS sd cs t = .refused "sync/unknown-peer"
theorem import_requires_peer_key : gateOpen sd t → cs.sender = sd.peer → (cs.signer ≠ sd.peer ∨ cs.keyAt ≠ sd.peerKey) →
  importCS sd cs t = .refused "sync/untrusted-signer"
theorem import_requires_valid_sig : importCS sd cs t = .ok sd' → cs.sigOk = true ∧ cs.signer = sd.peer
theorem cursor_monotone : importCS sd cs t = .ok sd' → sd.cursorIn ≤ sd'.cursorIn ∧ sd'.cursorIn = max sd.cursorIn cs.upto
theorem refused_import_unchanged : importCS sd cs t = .refused r → importCSState sd cs t = sd
theorem cursor_gap_refused : PassesAuthAndParts sd cs t → sd.cursorIn < cs.since → importCS sd cs t = .refused "sync/cursor-gap"
theorem merge_idempotent : merge (merge sd cs t) cs t' = merge sd cs t
theorem import_idempotent : importCS sd cs t = .ok sd' → importCS sd' cs t' = .ok sd'' →
  resolve (partition sd'') = resolve (partition sd') ∧ sd''.cursorIn = sd'.cursorIn
theorem conflict_only_node_records : WfPair o r → c ∈ conflicts (partition o) ++ conflicts (partition r) → c.part = .nodeRecord
theorem system_never_conflicts : WfPair o r → c ∈ conflicts (partition o) → c.part ≠ .system
theorem conflict_owner_wins : c ∈ conflicts ms → resolvedValue (resolve ms) c.graph c.key = c.ownerValue
theorem conflicts_have_evidence : c ∈ conflicts ms →
  ∃ a b ∈ ms, a.stmt.origin = .owner ∧ b.stmt.origin = .node ∧ c.evidence = (a.bundle, a.stmt.originTx, b.bundle, b.stmt.originTx)
theorem converge : WfPair o r → FullExchange o r o' r' → resolve (partition o') = resolve (partition r')
theorem resolve_order_independent : cs₁.Perm cs₂ → (∀ x ∈ cs₁, Imports x) →
  resolve (partition (importAll sd cs₁)) = resolve (partition (importAll sd cs₂))
theorem shred_propagates : (∃ m ∈ o.stmts, m.stmt.graph = g ∧ m.stmt.op = .shred ∧ inRelayPartition m.stmt) →
  FullExchange o r o' r' → contentReadable r' g = false
theorem shred_survives_replay : contentReadable sd g = false → importCS sd cs t = .ok sd' → contentReadable sd' g = false
theorem revoked_delegation_refuses : revokedBy sd.authz sd.delegation t → importCS sd cs t = .refused "sync/delegation-revoked"
  ∧ exportGate sd t = false
theorem sync_before_revocation_stable : t < tr → importCS (sd.revokeDelegation tr) cs t = importCS sd cs t
theorem merge_preserves_valid : m ∈ (merge sd cs t).stmts → m ∉ sd.stmts →
  ∃ st ∈ cs.stmts, st.sid = m.stmt.sid ∧ st.valid = m.stmt.valid
theorem merge_records_origin : m ∈ (merge sd cs t).stmts → m ∉ sd.stmts → m.localTx = t ∧ m.bundle = cs.bundle
theorem merge_rechecked : importCS sd cs t = .ok sd' → m ∈ sd'.stmts → m ∉ sd.stmts → ingestOk sd m.stmt
theorem recheck_refusal_unchanged : (∃ st ∈ cs.stmts, ¬ ingestOk sd st) → PassesAuthAndParts sd cs t →
  importCS sd cs t = .refused "sync/ingest-check"
theorem erasure_log_exported : r ∈ o.erasureLog → c < r.tx → r ∈ (exportOwner o c).erasures
theorem restore_replays_erasures : r ∈ o.erasureLog → FullExchange o rl o' rl' → contentReadable (restore rl'.erasures b) r.graph = false
end Credenza.Sync
```

`importCSState sd cs t` is `match importCS sd cs t with | .ok s => s | .refused _ => sd`. The merge is one tiramemsu transaction, so a refusal or crash leaves no partial state, and the cursor is stored inside that transaction.

#### Rust shape

- **Crate.** `cz-sync` (depends on `cz-model`, `cz-authz`, `cz-tiramemsu-contract`, `cz-crypto`). It has four modules:
  - `partition`: `Part`, and `part_of(graph) -> Part`, derived from the protocol type rule's custody and the system protocol registry.
  - `export`: `export_for_relay(&OwnerFile, since) -> SignedChangeSet` and `export_for_owner(&OwnerFile, since)`. Both are built on tiramemsu `export_changes(since, filter)`, with the filter being the relay-partition graph set.
  - `import`: `import(&mut OwnerFile, &SyncPeer, &SignedChangeSet, now) -> Result<ImportReport, SyncRefusal>`. Refusals are in the Lean order. The merge runs as one tiramemsu transaction, and the cursor is stored as a statement in that same transaction.
  - `conflicts`: `View::conflicts` evidence.
- **Mapping to the Lean model.**
  - `SyncRefusal` variants match the Lean `refused` rule ids.
  - `Stmt.sid` is the tiramemsu statement id.
  - `Merged.bundle` is the `tm:mergedFrom` bundle hash.
- **Transport.** TSP send and receive live in the M2 TSP layer. `cz-sync` takes and returns bytes plus a verified sender VID.

#### Oracle

| Kind | Input | Output compared |
|---|---|---|
| `sync-export` | `{side, since}` | exported statement ids, spanning closures reported |
| `sync-import` | `{side, changeSet, at}` | `ok` with new statements, cursor and conflicts, or `refused` with the rule id |
| `sync-trace` | `{owner, relay, steps}`, where each step is a local write, export, deliver (drop, duplicate or reorder), revoke delegation, or shred | both sides' cursors, resolved partitions, conflicts and `contentReadable` after every step |

**Generators.** Proptest strategies generate traces of 5–60 steps over 1–4 protocols mixing all four parts, with up to 3 concurrent edits per node-custody key. Delivery faults are drop, duplication and reordering. The trace ends with a full exchange, which the `converge` check uses. The Lean side runs `Credenza.Sync.run`, and a fixed corpus of 40 hand-written traces is mirrored in `lean/oracle/cases/sync/*.jsonl`. Change-set signatures are abstracted in the oracle (`sigOk`, `keyAt`). Real bundle verification is covered by the `tiramemsu-contract` and `hybrid-signatures` suites.

## Risks / Trade-offs

- **Two prerequisites are open.** P14 (lean-tiramemsu change sets) and `m0-tiramemsu-contract` (filtered export, merge, signed bundle) are not archived, so the proofs and the Rust cannot start until they are. The tasks put them first.
- **Merge re-check cost.** Every merged statement runs the ingest checks. → Bounded by the change set size; the importer commits in one transaction.
- **A relay with a skewed clock.** Origin precedence compares no clocks, so skew cannot win a conflict.

## Open Questions

None: the seven questions were settled on 2026-12-30.
