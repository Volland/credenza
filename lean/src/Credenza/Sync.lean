/-
Owner-relay sync model (`m3-sync`, design "Lean model"). Verified module: `Init` and verified
modules only, total, no clock; node times are passed in.

Abstractions, all named in the design and carried by the oracle input:
- Change-set signatures are the flags `sigOk` and `keyAt` (real bundle verification is covered by
  the `tiramemsu-contract` and `hybrid-signatures` suites).
- The receiver's ingest checks (adr:0024: protocol rules, shapes, predicates, grants, policy) are
  the set `Side.badGraphs` of graphs it would refuse, so `ingestOk` is a membership test.
- `Stmt.sid` is a content id of (graph, op, origin, originTx) (design D7, prerequisite P14).
- Two statements of different origins on one node-custody key whose values differ are a conflict;
  the Rust side narrows this to concurrent writes with the oracle's `basedOn` evidence.
-/
import Credenza.Authz

namespace Credenza.Sync
open Credenza.Authz (Vid Hash Time State)

inductive Origin | owner | node
  deriving DecidableEq, Repr

inductive Part | system | nodeRecord | receipt | ownerRecord
  deriving DecidableEq, Repr

inductive Op
  | assert (key val : String)
  | retract (key : String)
  | shred
  deriving DecidableEq, Repr

def Op.key : Op → Option String
  | .assert k _ => some k
  | .retract k => some k
  | .shred => none

def Op.value : Op → Option String
  | .assert _ v => some v
  | _ => none

/-- A statement of a change set. `valid` is the valid-time interval, kept by merge. -/
structure Stmt where
  sid : Hash
  graph : Hash
  part : Part
  op : Op
  origin : Origin
  originTx : Time
  valid : Option Nat × Option Nat
  deriving DecidableEq, Repr

/-- A statement as the receiver holds it: its own transaction time and the `tm:mergedFrom` bundle. -/
structure Merged where
  stmt : Stmt
  localTx : Time
  bundle : Hash
  deriving DecidableEq, Repr

/-- A signed erasure request of the owner's erasure log: a request, never content (D3). -/
structure ErasureReq where
  graph : Hash
  tx : Time
  sig : Hash
  deriving DecidableEq, Repr

structure Side where
  role : Origin
  me : Vid
  myKey : String
  peer : Vid
  peerKey : String
  /-- For the delegation gate. -/
  authz : State
  /-- Id of the owner's node delegation grant. -/
  delegation : Hash
  stmts : List Merged
  last : Time
  cursorIn : Time
  erasureLog : List ErasureReq
  /-- Graphs the receiver's compiled ingest rules would refuse. -/
  badGraphs : List Hash
  deriving DecidableEq, Repr

structure ChangeSet where
  sender : Vid
  signer : Vid
  sigOk : Bool
  /-- The key that verified, valid at signing. -/
  keyAt : String
  since : Time
  upto : Time
  bundle : Hash
  stmts : List Stmt
  erasures : List ErasureReq
  deriving DecidableEq, Repr

structure Conflict where
  graph : Hash
  key : String
  part : Part
  ownerValue : Option String
  nodeValue : Option String
  /-- Owner bundle, owner origin time, node bundle, node origin time. -/
  evidence : Hash × Time × Hash × Time
  deriving DecidableEq, Repr

inductive ImportResult
  | ok (sd : Side)
  | refused (rule : String)
  deriving DecidableEq, Repr

/-! ## Partition -/

def inRelayPartition (st : Stmt) : Bool := st.part != .ownerRecord

def allowedFrom : Origin → Part → Bool
  | .owner, p => p != .ownerRecord
  | .node, p => p == .nodeRecord || p == .receipt

def peerOrigin (sd : Side) : Origin := match sd.role with
  | .owner => .node
  | .node => .owner

def partition (sd : Side) : List Merged := sd.stmts.filter (inRelayPartition ·.stmt)

def ingestOk (sd : Side) (st : Stmt) : Bool := !(sd.badGraphs.contains st.graph)

/-! ## Gate -/

/-- The delegation chain is valid at node time `t`, by the M0 chain rules. -/
def gateOpen (sd : Side) (t : Time) : Bool :=
  match Credenza.Authz.resolve sd.authz sd.delegation with
  | some c => Credenza.Authz.linksOk sd.authz t c
  | none => false

def exportGate (sd : Side) (t : Time) : Bool := gateOpen sd t

/-- Record the revocation of the delegation at node time `tr`. -/
def Side.revokeDelegation (sd : Side) (tr : Time) : Side :=
  { sd with authz := { sd.authz with revoked := (sd.delegation, tr) :: sd.authz.revoked } }

/-! ## Exports -/

def inRange (c last : Time) (m : Merged) : Bool := decide (c < m.localTx) && decide (m.localTx ≤ last)

def mkCS (sd : Side) (c : Time) (ms : List Merged) (es : List ErasureReq) : ChangeSet :=
  { sender := sd.me, signer := sd.me, sigOk := true, keyAt := sd.myKey, since := c,
    upto := max c sd.last, bundle := s!"bundle:{sd.me}:{c}:{sd.last}", stmts := ms.map (·.stmt),
    erasures := es }

/-- The owner's export to the relay: the relay partition in `(c, last]` and the erasure log beyond `c`. -/
def exportOwner (o : Side) (c : Time) : ChangeSet :=
  mkCS o c (o.stmts.filter fun m => inRange c o.last m && inRelayPartition m.stmt)
    (o.erasureLog.filter fun e => decide (c < e.tx))

/-- The relay's export to the owner: node-origin node records and receipts in `(c, last]`. -/
def exportRelay (r : Side) (c : Time) : ChangeSet :=
  mkCS r c (r.stmts.filter fun m =>
    inRange c r.last m && m.stmt.origin == .node && allowedFrom .node m.stmt.part) []

/-- What the relay returns over TSP on request (D3). -/
def returnErasures (r : Side) : List ErasureReq := r.erasureLog

/-! ## Merge -/

/-- The statements of `sts` whose sid is not in `known`, once each. -/
def freshStmts (known : List Hash) : List Stmt → List Stmt
  | [] => []
  | st :: rest =>
    if known.contains st.sid then freshStmts known rest
    else st :: freshStmts (st.sid :: known) rest

def mergeLog (log : List ErasureReq) (es : List ErasureReq) : List ErasureReq :=
  log ++ es.filter fun e => !(log.contains e)

/-- Add the statements whose sid is new at the receiver's node time `t`, keep their valid time,
link them to the bundle, and advance the cursor, all in one step. -/
def merge (sd : Side) (cs : ChangeSet) (t : Time) : Side :=
  let fresh := freshStmts (sd.stmts.map (·.stmt.sid)) cs.stmts
  { sd with
    stmts := sd.stmts ++ fresh.map fun st => ⟨st, t, cs.bundle⟩
    last := if fresh.isEmpty then sd.last else max sd.last t
    cursorIn := max sd.cursorIn cs.upto
    erasureLog := mergeLog sd.erasureLog cs.erasures }

/-- Merge a sequence of change sets, in order, at node time `t`. -/
def mergeAll (sd : Side) (t : Time) : List ChangeSet → Side
  | [] => sd
  | c :: cs => mergeAll (merge sd c t) t cs

/-- Refusals in the design's order; the merge runs only when every check passes. -/
def importCS (sd : Side) (cs : ChangeSet) (t : Time) : ImportResult :=
  if !gateOpen sd t then .refused "sync/delegation-revoked"
  else if cs.sender != sd.peer then .refused "sync/unknown-peer"
  else if cs.signer != sd.peer || cs.keyAt != sd.peerKey then .refused "sync/untrusted-signer"
  else if !cs.sigOk then .refused "sync/bundle-signature"
  else if sd.cursorIn < cs.since then .refused "sync/cursor-gap"
  else if sd.role == .node && cs.stmts.any (·.part == .ownerRecord) then .refused "sync/owner-custody"
  else if cs.stmts.any (fun st => !allowedFrom (peerOrigin sd) st.part) then .refused "sync/forbidden-part"
  else if cs.stmts.any (fun st => !ingestOk sd st) then .refused "sync/ingest-check"
  else .ok (merge sd cs t)

def importCSState (sd : Side) (cs : ChangeSet) (t : Time) : Side :=
  match importCS sd cs t with
  | .ok s => s
  | .refused _ => sd

/-! ## Resolution and conflicts -/

def newer (a b : Merged) : Bool :=
  decide (b.stmt.originTx < a.stmt.originTx) ||
    (a.stmt.originTx == b.stmt.originTx && decide (b.stmt.sid < a.stmt.sid))

/-- The newest of the writes by `(originTx, sid)`, the first on a tie. -/
def newest : List Merged → Option Merged
  | [] => none
  | m :: ms => some (ms.foldl (fun acc x => if newer x acc then x else acc) m)

def shreddedIn (ms : List Merged) (g : Hash) : Bool :=
  ms.any fun m => m.stmt.graph == g && m.stmt.op == .shred

def writesOf (ms : List Merged) (g : Hash) (k : String) : List Merged :=
  ms.filter fun m => m.stmt.graph == g && m.stmt.op.key == some k

/-- Each element once, the last occurrence kept (an element that occurs again later is dropped). -/
def dedupKeys : List (Hash × String) → List (Hash × String)
  | [] => []
  | k :: ks => if (dedupKeys ks).contains k then dedupKeys ks else k :: dedupKeys ks

def keysOf (ms : List Merged) : List (Hash × String) :=
  dedupKeys (ms.filterMap fun m => m.stmt.op.key.map (m.stmt.graph, ·))

def keyLe (a b : Hash × String) : Bool :=
  decide (a.1 < b.1) || (a.1 == b.1 && !decide (b.2 < a.2))

def sortedKeys (ms : List Merged) : List (Hash × String) := (keysOf ms).mergeSort keyLe

/-- The resolved entry of a key of a readable graph: the newest owner-origin write wins, else the
newest node-origin write. -/
def entryOf (ms : List Merged) (gk : Hash × String) : Option (Hash × String × Option String) :=
  if shreddedIn ms gk.1 then none
  else
    let ws := writesOf ms gk.1 gk.2
    match newest (ws.filter (·.stmt.origin == .owner)) with
    | some m => some (gk.1, gk.2, m.stmt.op.value)
    | none => (newest ws).map fun m => (gk.1, gk.2, m.stmt.op.value)

/-- The resolved partition, sorted by key, so equal sets of statements give equal lists. -/
def resolve (ms : List Merged) : List (Hash × String × Option String) :=
  (sortedKeys ms).filterMap (entryOf ms)

/-- A node-custody key of a readable graph whose newest owner-origin and newest node-origin writes
differ. -/
def conflictOf (ms : List Merged) (gk : Hash × String) : Option Conflict :=
  if shreddedIn ms gk.1 then none
  else
    let ws := writesOf ms gk.1 gk.2
    match newest (ws.filter (·.stmt.origin == .owner)), newest (ws.filter (·.stmt.origin == .node)) with
    | some a, some b =>
      if a.stmt.part == .nodeRecord && b.stmt.part == .nodeRecord && a.stmt.op.value != b.stmt.op.value then
        some { graph := gk.1, key := gk.2, part := .nodeRecord, ownerValue := a.stmt.op.value,
               nodeValue := b.stmt.op.value,
               evidence := (a.bundle, a.stmt.originTx, b.bundle, b.stmt.originTx) }
      else none
    | _, _ => none

def conflicts (ms : List Merged) : List Conflict := (keysOf ms).filterMap (conflictOf ms)

/-- No readable content for `g`: a shred statement or a signed erasure request covers it. -/
def contentReadable (sd : Side) (g : Hash) : Bool :=
  !(shreddedIn sd.stmts g) && !(sd.erasureLog.any (·.graph == g))

/-! ## Local writes, exchange and restore -/

/-- A local write at node time `t`; its origin is the side's role. -/
def write (sd : Side) (st : Stmt) (t : Time) : Side :=
  { sd with stmts := sd.stmts ++ [⟨{ st with origin := sd.role, originTx := t }, t, "local"⟩],
            last := max sd.last t }

/-- A signed erasure of graph `g` (of part `p`) at node time `t`: a shred statement and a log entry. -/
def erase (sd : Side) (g : Hash) (p : Part) (t : Time) : Side :=
  let sd' := write sd { sid := s!"shred:{g}:{t}", graph := g, part := p, op := .shred, origin := sd.role,
                        originTx := t, valid := (none, none) } t
  { sd' with erasureLog := mergeLog sd'.erasureLog [⟨g, t, s!"erase:{g}:{t}"⟩] }

/-- Replay a returned erasure log on a restored side. -/
def restore (sd : Side) (log : List ErasureReq) : Side :=
  { sd with erasureLog := mergeLog sd.erasureLog log }

/-- One round trip: the owner's export to the relay, then the relay's export back, each imported
at node time `t` of the receiving side (refused imports leave the side unchanged). -/
def fullExchange (o r : Side) (t : Time) : Side × Side :=
  let r' := importCSState r (exportOwner o r.cursorIn) t
  let o' := importCSState o (exportRelay r' o.cursorIn) t
  (o', r')

end Credenza.Sync
