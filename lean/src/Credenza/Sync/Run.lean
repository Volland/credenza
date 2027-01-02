/-
The oracle runner of the sync model (`m3-sync` design "Oracle"): a step interpreter over an owner
side and a relay side with a wire of exported change sets, observed after every step. Verified
module: `Init` and verified modules only, total, no clock.

A trace delivers change sets by index, so a test drops one by never delivering it, duplicates one by
delivering it again, and reorders by delivering out of order. `inject` delivers a change set made
by hand (a forged sender, signer or part).
-/
import Credenza.Sync

namespace Credenza.Sync
open Credenza.Authz (Vid Hash Time State)

/-- The other end of the sync pair. -/
def Origin.other : Origin → Origin
  | .owner => .node
  | .node => .owner

inductive Step
  | write (side : Origin) (st : Stmt) (time : Time)
  | erase (side : Origin) (graph : Hash) (part : Part) (time : Time)
  /-- Export from `side` the change set after the peer's cursor `since`; refused when the side's
  delegation gate is closed at `time`. -/
  | publish (side : Origin) (since : Time) (time : Time)
  /-- Import the `wire`-th exported change set into the side opposite its exporter. -/
  | deliver (wire : Nat) (time : Time)
  /-- Import a change set made by hand into side `to`. -/
  | inject (to : Origin) (cs : ChangeSet) (time : Time)
  | revoke (side : Origin) (time : Time)
  /-- Keep a copy of the side, for a later restore. -/
  | snapshot (side : Origin)
  /-- Restore the `snapshot`-th copy with the erasure log `source` returns. -/
  | restore (snapshot : Nat) (source : Origin)
  /-- One full exchange of the pair at node time `time`. -/
  | exchange (time : Time)
  deriving DecidableEq, Repr

inductive StepOut
  | silent
  | exported (ids : List Hash)
  | imported
  | refused (rule : String)
  deriving DecidableEq, Repr

structure World where
  owner : Side
  relay : Side
  wire : List (Origin × ChangeSet)
  snaps : List Side
  restored : List Side
  deriving DecidableEq, Repr

def World.get (w : World) : Origin → Side
  | .owner => w.owner
  | .node => w.relay

def World.set (w : World) : Origin → Side → World
  | .owner, sd => { w with owner := sd }
  | .node, sd => { w with relay := sd }

def sortStrs (l : List String) : List String := l.mergeSort fun a b => !decide (b < a)

def importInto (w : World) (target : Origin) (cs : ChangeSet) (time : Time) : World × StepOut :=
  match importCS (w.get target) cs time with
  | .ok sd => (w.set target sd, .imported)
  | .refused r => (w, .refused r)

def step (w : World) : Step → World × StepOut
  | .write side st time => (w.set side (write (w.get side) st time), .silent)
  | .erase side g p time => (w.set side (erase (w.get side) g p time), .silent)
  | .publish side since time =>
    let sd := w.get side
    if gateOpen sd time then
      let cs := match side with
        | .owner => exportOwner sd since
        | .node => exportRelay sd since
      ({ w with wire := w.wire ++ [(side, cs)] }, .exported (sortStrs (cs.stmts.map (·.sid))))
    else (w, .refused "sync/delegation-revoked")
  | .deliver i time =>
    match w.wire[i]? with
    | some (side, cs) => importInto w side.other cs time
    | none => (w, .silent)
  | .inject to cs time => importInto w to cs time
  | .revoke side time => (w.set side ((w.get side).revokeDelegation time), .silent)
  | .snapshot side => ({ w with snaps := w.snaps ++ [w.get side] }, .silent)
  | .restore i source =>
    match w.snaps[i]? with
    | some b => ({ w with restored := w.restored ++ [restore b (returnErasures (w.get source))] }, .silent)
    | none => (w, .silent)
  | .exchange time =>
    let p := fullExchange w.owner w.relay time
    ({ w with owner := p.1, relay := p.2 }, .silent)

/-- Every graph either side holds a statement or an erasure for, sorted. -/
def graphsOf (w : World) : List Hash :=
  sortStrs ((w.owner.stmts.map (·.stmt.graph) ++ w.owner.erasureLog.map (·.graph) ++
    w.relay.stmts.map (·.stmt.graph) ++ w.relay.erasureLog.map (·.graph)).eraseDups)

structure SideObs where
  cursorIn : Time
  last : Time
  resolved : List (Hash × String × Option String)
  conflicts : List Conflict
  /-- `contentReadable` of every graph of the world. -/
  readable : List (Hash × Bool)
  deriving DecidableEq, Repr

structure Obs where
  out : StepOut
  owner : SideObs
  relay : SideObs
  /-- After a `restore`: `contentReadable` of the restored side for every graph. -/
  restored : List (Hash × Bool)
  deriving DecidableEq, Repr

def observeSide (gs : List Hash) (sd : Side) : SideObs :=
  { cursorIn := sd.cursorIn, last := sd.last, resolved := resolve (partition sd),
    conflicts := conflicts (partition sd), readable := gs.map fun g => (g, contentReadable sd g) }

def observe (w : World) (s : Step) (out : StepOut) : Obs :=
  let gs := graphsOf w
  { out, owner := observeSide gs w.owner, relay := observeSide gs w.relay,
    restored := match s, w.restored.getLast? with
      | .restore .., some sd => gs.map fun g => (g, contentReadable sd g)
      | _, _ => [] }

/-- Run a trace from an owner side and a relay side. -/
def run (o r : Side) (steps : List Step) : List Obs :=
  (steps.foldl (fun (acc : World × List Obs) s =>
    let x := step acc.1 s
    (x.1, acc.2 ++ [observe x.1 s x.2])) (⟨o, r, [], [], []⟩, [])).2

/-! ## One export and one import -/

structure ExportOut where
  since : Time
  upto : Time
  /-- Statement ids, sorted. -/
  ids : List Hash
  erasures : List ErasureReq
  deriving DecidableEq, Repr

def exportOut (sd : Side) (since : Time) : ExportOut :=
  let cs := match sd.role with
    | .owner => exportOwner sd since
    | .node => exportRelay sd since
  { since := cs.since, upto := cs.upto, ids := sortStrs (cs.stmts.map (·.sid)),
    erasures := cs.erasures }

inductive ImportOut
  /-- The statements merged (with their local time and bundle), the cursor and last time after,
  and the conflicts and resolved partition after. -/
  | ok (added : List Merged) (cursorIn last : Time) (conflicts : List Conflict)
      (resolved : List (Hash × String × Option String))
  /-- The rule, and the cursor, which a refusal leaves as it was. -/
  | refused (rule : String) (cursorIn : Time)
  deriving DecidableEq, Repr

def importOut (sd : Side) (cs : ChangeSet) (t : Time) : ImportOut :=
  match importCS sd cs t with
  | .ok sd' => .ok (sd'.stmts.drop sd.stmts.length) sd'.cursorIn sd'.last
      (conflicts (partition sd')) (resolve (partition sd'))
  | .refused r => .refused r sd.cursorIn

end Credenza.Sync
