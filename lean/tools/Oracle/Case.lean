/-
Oracle cases and results (differential-oracle "Shared case format"). Shell code: it calls only the
verified definitions of `Credenza.Authz`, `Credenza.Crypto`, `Credenza.Query`,
`Credenza.Relationship`, `Credenza.Mailbox` and `Credenza.Sync`.
-/
import Credenza.Authz
import Credenza.Crypto
import Credenza.Query
import Credenza.Relationship
import Credenza.Mailbox
import Credenza.Sync.Run

namespace Oracle
open Credenza.Authz
open Credenza.Crypto (CompositeCheck Proof Strength Failure)

instance : DecidableEq (Except Failure Strength) := fun a b =>
  match a, b with
  | .ok x, .ok y => if h : x = y then isTrue (by rw [h]) else isFalse (by intro e; cases e; exact h rfl)
  | .error x, .error y => if h : x = y then isTrue (by rw [h]) else isFalse (by intro e; cases e; exact h rfl)
  | .ok _, .error _ => isFalse (by intro e; cases e)
  | .error _, .ok _ => isFalse (by intro e; cases e)

instance : Repr (Except Failure Strength) := ⟨fun e _ => match e with
  | .ok s => "ok " ++ repr s
  | .error f => "error " ++ repr f⟩

/-- A record request as decoded from the wire (kinds `query-view`, `query-noninterference`).
A cursor token that does not decode to an order key is rejected by the decoder, before any record
is read, with `InvalidQuery { field: "cursor" }` (record-queries "Tampered cursor"); the model's
`Request.cursor` is already a decoded `Key`. -/
inductive Wire
  | req (r : Credenza.Query.Req)
  /-- A query whose cursor token `raw` does not decode; `q` is the rest of the request. -/
  | badCursor (q : Credenza.Query.Request) (raw : String)
  deriving DecidableEq, Repr

/-- `respond` behind the wire decoder. -/
def respondWire (s : Credenza.Query.QState) (p : Credenza.Query.Principal) :
    Wire → Time → Credenza.Query.Response
  | .req r, t => Credenza.Query.respond s p r t
  | .badCursor _ _, _ => .error (.invalidQuery "cursor")

/-- The transaction time a wire request reads at (a rejected request reads none). -/
def asAtOfWire : Wire → Time → Time
  | .req r, t => Credenza.Query.asAtOf r t
  | .badCursor _ _, t => t

/-- One oracle case, by kind. -/
inductive Case
  | decide (s : State) (p : Policy) (m : Message)
  | route (h : Host) (s : State) (p : Policy) (m : Message)
  | visible (s : State) (g : Grant) (r : Record) (t : Time)
  /-- kind `accept`: a decoded composite signature's half checks -/
  | acceptComposite (c : CompositeCheck)
  /-- kind `accept`: an inbound proof set under a required strength -/
  | acceptInbound (req : Strength) (ps : List Proof)
  /-- kind `query-view`: one request answered over one state -/
  | queryView (s : Credenza.Query.QState) (p : Credenza.Query.Principal) (w : Wire) (t : Time)
  /-- kind `query-noninterference`: one request over two states with equal views -/
  | queryNoninterference (a b : Credenza.Query.QState) (p : Credenza.Query.Principal) (w : Wire)
      (t : Time)
  /-- kind `query-named`: one named-query request over a state, or over two states with equal
  datasets (`b = some _`, m3-named-queries) -/
  | queryNamed (a : Credenza.Query.QState) (b : Option Credenza.Query.QState)
      (p : Credenza.Query.Principal) (proto qid : Hash) (args : List (String × String)) (t : Time)
  /-- kind `query-subscribe`: a subscription over a trace -/
  | querySubscribe (s : Credenza.Query.QState) (g : Grant) (t0 : Time) (f : Credenza.Query.QFilter)
      (evs : List Credenza.Query.Ev)
  /-- kind `relationship-step`: one event on a book at node time `now` (m2-relay-relationships) -/
  | relStep (b : Credenza.Relationship.Book) (h : Credenza.Relationship.Actor) (now : Time)
      (e : Credenza.Relationship.Event)
  /-- kind `relationship-trace`: events in order -/
  | relTrace (b : Credenza.Relationship.Book) (h : Credenza.Relationship.Actor)
      (es : List (Time × Credenza.Relationship.Event))
  /-- kind `relationship-admission`: `decide` over the state with the book's accepted peers -/
  | relAdmission (b : Credenza.Relationship.Book) (s : State) (p : Policy) (m : Message)
  /-- kind `mailbox-trace`: operations on a box in order (m2-mailbox) -/
  | mailboxTrace (s : State) (b : Credenza.Mailbox.Box) (ops : List Credenza.Mailbox.Op)
  /-- kind `sync-export`: the export of one side after the peer's cursor (m3-sync) -/
  | syncExport (sd : Credenza.Sync.Side) (since : Time)
  /-- kind `sync-import`: one change set imported by one side at node time `time` -/
  | syncImport (sd : Credenza.Sync.Side) (cs : Credenza.Sync.ChangeSet) (time : Time)
  /-- kind `sync-trace`: steps over an owner and a relay side, observed after every step -/
  | syncTrace (o r : Credenza.Sync.Side) (steps : List Credenza.Sync.Step)
  deriving DecidableEq, Repr

/-- The result of a case. A `decide` result also carries `Policy.wf` of the case's policy, so the
two implementations are compared on well-formedness too. -/
inductive Result
  | decision (d : Decision) (wf : Bool)
  | outcome (o : Outcome)
  | visible (b : Bool)
  | accepted (b : Bool)
  | inbound (r : Except Failure Strength)
  | response (r : Credenza.Query.Response)
  /-- Both responses, whether they are equal, and whether the two views were equal (the case's
  construction promises they are). -/
  | responses (a b : Credenza.Query.Response) (equal viewEqual : Bool)
  | outs (os : List Credenza.Query.Out)
  /-- `relationship-step`: the new book and the receipt. -/
  | relStep (b : Credenza.Relationship.Book) (r : Credenza.Relationship.Receipt)
  /-- `relationship-trace`: the final book, the receipts and the accepted peers. -/
  | relTrace (b : Credenza.Relationship.Book) (rs : List Credenza.Relationship.Receipt)
      (accepted : List Vid)
  /-- `relationship-admission`: the decision alone. -/
  | relDecision (d : Decision)
  /-- `mailbox-trace`: the reply of each operation and the final box, leases included. -/
  | mailboxTrace (replies : List Credenza.Mailbox.Reply) (b : Credenza.Mailbox.Box)
  /-- `sync-export`: the range, the sorted statement ids and the erasures. -/
  | syncExport (e : Credenza.Sync.ExportOut)
  /-- `sync-import`: the merged statements and cursors, or the refusal. -/
  | syncImport (r : Credenza.Sync.ImportOut)
  /-- `sync-trace`: the observation after every step. -/
  | syncTrace (obs : List Credenza.Sync.Obs)
  deriving DecidableEq, Repr

def Case.kind : Case → String
  | .decide .. => "decide"
  | .route .. => "route"
  | .visible .. => "visible"
  | .acceptComposite .. | .acceptInbound .. => "accept"
  | .queryView .. => "query-view"
  | .queryNoninterference .. => "query-noninterference"
  | .queryNamed .. => "query-named"
  | .querySubscribe .. => "query-subscribe"
  | .relStep .. => "relationship-step"
  | .relTrace .. => "relationship-trace"
  | .relAdmission .. => "relationship-admission"
  | .mailboxTrace .. => "mailbox-trace"
  | .syncExport .. => "sync-export"
  | .syncImport .. => "sync-import"
  | .syncTrace .. => "sync-trace"

/-- Run a case through the verified definitions. -/
def Case.run : Case → Result
  | .decide s p m => .decision (Credenza.Authz.decide s p m) p.wf
  | .route h s p m => .outcome (Credenza.Authz.route h s p m)
  | .visible s g r t => .visible (Credenza.Authz.visible s g r t)
  | .acceptComposite c => .accepted (Credenza.Crypto.acceptComposite c)
  | .acceptInbound req ps => .inbound (Credenza.Crypto.acceptInbound req ps)
  | .queryView s p w t => .response (respondWire s p w t)
  | .queryNoninterference a b p w t =>
    let ra := respondWire a p w t
    let rb := respondWire b p w t
    let at_ := asAtOfWire w t
    .responses ra rb (ra == rb)
      (Credenza.Query.viewSet a p t at_ == Credenza.Query.viewSet b p t at_)
  | .queryNamed a none p proto qid args t =>
    .response (respondWire a p (.req (.named proto qid args)) t)
  | .queryNamed a (some b) p proto qid args t =>
    let w := Wire.req (.named proto qid args)
    let ra := respondWire a p w t
    let rb := respondWire b p w t
    .responses ra rb (ra == rb) (Credenza.Query.viewSet a p t t == Credenza.Query.viewSet b p t t)
  | .querySubscribe s g t0 f evs => .outs (Credenza.Query.subscribe s g t0 f evs)
  | .relStep b h t e =>
    let r := Credenza.Relationship.step b h t e
    .relStep r.1 r.2
  | .relTrace b h es =>
    let r := Credenza.Relationship.run b h es
    .relTrace r.1 r.2 (Credenza.Relationship.accepted r.1)
  | .relAdmission b s p m =>
    .relDecision (Credenza.Authz.decide (Credenza.Relationship.withRelationships s b) p m)
  | .mailboxTrace s b ops =>
    let r := ops.foldl (fun (acc : Credenza.Mailbox.Box × List Credenza.Mailbox.Reply) op =>
      let x := Credenza.Mailbox.apply s acc.1 op
      (x.1, acc.2 ++ [x.2])) (b, [])
    .mailboxTrace r.2 r.1
  | .syncExport sd since => .syncExport (Credenza.Sync.exportOut sd since)
  | .syncImport sd cs t => .syncImport (Credenza.Sync.importOut sd cs t)
  | .syncTrace o r steps => .syncTrace (Credenza.Sync.run o r steps)

end Oracle
