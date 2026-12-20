/-
Oracle cases and results (differential-oracle "Shared case format"). Shell code: it calls only the
verified definitions of `Credenza.Authz` and `Credenza.Crypto`.
-/
import Credenza.Authz
import Credenza.Crypto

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

/-- One oracle case, by kind. -/
inductive Case
  | decide (s : State) (p : Policy) (m : Message)
  | route (h : Host) (s : State) (p : Policy) (m : Message)
  | visible (s : State) (g : Grant) (r : Record) (t : Time)
  /-- kind `accept`: a decoded composite signature's half checks -/
  | acceptComposite (c : CompositeCheck)
  /-- kind `accept`: an inbound proof set under a required strength -/
  | acceptInbound (req : Strength) (ps : List Proof)
  deriving DecidableEq, Repr

/-- The result of a case. A `decide` result also carries `Policy.wf` of the case's policy, so the
two implementations are compared on well-formedness too. -/
inductive Result
  | decision (d : Decision) (wf : Bool)
  | outcome (o : Outcome)
  | visible (b : Bool)
  | accepted (b : Bool)
  | inbound (r : Except Failure Strength)
  deriving DecidableEq, Repr

def Case.kind : Case → String
  | .decide .. => "decide"
  | .route .. => "route"
  | .visible .. => "visible"
  | .acceptComposite .. | .acceptInbound .. => "accept"

/-- Run a case through the verified definitions. -/
def Case.run : Case → Result
  | .decide s p m => .decision (Credenza.Authz.decide s p m) p.wf
  | .route h s p m => .outcome (Credenza.Authz.route h s p m)
  | .visible s g r t => .visible (Credenza.Authz.visible s g r t)
  | .acceptComposite c => .accepted (Credenza.Crypto.acceptComposite c)
  | .acceptInbound req ps => .inbound (Credenza.Crypto.acceptInbound req ps)

end Oracle
