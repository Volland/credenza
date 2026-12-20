/-
Oracle cases and results (differential-oracle "Shared case format"). Shell code: it calls only the
verified definitions of `Credenza.Authz`.
-/
import Credenza.Authz

namespace Oracle
open Credenza.Authz

/-- One oracle case, by kind. -/
inductive Case
  | decide (s : State) (p : Policy) (m : Message)
  | route (h : Host) (s : State) (p : Policy) (m : Message)
  | visible (s : State) (g : Grant) (r : Record) (t : Time)
  deriving DecidableEq, Repr

/-- The result of a case. A `decide` result also carries `Policy.wf` of the case's policy, so the
two implementations are compared on well-formedness too. -/
inductive Result
  | decision (d : Decision) (wf : Bool)
  | outcome (o : Outcome)
  | visible (b : Bool)
  deriving DecidableEq, Repr

def Case.kind : Case → String
  | .decide .. => "decide"
  | .route .. => "route"
  | .visible .. => "visible"

/-- Run a case through the verified definitions. -/
def Case.run : Case → Result
  | .decide s p m => .decision (Credenza.Authz.decide s p m) p.wf
  | .route h s p m => .outcome (Credenza.Authz.route h s p m)
  | .visible s g r t => .visible (Credenza.Authz.visible s g r t)

end Oracle
