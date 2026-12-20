/-
Custody routing on the relay and on the owner core. Verified module.
-/
import Credenza.Authz.Decide

namespace Credenza.Authz

def custodyOf (s : State) (m : Message) : Option Custody := (typeRuleOf s m).map (·.custody)

def liftDecision : Decision → Outcome
  | .admit w => .projected w
  | .refuse st id => .refused st id

/-- On the relay, a message sealed to the owner (or naming an owner-custody path) is decided from the
envelope alone and kept only as a receipt. Everything else is `decide`. -/
def route (h : Host) (s : State) (p : Policy) (m : Message) : Outcome :=
  match h with
  | .relay =>
    if m.sealedTo == .owner || custodyOf s m == some .owner then
      match envelopeOutcome s p m with
      | some (st, id) => .refused st id
      | none => .receiptOnly
    else liftDecision (decide s p m)
  | .core => liftDecision (decide s p m)

end Credenza.Authz
