/-
The closed condition and filter languages, their syntactic containment, and `Policy.wf`.
Verified module.
-/
import Credenza.Authz.Types

namespace Credenza.Authz

/-- Evaluate a condition against the facts. Recursion is over `facts`, not the whole state, so a
state change that leaves the facts alone leaves every condition unchanged by `rfl`. -/
def evalCondF (facts : List (String × Vid)) (x : Ctx) : Cond → Bool
  | .always => true
  | .senderIn vs => vs.contains x.sender
  | .protocolIs h => x.protocol == h
  | .actionIs a => x.action == a
  | .fact p .sender => facts.contains (p, x.sender)
  | .fact p .author => facts.contains (p, x.author)
  | .not c => !evalCondF facts x c
  | .and a b => evalCondF facts x a && evalCondF facts x b
  | .or a b => evalCondF facts x a || evalCondF facts x b

def evalCond (s : State) (x : Ctx) (c : Cond) : Bool := evalCondF s.facts x c

/-- Whether a record or message view passes a filter. -/
def Filter.matches (v : View) : Filter → Bool
  | .any => true
  | .authorIn vs => vs.contains v.author
  | .recipientIn vs => match v.recipient with
    | some r => vs.contains r
    | none => false
  | .pathUnder p => p.isPrefixOf v.path
  | .not f => !Filter.matches v f
  | .and a b => Filter.matches v a && Filter.matches v b
  | .or a b => Filter.matches v a || Filter.matches v b

/-- The top-level conjuncts of a condition; `always` contributes none. -/
def Cond.conjuncts : Cond → List Cond
  | .always => []
  | .senderIn vs => [.senderIn vs]
  | .protocolIs h => [.protocolIs h]
  | .actionIs a => [.actionIs a]
  | .fact p w => [.fact p w]
  | .not c => [.not c]
  | .and a b => a.conjuncts ++ b.conjuncts
  | .or a b => [.or a b]

/-- The top-level conjuncts of a filter; `any` contributes none. -/
def Filter.conjuncts : Filter → List Filter
  | .any => []
  | .authorIn vs => [.authorIn vs]
  | .recipientIn vs => [.recipientIn vs]
  | .pathUnder p => [.pathUnder p]
  | .not f => [.not f]
  | .and a b => a.conjuncts ++ b.conjuncts
  | .or a b => [.or a b]

/-- `child` is within `parent`: every conjunct of the parent is a conjunct of the child. -/
def condWithin (child parent : Cond) : Bool :=
  parent.conjuncts.all fun c => child.conjuncts.contains c

def filterWithin (child parent : Filter) : Bool :=
  parent.conjuncts.all fun f => child.conjuncts.contains f

/-- The fragment a relay can evaluate from the TSP envelope: nothing about protocol, action or
author. -/
def Cond.envelopeObservable : Cond → Bool
  | .always => true
  | .senderIn _ => true
  | .protocolIs _ => false
  | .actionIs _ => false
  | .fact _ .sender => true
  | .fact _ .author => false
  | .not c => c.envelopeObservable
  | .and a b => a.envelopeObservable && b.envelopeObservable
  | .or a b => a.envelopeObservable && b.envelopeObservable

/-- A policy is well formed when every `envelope` rule is envelope-observable. -/
def Policy.wf (p : Policy) : Bool :=
  p.all fun r => r.stage != .envelope || r.deny.envelopeObservable

end Credenza.Authz
