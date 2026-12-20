/-
Protocol action rules: ancestors with fuel, `who` semantics and the least matching rule.
Verified module.
-/
import Credenza.Authz.Scope

namespace Credenza.Authz

/-- The least index whose element satisfies `p`. -/
def findIx {α : Type} (p : α → Bool) : List α → Option Nat
  | [] => none
  | a :: l => if p a then some 0 else (findIx p l).map (· + 1)

def findRecordIn (rs : List Record) (id : Hash) : Option Record := rs.find? (·.id == id)

/-- Follow `parent` links through `rs` with fuel and return the first ancestor at path `anc`. -/
def ancestorIn (rs : List Record) (anc : List String) : Nat → Option Hash → Option Record
  | 0, _ => none
  | _ + 1, none => none
  | n + 1, some pid => match findRecordIn rs pid with
    | none => none
    | some r => if r.path == anc then some r else ancestorIn rs anc n r.parent

/-- The ancestor of `m` at path `anc`, with fuel `m.path.length`. -/
def ancestorAt (s : State) (m : Message) (anc : List String) : Option Record :=
  ancestorIn s.records anc m.path.length m.parent

def whoMatches (s : State) (m : Message) : Who → Bool
  | .anyone => true
  | .author anc => match ancestorAt s m anc with
    | some r => r.author == m.author
    | none => false
  | .recipient anc => match ancestorAt s m anc with
    | some r => r.recipient == some m.author
    | none => false
  | .role path => s.records.any fun r =>
      r.protocol == m.protocol && r.path == path && r.recipient == some m.author

def ruleMatches (s : State) (m : Message) (ar : ActionRule) : Bool :=
  ar.can.contains m.action && whoMatches s m ar.who

/-- The least index of an action rule of `t` that matches `m`. -/
def firstActionMatch (s : State) (t : TypeRule) (m : Message) : Option Nat :=
  findIx (ruleMatches s m) t.actions

end Credenza.Authz
