/-
`decide`: the admission decision, evaluated in the fixed order of design D1. Verified module.
-/
import Credenza.Authz.Relay
import Credenza.Authz.Actions

namespace Credenza.Authz

def lookupProtocol (s : State) (m : Message) : Option Protocol :=
  s.protocols.find? (·.hash == m.protocol)

def lookupType (pr : Protocol) (m : Message) : Option TypeRule := pr.rules.find? (·.path == m.path)

def typeRuleOf (s : State) (m : Message) : Option TypeRule :=
  (lookupProtocol s m).bind (lookupType · m)

/-- The first rule of stage `st`, in list order, whose condition holds. -/
def firstDeny (st : Stage) (s : State) (p : Policy) (m : Message) : Option Rule :=
  p.find? fun r => r.stage == st && evalCond s (ctxOf m) r.deny

def passesRelationshipB (s : State) (m : Message) : Bool :=
  m.sender == s.owner || s.relationships.contains m.sender

/-- Steps 1–2: the relationship check and the envelope rules. -/
def envelopeOutcome (s : State) (p : Policy) (m : Message) : Option (Stage × String) :=
  if passesRelationshipB s m then
    match firstDeny .envelope s p m with
    | some r => some (.envelope, r.id)
    | none => none
  else some (.envelope, "relationship-required")

/-- Step 6: the first applicable witness, `owner`, then `protocolAction`, then `grantChain`. -/
def chooseWitness (s : State) (m : Message) (t : TypeRule) : Option Witness :=
  if m.author == s.owner then some .owner
  else match firstActionMatch s t m with
    | some ix => some (.protocolAction t.path ix)
    | none => match m.grant with
      | none => none
      | some gid => match resolve s gid with
        | none => none
        | some c => if chainValidB s m c then some (.grantChain (c.map (·.id))) else none

/-- The admission decision. The first refusal wins; `post` rules never refuse. -/
def decide (s : State) (p : Policy) (m : Message) : Decision :=
  match envelopeOutcome s p m with
  | some (st, id) => .refuse st id
  | none =>
    if !m.authorSigOk then .refuse .admission "author-signature"
    else if !relayOkB s m then .refuse .admission "author-binding"
    else match lookupProtocol s m with
      | none => .refuse .admission "unknown-protocol"
      | some pr => match lookupType pr m with
        | none => .refuse .admission "unknown-path"
        | some t => match chooseWitness s m t with
          | none => .refuse .admission "no-authority"
          | some w => match firstDeny .admission s p m with
            | some r => .refuse .admission r.id
            | none => .admit w

def builtinReasons : List (Stage × String) :=
  [(.envelope, "relationship-required"), (.admission, "author-signature"),
   (.admission, "author-binding"), (.admission, "unknown-protocol"),
   (.admission, "unknown-path"), (.admission, "no-authority")]

def passesRelationship (s : State) (m : Message) : Prop := passesRelationshipB s m = true
def passesEnvelope (s : State) (p : Policy) (m : Message) : Prop := envelopeOutcome s p m = none
/-- Envelope, author signature and author binding all pass. -/
def passesBinding (s : State) (p : Policy) (m : Message) : Prop :=
  passesEnvelope s p m ∧ m.authorSigOk = true ∧ relayOkB s m = true

/-- The grants a witness rests on. -/
def witnessGrants (s : State) : Witness → List Grant
  | .grantChain ids => chainGrants s ids
  | _ => []

/-- The witness covers the message's action, path, protocol and node time. -/
def Justifies (s : State) (m : Message) : Witness → Prop
  | .owner => m.author = s.owner ∧ ∃ t, typeRuleOf s m = some t
  | .protocolAction path ix => ∃ t ar, typeRuleOf s m = some t ∧ t.path = path ∧
      t.actions[ix]? = some ar ∧ m.action ∈ ar.can ∧ whoMatches s m ar.who = true
  | .grantChain ids => ∃ c, ids = c.map (·.id) ∧ ChainValid s m c

/-- No witness earlier in the order `owner`, `protocolAction` (least index), `grantChain` applies. -/
def WitnessFirst (s : State) (m : Message) : Witness → Prop
  | .owner => True
  | .protocolAction _ ix => m.author ≠ s.owner ∧ ∃ t, typeRuleOf s m = some t ∧
      ∀ j, j < ix → ∀ ar, t.actions[j]? = some ar → ruleMatches s m ar = false
  | .grantChain _ => m.author ≠ s.owner ∧ ∃ t, typeRuleOf s m = some t ∧
      ∀ ar ∈ t.actions, ruleMatches s m ar = false

end Credenza.Authz
