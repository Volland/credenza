/-
Author binding: the sender is the author, or holds an owner delegation with `process`, or holds a
relay grant issued by the author (adr:0019). Verified module.
-/
import Credenza.Authz.Chain

namespace Credenza.Authz

/-- Chain validity for forwarding: every rule of `chainValidB` except that the leaf grantee is the
sender, not the author, and the leaf actions include `process`. -/
def relayChainOk (s : State) (m : Message) (c : List Grant) : Bool :=
  linksOk s m.at c && condsOk s (ctxOf m) (viewOf m) c &&
  match c.head? with
  | some l => l.grantee == m.sender && coversB l.scope m.protocol m.path &&
      l.scope.actions.contains .process
  | none => false

def ownerDelegationRelayB (s : State) (m : Message) : Bool :=
  s.grants.any fun g => g.grantee == m.sender && match resolve s g.id with
    | some c => relayChainOk s m c
    | none => false

/-- The single-link relay-grant rule. -/
def authorRelayGrantOk (s : State) (m : Message) (g : Grant) : Bool :=
  g.kind == .relay && g.issuer == m.author && g.grantee == m.sender && g.parent.isNone &&
  g.scope.depth == 0 && g.scope.actions.contains .process &&
  coversB g.scope m.protocol m.path && g.proofOk && inWindow g.scope.window m.at &&
  !revokedB s g.id m.at

def authorRelayGrantB (s : State) (m : Message) : Bool := s.grants.any (authorRelayGrantOk s m)

def relayOkB (s : State) (m : Message) : Bool :=
  m.author == m.sender || ownerDelegationRelayB s m || authorRelayGrantB s m

def OwnerDelegationRelay (s : State) (m : Message) : Prop := ownerDelegationRelayB s m = true
def AuthorRelayGrant (s : State) (m : Message) : Prop := authorRelayGrantB s m = true
def RelayOk (s : State) (m : Message) : Prop := relayOkB s m = true

end Credenza.Authz
