/-
Author binding and relay grants (adr:0019).
-/
import CredenzaProofs.Authz.Spec

namespace Credenza.Authz

-- @tg: verifies:: [[openspec:authorization-model#Author bound to sender#Machine-checked author binding]]
/-- Requirement "Author bound to sender". -/
theorem author_bound {s : State} {p : Policy} {m : Message} {w : Witness}
    (h : decide s p m = .admit w) :
    m.author = m.sender ∨ OwnerDelegationRelay s m ∨ AuthorRelayGrant s m := by
  have hrel := (decide_admit_spec h).2.2.1
  simp only [relayOkB, Bool.or_eq_true, beq_iff_eq] at hrel
  unfold OwnerDelegationRelay AuthorRelayGrant
  rcases hrel with (h1 | h1) | h1
  · exact Or.inl h1
  · exact Or.inr (Or.inl h1)
  · exact Or.inr (Or.inr h1)

-- @tg: verifies:: [[openspec:authorization-model#Relay grants are single-link#Machine-checked relay grant validity]]
/-- Requirement "Relay grants are single-link". -/
theorem author_relay_iff {s : State} {m : Message} :
    AuthorRelayGrant s m ↔ ∃ g ∈ s.grants, g.kind = .relay ∧ g.issuer = m.author ∧
      g.grantee = m.sender ∧ g.parent = none ∧ g.scope.depth = 0 ∧ .process ∈ g.scope.actions ∧
      coversB g.scope m.protocol m.path = true ∧ g.proofOk = true ∧
      inWindow g.scope.window m.at = true ∧ ¬ revokedBy s g.id m.at := by
  unfold AuthorRelayGrant authorRelayGrantB authorRelayGrantOk revokedBy
  simp [List.any_eq_true, Bool.and_eq_true, Option.isNone_iff_eq_none, and_assoc]

end Credenza.Authz
