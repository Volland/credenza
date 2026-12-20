/-
Custody routing (requirement "Relay never projects owner-custody messages").
-/
import CredenzaProofs.Authz.Spec

namespace Credenza.Authz

-- @tg: verifies:: [[openspec:authorization-model#Relay never projects owner-custody messages#Machine-checked custody]]
theorem relay_owner_custody {s : State} {p : Policy} {m : Message}
    (h : m.sealedTo = .owner ∨ custodyOf s m = some .owner) :
    route .relay s p m = .receiptOnly ∨ ∃ id, route .relay s p m = .refused .envelope id := by
  have hc : (m.sealedTo == .owner || custodyOf s m == some .owner) = true := by
    rcases h with h | h <;> simp [h]
  unfold route
  simp only [hc, ite_true]
  cases he : envelopeOutcome s p m with
  | none => exact Or.inl rfl
  | some x =>
    obtain ⟨st, id⟩ := x
    have hst := envelopeOutcome_stage he
    subst hst
    exact Or.inr ⟨id, rfl⟩

theorem route_core_is_decide {s : State} {p : Policy} {m : Message} :
    route .core s p m = liftDecision (decide s p m) := rfl

end Credenza.Authz
