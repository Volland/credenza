/-
Policy only restricts.
-/
import CredenzaProofs.Authz.Spec

namespace Credenza.Authz

theorem firstDeny_mono {st : Stage} {s : State} {p q : Policy} {m : Message} (h : ∀ r ∈ p, r ∈ q)
    (hq : firstDeny st s q m = none) : firstDeny st s p m = none :=
  firstDeny_none.mpr fun r hr => firstDeny_none.mp hq r (h r hr)

theorem envelopeOutcome_mono {s : State} {p q : Policy} {m : Message} (h : ∀ r ∈ p, r ∈ q)
    (hq : envelopeOutcome s q m = none) : envelopeOutcome s p m = none := by
  unfold envelopeOutcome at *
  by_cases hr : passesRelationshipB s m = true
  · simp only [hr, ite_true] at hq ⊢
    split at hq
    · simp at hq
    · rename_i hn
      rw [firstDeny_mono h hn]
  · simp [hr] at hq

-- @tg: verifies:: [[openspec:authorization-model#Policy only restricts#Machine-checked restrict-only]]
/-- Requirement "Policy only restricts": an admission under a larger policy is the same admission
under a smaller one. -/
theorem policy_restrict_only {s : State} {p q : Policy} {m : Message} {w : Witness}
    (h : ∀ r ∈ p, r ∈ q) (hq : decide s q m = .admit w) : decide s p m = .admit w := by
  obtain ⟨he, hs, hr, pr, t, hpr, ht, hw, hfd⟩ := decide_admit_spec hq
  exact decide_of_steps (envelopeOutcome_mono h he) hs hr hpr ht hw (firstDeny_mono h hfd)

end Credenza.Authz
