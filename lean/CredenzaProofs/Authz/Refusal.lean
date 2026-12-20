/-
Refusals name a stage other than `post` and a built-in reason or a policy rule of that stage.
-/
import CredenzaProofs.Authz.Spec

namespace Credenza.Authz

-- @tg: verifies:: [[openspec:authorization-model#Refusals name stage and rule#Machine-checked closed refusal reasons]]
theorem refusal_reason_closed {s : State} {p : Policy} {m : Message} {st : Stage} {id : String}
    (h : decide s p m = .refuse st id) :
    st ≠ .post ∧ ((st, id) ∈ builtinReasons ∨ ∃ r ∈ p, r.id = id ∧ r.stage = st) := by
  have builtin : ∀ {a : Stage} {b : String}, (a, b) ∈ builtinReasons → a ≠ .post ∧
      ((a, b) ∈ builtinReasons ∨ ∃ r ∈ p, r.id = b ∧ r.stage = a) := fun hm =>
    ⟨by simp [builtinReasons] at hm; rcases hm with ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨rfl, _⟩ |
      ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> simp, Or.inl hm⟩
  unfold decide at h
  split at h
  · rename_i st' id' henv
    simp only [Decision.refuse.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    unfold envelopeOutcome at henv
    split at henv
    · split at henv
      · rename_i r hr
        simp only [Option.some.injEq, Prod.mk.injEq] at henv
        obtain ⟨rfl, rfl⟩ := henv
        obtain ⟨hm, hst, _⟩ := firstDeny_some hr
        exact ⟨by simp, Or.inr ⟨r, hm, rfl, hst⟩⟩
      · simp at henv
    · simp only [Option.some.injEq, Prod.mk.injEq] at henv
      obtain ⟨rfl, rfl⟩ := henv
      exact builtin (by simp [builtinReasons])
  · split at h
    · simp only [Decision.refuse.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      exact builtin (by simp [builtinReasons])
    · split at h
      · simp only [Decision.refuse.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        exact builtin (by simp [builtinReasons])
      · split at h
        · simp only [Decision.refuse.injEq] at h
          obtain ⟨rfl, rfl⟩ := h
          exact builtin (by simp [builtinReasons])
        · split at h
          · simp only [Decision.refuse.injEq] at h
            obtain ⟨rfl, rfl⟩ := h
            exact builtin (by simp [builtinReasons])
          · split at h
            · simp only [Decision.refuse.injEq] at h
              obtain ⟨rfl, rfl⟩ := h
              exact builtin (by simp [builtinReasons])
            · split at h
              · rename_i r hr
                simp only [Decision.refuse.injEq] at h
                obtain ⟨rfl, rfl⟩ := h
                obtain ⟨hm, hst, _⟩ := firstDeny_some hr
                exact ⟨by simp, Or.inr ⟨r, hm, rfl, hst⟩⟩
              · simp at h

end Credenza.Authz
