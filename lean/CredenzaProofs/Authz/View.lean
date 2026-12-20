/-
The grantee view (requirement "Grantee view is clipped to grant start").
-/
import CredenzaProofs.Authz.Spec

namespace Credenza.Authz

-- @tg: verifies:: [[openspec:authorization-model#Grantee view is clipped to grant start#Machine-checked view clipping]]
theorem view_clipped {s : State} {g : Grant} {r : Record} {t : Time} (h1 : g.scope.history = false)
    (h2 : r.addedAt < g.scope.window.start) : visible s g r t = false := by
  have h3 : ¬ g.scope.window.start ≤ r.addedAt := Nat.not_le.mpr h2
  simp [visible, h1, h3]

theorem view_chain_revoked {s : State} {g : Grant} {r : Record} {t : Time}
    (h : ∃ g' ∈ chainOfGrant s g, revokedBy s g'.id t) : visible s g r t = false := by
  obtain ⟨g', hg', hrev⟩ := h
  unfold chainOfGrant at hg'
  unfold visible
  cases hres : resolve s g.id with
  | none => simp
  | some c =>
    rw [hres] at hg'
    have hl : linksOk s t c = false := by
      cases hok : linksOk s t c with
      | false => rfl
      | true =>
        have hg := (linksOk_spec.mp hok).2.1 g' (by simpa using hg')
        unfold revokedBy at hrev
        rw [hg.2.2.1] at hrev
        exact absurd hrev Bool.false_ne_true
    simp [hl]

theorem view_expired {s : State} {g : Grant} {r : Record} {t : Time}
    (h : inWindow g.scope.window t = false) : visible s g r t = false := by
  simp [visible, h]

theorem view_needs_read {s : State} {g : Grant} {r : Record} {t : Time}
    (h : Action.read ∉ g.scope.actions) : visible s g r t = false := by
  simp [visible, h]

theorem view_filter {s : State} {g : Grant} {r : Record} {t : Time}
    (h : Filter.matches (viewOfRecord r) g.scope.filter = false) : visible s g r t = false := by
  simp [visible, h]

end Credenza.Authz
