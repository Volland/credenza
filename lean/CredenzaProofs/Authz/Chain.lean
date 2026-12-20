/-
Grant chains: attenuation, owner root, issuer links, conditions and filters, depth bound.
-/
import CredenzaProofs.Authz.Spec

namespace Credenza.Authz

theorem pairs_within_last :
    ∀ {c : List Grant}, (∀ pr ∈ parentPairs c, Scope.within pr.1.scope pr.2.scope) →
      ∀ r, c.getLast? = some r → ∀ g ∈ c.dropLast, Scope.within g.scope r.scope
  | [], _, _, _, _, hg => by simp at hg
  | [_], _, _, _, _, hg => by simp at hg
  | a :: b :: rest, h, r, hr, g, hg => by
    have hab : Scope.within a.scope b.scope := h (a, b) (by simp [parentPairs])
    have hrest : ∀ pr ∈ parentPairs (b :: rest), Scope.within pr.1.scope pr.2.scope :=
      fun pr hpr => h pr (by simp [parentPairs, hpr])
    have hr' : (b :: rest).getLast? = some r := by simpa [List.getLast?_cons_cons] using hr
    have hbr : b = r ∨ Scope.within b.scope r.scope := by
      cases rest with
      | nil => simp at hr'; exact Or.inl hr'
      | cons x xs => exact Or.inr (pairs_within_last hrest r hr' b (by simp))
    simp only [List.dropLast_cons_cons, List.mem_cons] at hg
    rcases hg with rfl | hg
    · rcases hbr with rfl | hbr
      · exact hab
      · exact within_trans hab hbr
    · exact pairs_within_last hrest r hr' g hg

/-- Every link of a valid chain is within the root's scope. -/
theorem chain_within_root {s : State} {m : Message} {c : List Grant} (h : ChainValid s m c) :
    ∀ r, c.getLast? = some r → ∀ g ∈ c.dropLast, Scope.within g.scope r.scope := by
  obtain ⟨_, _, _, hv⟩ := h
  exact pairs_within_last fun pr hpr =>
    ((linksOk_spec.mp (chainValidB_spec.mp hv).1).2.2 pr hpr).2

theorem chain_root_owner {s : State} {m : Message} {c : List Grant} (h : ChainValid s m c) :
    ∃ r, c.getLast? = some r ∧ r.issuer = s.owner := by
  obtain ⟨_, _, _, hv⟩ := h
  exact (linksOk_spec.mp (chainValidB_spec.mp hv).1).1

theorem chain_links_issuer {s : State} {m : Message} {c : List Grant} (h : ChainValid s m c) :
    ∀ pr ∈ parentPairs c, pr.1.issuer = pr.2.grantee := by
  obtain ⟨_, _, _, hv⟩ := h
  exact fun pr hpr => ((linksOk_spec.mp (chainValidB_spec.mp hv).1).2.2 pr hpr).1

-- @tg: verifies:: [[openspec:authorization-model#Grant conditions and filters restrict#Machine-checked grant restrictions]]
/-- Requirement "Grant conditions and filters restrict". -/
theorem grant_condition_holds {s : State} {p : Policy} {m : Message} {ids : List Hash}
    (h : decide s p m = .admit (.grantChain ids)) :
    ∀ g ∈ chainGrants s ids, evalCond s (ctxOf m) g.scope.condition = true ∧
      Filter.matches (viewOf m) g.scope.filter = true := by
  obtain ⟨_, c, _, _, _, hv, hcg⟩ := admit_chain h
  rw [hcg]
  exact condsOk_spec.mp (chainValidB_spec.mp hv).2.1

-- @tg: verifies:: [[openspec:authorization-model#Delegation depth is bounded#Machine-checked depth bound]]
/-- Requirement "Delegation depth is bounded". -/
theorem chain_depth_bound {s : State} {m : Message} {c : List Grant} (h : ChainValid s m c) :
    c.length ≤ s.maxDepth + 1 := by
  obtain ⟨_, _, hc, _⟩ := h
  exact (resolve_spec hc).2.1

end Credenza.Authz
