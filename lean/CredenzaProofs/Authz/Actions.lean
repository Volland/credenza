/-
Protocol action rules (requirement "Protocol action rules match").
-/
import CredenzaProofs.Authz.Witness

namespace Credenza.Authz

-- @tg: verifies:: [[openspec:authorization-model#Protocol action rules match#Machine-checked action rule semantics]]
theorem who_author_iff {s : State} {m : Message} {anc : List String} :
    whoMatches s m (.author anc) = true ↔ ∃ r, ancestorAt s m anc = some r ∧ r.author = m.author := by
  unfold whoMatches
  cases ha : ancestorAt s m anc <;> simp [ha]

theorem action_rule_sound {s : State} {p : Policy} {m : Message} {path : List String} {ix : Nat}
    (h : decide s p m = .admit (.protocolAction path ix)) :
    ∃ t ar, typeRuleOf s m = some t ∧ t.actions[ix]? = some ar ∧ m.action ∈ ar.can ∧
      whoMatches s m ar.who = true := by
  obtain ⟨t, ar, ht, _, har, hm, hw⟩ := admit_sound h
  exact ⟨t, ar, ht, har, hm, hw⟩

end Credenza.Authz
