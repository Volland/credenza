/-
Admissions carry a sound witness, chosen in priority order; relay grants never authorize.
-/
import CredenzaProofs.Authz.Spec

namespace Credenza.Authz

-- @tg: verifies:: [[openspec:authorization-model#Admission carries a sound witness#Machine-checked witness soundness]]
theorem admit_sound {s : State} {p : Policy} {m : Message} {w : Witness}
    (h : decide s p m = .admit w) : Justifies s m w := by
  obtain ⟨_, _, _, pr, t, hpr, ht, hw, _⟩ := decide_admit_spec h
  have htr := typeRuleOf_eq hpr ht
  rcases chooseWitness_spec hw with ⟨rfl, ho⟩ | ⟨ix, rfl, _, hix⟩ | ⟨gid, c, rfl, _, _, hg, hc, hv⟩
  · exact ⟨ho, t, htr⟩
  · obtain ⟨⟨ar, har, hm⟩, _⟩ := findIx_some hix
    simp only [ruleMatches, Bool.and_eq_true] at hm
    exact ⟨t, ar, htr, rfl, har, by simpa using hm.1, hm.2⟩
  · exact ⟨c, rfl, gid, hg, hc, hv⟩

theorem witness_priority {s : State} {p : Policy} {m : Message} {w : Witness}
    (h : decide s p m = .admit w) : WitnessFirst s m w := by
  obtain ⟨_, _, _, pr, t, hpr, ht, hw, _⟩ := decide_admit_spec h
  have htr := typeRuleOf_eq hpr ht
  rcases chooseWitness_spec hw with ⟨rfl, _⟩ | ⟨ix, rfl, ho, hix⟩ | ⟨gid, c, rfl, ho, hnone, _⟩
  · trivial
  · exact ⟨ho, t, htr, fun j hj ar har => (findIx_some hix).2 j hj ar har⟩
  · exact ⟨ho, t, htr, findIx_none hnone⟩

theorem relay_grant_no_authority {s : State} {p : Policy} {m : Message} {ids : List Hash}
    (h : decide s p m = .admit (.grantChain ids)) :
    ∀ gid ∈ ids, ∃ g ∈ s.grants, g.id = gid ∧ g.kind = .delegation := by
  obtain ⟨_, c, rfl, _, hc, hv, _⟩ := admit_chain h
  intro gid hgid
  obtain ⟨g, hg, rfl⟩ := List.mem_map.mp hgid
  exact ⟨g, ((resolve_spec hc).2.2.1 g hg).1, rfl,
    ((linksOk_spec.mp (chainValidB_spec.mp hv).1).2.1 g hg).1⟩

end Credenza.Authz
