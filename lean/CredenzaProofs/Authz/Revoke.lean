/-
Timestamped revocation (requirement "Revocation cascades").

`s.revoke gid tr` only appends to `s.revoked`; every other field is unchanged, so every function
that does not read `revoked` agrees on `s` and `s.revoke gid tr` definitionally.
-/
import CredenzaProofs.Authz.Spec

namespace Credenza.Authz

variable {s : State} {gid : Hash} {tr : Time}

theorem revokedB_later {x : Hash} {t : Time} (h : t < tr) :
    revokedB (s.revoke gid tr) x t = revokedB s x t := by
  have : ¬ tr ≤ t := Nat.not_le.mpr h
  simp [revokedB, State.revoke, List.any_append, this]

theorem revokedB_mono {x : Hash} {t : Time} (h : revokedB (s.revoke gid tr) x t = false) :
    revokedB s x t = false := by
  simp only [revokedB, State.revoke, List.any_append, Bool.or_eq_false_iff] at h
  exact h.1

theorem revokedB_self {t : Time} (h : tr ≤ t) : revokedB (s.revoke gid tr) gid t = true := by
  simp [revokedB, State.revoke, List.any_append, h]

/-! ## Functions that read `revoked` at the message's node time -/

theorem linksOk_later {t : Time} {c : List Grant} (h : t < tr) :
    linksOk (s.revoke gid tr) t c = linksOk s t c := by
  simp only [linksOk, revokedB_later h]
  rfl

theorem linksOk_mono {t : Time} {c : List Grant} (h : linksOk (s.revoke gid tr) t c = true) :
    linksOk s t c = true := by
  obtain ⟨h1, h2, h3⟩ := linksOk_spec.mp h
  exact linksOk_spec.mpr ⟨h1, fun g hg =>
    let ⟨a, b, c, d⟩ := h2 g hg
    ⟨a, b, revokedB_mono c, d⟩, h3⟩

theorem chainValidB_later {m : Message} {c : List Grant} (h : m.at < tr) :
    chainValidB (s.revoke gid tr) m c = chainValidB s m c := by
  simp only [chainValidB, linksOk_later h]
  rfl

theorem chainValidB_mono {m : Message} {c : List Grant}
    (h : chainValidB (s.revoke gid tr) m c = true) : chainValidB s m c = true := by
  obtain ⟨h1, h2, h3⟩ := chainValidB_spec.mp h
  exact chainValidB_spec.mpr ⟨linksOk_mono h1, h2, h3⟩

theorem relayChainOk_later {m : Message} {c : List Grant} (h : m.at < tr) :
    relayChainOk (s.revoke gid tr) m c = relayChainOk s m c := by
  simp only [relayChainOk, linksOk_later h]
  rfl

theorem relayChainOk_mono {m : Message} {c : List Grant}
    (h : relayChainOk (s.revoke gid tr) m c = true) : relayChainOk s m c = true := by
  unfold relayChainOk at *
  simp only [Bool.and_eq_true] at h ⊢
  exact ⟨⟨linksOk_mono h.1.1, h.1.2⟩, h.2⟩

theorem ownerDelegationRelayB_later {m : Message} (h : m.at < tr) :
    ownerDelegationRelayB (s.revoke gid tr) m = ownerDelegationRelayB s m := by
  simp only [ownerDelegationRelayB, relayChainOk_later h]
  rfl

theorem ownerDelegationRelayB_mono {m : Message}
    (h : ownerDelegationRelayB (s.revoke gid tr) m = true) : ownerDelegationRelayB s m = true := by
  unfold ownerDelegationRelayB at *
  rw [List.any_eq_true] at *
  obtain ⟨g, hg, hx⟩ := h
  refine ⟨g, hg, ?_⟩
  have hres : resolve (s.revoke gid tr) g.id = resolve s g.id := rfl
  rw [hres] at hx
  cases hr : resolve s g.id with
  | none => simp [hr] at hx
  | some c =>
    simp only [hr, Bool.and_eq_true] at hx ⊢
    exact ⟨hx.1, relayChainOk_mono hx.2⟩

theorem authorRelayGrantOk_later {m : Message} (h : m.at < tr) :
    authorRelayGrantOk (s.revoke gid tr) m = authorRelayGrantOk s m := by
  funext g
  simp only [authorRelayGrantOk, revokedB_later h]

theorem authorRelayGrantOk_mono {m : Message} {g : Grant}
    (h : authorRelayGrantOk (s.revoke gid tr) m g = true) : authorRelayGrantOk s m g = true := by
  unfold authorRelayGrantOk at *
  simp only [Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true] at h ⊢
  exact ⟨h.1, revokedB_mono h.2⟩

theorem relayOkB_later {m : Message} (h : m.at < tr) :
    relayOkB (s.revoke gid tr) m = relayOkB s m := by
  unfold relayOkB authorRelayGrantB
  rw [ownerDelegationRelayB_later h, authorRelayGrantOk_later h]
  rfl

theorem relayOkB_mono {m : Message} (h : relayOkB (s.revoke gid tr) m = true) :
    relayOkB s m = true := by
  unfold relayOkB authorRelayGrantB at *
  simp only [Bool.or_eq_true, List.any_eq_true] at h ⊢
  rcases h with (h | h) | ⟨g, hg, hok⟩
  · exact Or.inl (Or.inl h)
  · exact Or.inl (Or.inr (ownerDelegationRelayB_mono h))
  · exact Or.inr ⟨g, hg, authorRelayGrantOk_mono hok⟩

theorem chooseWitness_later {m : Message} {t : TypeRule} (h : m.at < tr) :
    chooseWitness (s.revoke gid tr) m t = chooseWitness s m t := by
  simp only [chooseWitness, chainValidB_later h]
  rfl

theorem chooseWitness_mono {m : Message} {t : TypeRule} {w : Witness}
    (h : chooseWitness (s.revoke gid tr) m t = some w) : chooseWitness s m t = some w := by
  rcases chooseWitness_spec h with ⟨rfl, ho⟩ | ⟨ix, rfl, ho, hix⟩ | ⟨g, c, rfl, ho, hn, hg, hc, hv⟩
  · have ho' : m.author = s.owner := ho
    simp [chooseWitness, ho']
  · have ho' : m.author ≠ s.owner := ho
    have hix' : firstActionMatch s t m = some ix := hix
    simp [chooseWitness, ho', hix']
  · have ho' : m.author ≠ s.owner := ho
    have hn' : firstActionMatch s t m = none := hn
    have hc' : resolve s g = some c := hc
    simp [chooseWitness, ho', hn', hg, hc', chainValidB_mono hv]

/-! ## The requirement theorems -/

-- @tg: verifies:: [[openspec:authorization-model#Revocation cascades#Machine-checked revocation]]
/-- A chain with a link revoked at or before the message's node time never authorizes it. -/
theorem revoke_cascade {p : Policy} {m : Message} {ids : List Hash} (hg : gid ∈ ids)
    (ht : tr ≤ m.at) : decide (s.revoke gid tr) p m ≠ .admit (.grantChain ids) := by
  intro h
  obtain ⟨_, c, rfl, _, _, hv, _⟩ := admit_chain h
  obtain ⟨g, hgc, rfl⟩ := List.mem_map.mp hg
  have hnot := ((linksOk_spec.mp (chainValidB_spec.mp hv).1).2.1 g hgc).2.2.1
  rw [revokedB_self ht] at hnot
  exact Bool.noConfusion hnot

/-- A revocation recorded after a message's node time does not change its decision. -/
theorem revoke_later_stable {p : Policy} {m : Message} (h : m.at < tr) :
    decide (s.revoke gid tr) p m = decide s p m := by
  have hr := relayOkB_later (s := s) (gid := gid) h
  have hw : ∀ t, chooseWitness (s.revoke gid tr) m t = chooseWitness s m t :=
    fun _ => chooseWitness_later h
  simp only [decide, hr, hw]
  rfl

/-- Recording a revocation never turns a refusal into an admission. -/
theorem revoke_no_new_admit {p : Policy} {m : Message} {w : Witness}
    (h : decide (s.revoke gid tr) p m = .admit w) : ∃ w', decide s p m = .admit w' := by
  obtain ⟨he, hs, hr, pr, t, hpr, ht, hw, hfd⟩ := decide_admit_spec h
  exact ⟨w, decide_of_steps he hs (relayOkB_mono hr) hpr ht (chooseWitness_mono hw) hfd⟩

end Credenza.Authz
