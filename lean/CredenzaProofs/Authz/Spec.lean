/-
`decide` unfolded: what an admission and a refusal each imply, and the witness choice.
-/
import CredenzaProofs.Authz.Scope

namespace Credenza.Authz

/-- An admission passed every step of `decide`. -/
theorem decide_admit_spec {s : State} {p : Policy} {m : Message} {w : Witness}
    (h : decide s p m = .admit w) :
    envelopeOutcome s p m = none ∧ m.authorSigOk = true ∧ relayOkB s m = true ∧
      ∃ pr t, lookupProtocol s m = some pr ∧ lookupType pr m = some t ∧
        chooseWitness s m t = some w ∧ firstDeny .admission s p m = none := by
  unfold decide at h
  split at h
  · simp at h
  · rename_i henv
    by_cases hsig : m.authorSigOk = true
    · by_cases hrel : relayOkB s m = true
      · simp only [hsig, hrel, Bool.not_true, Bool.false_eq_true, ite_false] at h
        split at h
        · simp at h
        · rename_i pr hpr
          split at h
          · simp at h
          · rename_i t ht
            split at h
            · simp at h
            · rename_i w' hw
              split at h
              · simp at h
              · rename_i hfd
                simp only [Decision.admit.injEq] at h
                subst h
                exact ⟨henv, hsig, hrel, pr, t, hpr, ht, hw, hfd⟩
      · simp [hsig, hrel] at h
    · simp [hsig] at h

/-- The steps of an admission are sufficient for it. -/
theorem decide_of_steps {s : State} {p : Policy} {m : Message} {w : Witness} {pr : Protocol}
    {t : TypeRule} (henv : envelopeOutcome s p m = none) (hsig : m.authorSigOk = true)
    (hrel : relayOkB s m = true) (hpr : lookupProtocol s m = some pr) (ht : lookupType pr m = some t)
    (hw : chooseWitness s m t = some w) (hfd : firstDeny .admission s p m = none) :
    decide s p m = .admit w := by
  simp [decide, henv, hsig, hrel, hpr, ht, hw, hfd]

theorem typeRuleOf_eq {s : State} {m : Message} {pr : Protocol} {t : TypeRule}
    (hpr : lookupProtocol s m = some pr) (ht : lookupType pr m = some t) : typeRuleOf s m = some t := by
  simp [typeRuleOf, hpr, ht]

/-- The three ways `chooseWitness` can answer. -/
theorem chooseWitness_spec {s : State} {m : Message} {t : TypeRule} {w : Witness}
    (h : chooseWitness s m t = some w) :
    (w = .owner ∧ m.author = s.owner) ∨
    (∃ ix, w = .protocolAction t.path ix ∧ m.author ≠ s.owner ∧ firstActionMatch s t m = some ix) ∨
    (∃ gid c, w = .grantChain (c.map (·.id)) ∧ m.author ≠ s.owner ∧ firstActionMatch s t m = none ∧
      m.grant = some gid ∧ resolve s gid = some c ∧ chainValidB s m c = true) := by
  unfold chooseWitness at h
  by_cases ho : m.author = s.owner
  · simp only [ho, beq_self_eq_true, ite_true, Option.some.injEq] at h
    exact Or.inl ⟨h.symm, ho⟩
  · have hne : (m.author == s.owner) = false := by simpa using ho
    simp only [hne, Bool.false_eq_true, ite_false] at h
    split at h
    · rename_i ix hix
      simp only [Option.some.injEq] at h
      exact Or.inr (Or.inl ⟨ix, h.symm, ho, hix⟩)
    · rename_i hnone
      split at h
      · simp at h
      · rename_i gid hg
        split at h
        · simp at h
        · rename_i c hc
          by_cases hv : chainValidB s m c = true
          · simp only [hv, ite_true, Option.some.injEq] at h
            exact Or.inr (Or.inr ⟨gid, c, h.symm, ho, hnone, hg, hc, hv⟩)
          · simp [hv] at h

theorem envelopeOutcome_stage {s : State} {p : Policy} {m : Message} {st : Stage} {id : String}
    (h : envelopeOutcome s p m = some (st, id)) : st = .envelope := by
  unfold envelopeOutcome at h
  split at h
  · split at h <;> simp_all
  · simp at h; exact h.1.symm

theorem firstDeny_some {st : Stage} {s : State} {p : Policy} {m : Message} {r : Rule}
    (h : firstDeny st s p m = some r) : r ∈ p ∧ r.stage = st ∧ evalCond s (ctxOf m) r.deny = true := by
  unfold firstDeny at h
  have hm := List.mem_of_find?_eq_some h
  have hp := List.find?_some h
  simp only [Bool.and_eq_true, beq_iff_eq] at hp
  exact ⟨hm, hp.1, hp.2⟩

theorem firstDeny_none {st : Stage} {s : State} {p : Policy} {m : Message} :
    firstDeny st s p m = none ↔ ∀ r ∈ p, ¬ (r.stage = st ∧ evalCond s (ctxOf m) r.deny = true) := by
  unfold firstDeny
  simp [List.find?_eq_none]


/-- `linksOk` as a proposition. -/
theorem linksOk_spec {s : State} {t : Time} {c : List Grant} :
    linksOk s t c = true ↔ (∃ r, c.getLast? = some r ∧ r.issuer = s.owner) ∧
      (∀ g ∈ c, g.kind = .delegation ∧ g.proofOk = true ∧ revokedB s g.id t = false ∧
        inWindow g.scope.window t = true) ∧
      (∀ pr ∈ parentPairs c, pr.1.issuer = pr.2.grantee ∧ Scope.within pr.1.scope pr.2.scope) := by
  unfold linksOk
  cases hl : c.getLast? <;>
    simp [Bool.and_eq_true, List.all_eq_true, ← within_iff_decide, and_assoc]

/-- `chainValidB` as a proposition. -/
theorem chainValidB_spec {s : State} {m : Message} {c : List Grant} :
    chainValidB s m c = true ↔ linksOk s m.at c = true ∧ condsOk s (ctxOf m) (viewOf m) c = true ∧
      ∃ l, c.head? = some l ∧ l.grantee = m.author ∧ coversB l.scope m.protocol m.path = true ∧
        m.action ∈ l.scope.actions := by
  unfold chainValidB
  cases hh : c.head? <;> simp [Bool.and_eq_true, and_assoc]

theorem condsOk_spec {s : State} {x : Ctx} {v : View} {c : List Grant} :
    condsOk s x v c = true ↔ ∀ g ∈ c, evalCond s x g.scope.condition = true ∧
      Filter.matches v g.scope.filter = true := by
  simp [condsOk, List.all_eq_true, Bool.and_eq_true]

/-- A grant-chain admission rests on the chain resolved from the message's grant reference. -/
theorem admit_chain {s : State} {p : Policy} {m : Message} {ids : List Hash}
    (h : decide s p m = .admit (.grantChain ids)) :
    ∃ gid c, ids = c.map (·.id) ∧ m.grant = some gid ∧ resolve s gid = some c ∧
      chainValidB s m c = true ∧ chainGrants s ids = c := by
  obtain ⟨_, _, _, pr, t, _, _, hw, _⟩ := decide_admit_spec h
  rcases chooseWitness_spec hw with ⟨h1, _⟩ | ⟨ix, h1, _⟩ | ⟨gid, c, h1, _, _, hg, hc, hv⟩
  · cases h1
  · cases h1
  · simp only [Witness.grantChain.injEq] at h1
    subst h1
    exact ⟨gid, c, rfl, hg, hc, hv, chainGrants_map_id fun g hg => ((resolve_spec hc).2.2.1 g hg).2⟩

end Credenza.Authz
