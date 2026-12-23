/-
Subscriptions deliver exactly the visible admissions (record-queries requirement).
-/
import CredenzaProofs.Query.Respond

namespace Credenza.Query
open Credenza.Authz

/-! ## Revocations of grants outside the chain do not change visibility -/

theorem resolve_revoke {a : State} {gid : Hash} {tr : Time} {x : Hash} :
    resolve (a.revoke gid tr) x = resolve a x := rfl

theorem visible_revoke_other {a : State} {gid : Hash} {tr : Time} {g : Grant} {r : Record}
    {t : Time} (h : gid ∉ ((resolve a g.id).getD []).map (·.id)) :
    visible (a.revoke gid tr) g r t = visible a g r t := by
  unfold visible
  rw [resolve_revoke]
  cases hc : resolve a g.id with
  | none => rfl
  | some c =>
    rw [hc] at h
    simp only [Option.getD_some] at h
    have hrev : ∀ x ∈ c, revokedB (a.revoke gid tr) x.id t = revokedB a x.id t := by
      intro x hx
      have hne : x.id ≠ gid := fun he => h (List.mem_map.mpr ⟨x, hx, he⟩)
      simp [revokedB, State.revoke, List.any_append, Ne.symm hne]
    have hl : linksOk (a.revoke gid tr) t c = linksOk a t c := by
      apply Bool.eq_iff_iff.mpr
      rw [linksOk_spec, linksOk_spec]
      constructor
      · rintro ⟨h1, h2, h3⟩
        exact ⟨h1, fun x hx => by have := h2 x hx; rw [hrev x hx] at this; exact this, h3⟩
      · rintro ⟨h1, h2, h3⟩
        exact ⟨h1, fun x hx => by have := h2 x hx; rw [← hrev x hx] at this; exact this, h3⟩
    simp only [hl]
    rfl

theorem visible_applyRevokes {g : Grant} {r : Record} {t : Time} :
    ∀ (l : List Ev) (a : State),
    (∀ gid tr, Ev.revoke gid tr ∈ l → gid ∉ ((resolve a g.id).getD []).map (·.id)) →
    visible (applyRevokes a l) g r t = visible a g r t
  | [], _, _ => rfl
  | .admit _ :: rest, a, h =>
    visible_applyRevokes rest a fun gid tr hm => h gid tr (List.mem_cons_of_mem _ hm)
  | .revoke gid tr :: rest, a, h => by
    simp only [applyRevokes]
    rw [visible_applyRevokes rest (a.revoke gid tr)
      (fun gid' tr' hm => h gid' tr' (List.mem_cons_of_mem _ hm))]
    exact visible_revoke_other (h gid tr (List.mem_cons_self ..))

theorem applyRevokes_none : ∀ (l : List Ev) (a : State),
    (∀ gid tr, Ev.revoke gid tr ∉ l) → applyRevokes a l = a
  | [], _, _ => rfl
  | .admit _ :: rest, a, h => applyRevokes_none rest a fun gid tr hm => h gid tr (List.mem_cons_of_mem _ hm)
  | .revoke gid tr :: _, _, h => absurd (List.mem_cons_self ..) (h gid tr)

/-! ## The trace before an admission -/

theorem beforeAdmit_self {e : Entry} {rest : List Ev} : beforeAdmit (.admit e :: rest) e = [] := by
  simp [beforeAdmit]

theorem beforeAdmit_cons {ev : Ev} {e : Entry} {rest : List Ev} (h : ev ≠ .admit e) :
    beforeAdmit (ev :: rest) e = ev :: beforeAdmit rest e := by
  simp [beforeAdmit, h]

/-! ## Soundness -/

theorem subscribeFrom_sound {s : QState} {g : Grant} {t0 : Time} {f : QFilter} {id : Hash} :
    ∀ (evs : List Ev) (a : State) (sent : List Hash),
    resolve a g.id = resolve s.authz g.id →
    (∀ r t, visible a g r t = visible s.authz g r t) →
    Out.deliver id ∈ subscribeFrom s g t0 f a sent evs →
    ∃ e, Ev.admit e ∈ evs ∧ e.record.id = id ∧ t0 < e.record.addedAt ∧ f.matches e = true ∧
      visible s.authz g e.record e.record.addedAt = true ∧
      (∀ gid tr, Ev.revoke gid tr ∈ beforeAdmit evs e → gid ∉ chainIds s g)
  | [], _, _, _, _, h => by simp [subscribeFrom] at h
  | .admit e' :: rest, a, sent, hres, hvis, h => by
    -- the later admissions: the trace before them starts with `admit e'`
    have later : ∀ sent', Out.deliver id ∈ subscribeFrom s g t0 f a sent' rest →
        ∃ e, Ev.admit e ∈ Ev.admit e' :: rest ∧ e.record.id = id ∧ t0 < e.record.addedAt ∧
          f.matches e = true ∧ visible s.authz g e.record e.record.addedAt = true ∧
          (∀ gid tr, Ev.revoke gid tr ∈ beforeAdmit (Ev.admit e' :: rest) e →
            gid ∉ chainIds s g) := by
      intro sent' hm
      obtain ⟨e, he, h1, h2, h3, h4, h5⟩ := subscribeFrom_sound rest a sent' hres hvis hm
      refine ⟨e, List.mem_cons_of_mem _ he, h1, h2, h3, h4, ?_⟩
      intro gid tr hr
      by_cases hee : Ev.admit e' = Ev.admit e
      · rw [hee, beforeAdmit_self] at hr; simp at hr
      · rw [beforeAdmit_cons hee] at hr
        rcases List.mem_cons.mp hr with hr | hr
        · cases hr
        · exact h5 gid tr hr
    simp only [subscribeFrom] at h
    split at h
    · rename_i hc
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      rcases List.mem_cons.mp h with h | h
      · cases h
        refine ⟨e', List.mem_cons_self .., rfl, hc.1.1.1, hc.1.2, ?_, ?_⟩
        · rw [← hvis]; exact hc.1.1.2
        · intro gid tr hr; rw [beforeAdmit_self] at hr; simp at hr
      · exact later _ h
    · exact later _ h
  | .revoke gid tr :: rest, a, sent, hres, hvis, h => by
    simp only [subscribeFrom] at h
    split at h
    · simp at h
    · rename_i hnot
      have hnc : gid ∉ chainIds s g := by simpa using hnot
      have hnc' : gid ∉ ((resolve a g.id).getD []).map (·.id) := by rw [hres]; exact hnc
      obtain ⟨e, he, h1, h2, h3, h4, h5⟩ := subscribeFrom_sound rest (a.revoke gid tr) sent hres
        (fun r t => by rw [visible_revoke_other hnc']; exact hvis r t) h
      refine ⟨e, List.mem_cons_of_mem _ he, h1, h2, h3, h4, ?_⟩
      intro gid' tr' hr
      rw [beforeAdmit_cons (by simp)] at hr
      rcases List.mem_cons.mp hr with hr | hr
      · cases hr; exact hnc
      · exact h5 gid' tr' hr

-- @tg: verifies:: [[openspec:record-queries#Subscriptions deliver exactly the visible admissions#Machine-checked subscription]]
theorem subscribe_sound {s : QState} {g : Grant} {t0 : Time} {f : QFilter} {evs : List Ev}
    {id : Hash} :
    Out.deliver id ∈ subscribe s g t0 f evs →
    ∃ e, Ev.admit e ∈ evs ∧ e.record.id = id ∧ t0 < e.record.addedAt ∧
      visibleAfter s g evs e = true ∧ f.matches e = true := by
  intro h
  obtain ⟨e, he, h1, h2, h3, h4, h5⟩ := subscribeFrom_sound evs s.authz [] rfl (fun _ _ => rfl) h
  refine ⟨e, he, h1, h2, ?_, h3⟩
  unfold visibleAfter
  rw [visible_applyRevokes _ _ h5]
  exact h4

/-! ## Completeness -/

theorem subscribeFrom_sent {s : QState} {g : Grant} {t0 : Time} {f : QFilter} {id : Hash} :
    ∀ (evs : List Ev) (a : State) (sent : List Hash), id ∈ sent →
    (subscribeFrom s g t0 f a sent evs).count (.deliver id) = 0
  | [], _, _, _ => rfl
  | .admit e' :: rest, a, sent, hid => by
    simp only [subscribeFrom]
    split
    · rename_i hc
      simp only [Bool.and_eq_true, Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not] at hc
      have hne : e'.record.id ≠ id := fun he => hc.2 (he ▸ hid)
      rw [List.count_cons, subscribeFrom_sent rest a _ (List.mem_cons_of_mem _ hid)]
      simp [hne]
    · exact subscribeFrom_sent rest a sent hid
  | .revoke gid tr :: rest, a, sent, hid => by
    simp only [subscribeFrom]
    split
    · simp
    · exact subscribeFrom_sent rest _ sent hid

theorem subscribeFrom_complete {s : QState} {g : Grant} {t0 : Time} {f : QFilter} {a : State}
    {e : Entry} (hvis : visible a g e.record e.record.addedAt = true)
    (ht : t0 < e.record.addedAt) (hm : f.matches e = true) :
    ∀ (evs : List Ev) (sent : List Hash), (∀ gid tr, Ev.revoke gid tr ∉ beforeAdmit evs e) →
    Ev.admit e ∈ evs →
    (subscribeFrom s g t0 f a sent evs).count (.deliver e.record.id) =
      if e.record.id ∈ sent then 0 else 1
  | [], _, _, h => absurd h (List.not_mem_nil)
  | .admit e' :: rest, sent, hnr, hmem => by
    by_cases hee : e' = e
    · subst hee
      simp only [subscribeFrom]
      by_cases hs : e'.record.id ∈ sent
      · have : (decide (t0 < e'.record.addedAt) && visible a g e'.record e'.record.addedAt &&
            f.matches e' && !sent.contains e'.record.id) = false := by
          simp [hs]
        simp only [this, Bool.false_eq_true, ↓reduceIte]
        rw [subscribeFrom_sent rest a sent hs]
        simp [hs]
      · have : (decide (t0 < e'.record.addedAt) && visible a g e'.record e'.record.addedAt &&
            f.matches e' && !sent.contains e'.record.id) = true := by
          simp [hs, ht, hvis, hm]
        simp only [this, ↓reduceIte]
        rw [List.count_cons, subscribeFrom_sent rest a _ (List.mem_cons_self ..)]
        simp [hs]
    · have hne : Ev.admit e' ≠ Ev.admit e := by simpa using hee
      have hmem' : Ev.admit e ∈ rest := by
        rcases List.mem_cons.mp hmem with h | h
        · exact absurd h.symm hne
        · exact h
      have hnr' : ∀ gid tr, Ev.revoke gid tr ∉ beforeAdmit rest e := by
        intro gid tr hr
        apply hnr gid tr
        rw [beforeAdmit_cons hne]
        exact List.mem_cons_of_mem _ hr
      simp only [subscribeFrom]
      split
      · rename_i hc
        simp only [Bool.and_eq_true, Bool.not_eq_true', List.contains_eq_mem,
          decide_eq_false_iff_not] at hc
        rw [List.count_cons, subscribeFrom_complete hvis ht hm rest _ hnr' hmem']
        by_cases hid : e'.record.id = e.record.id
        · have hns : e.record.id ∉ sent := hid ▸ hc.2
          simp [hid, hns]
        · have hiff : e.record.id ∈ e'.record.id :: sent ↔ e.record.id ∈ sent := by
            simp [Ne.symm hid]
          simp [hiff, hid]
      · exact subscribeFrom_complete hvis ht hm rest sent hnr' hmem'
  | .revoke gid tr :: rest, _, hnr, _ => by
    exfalso
    apply hnr gid tr
    rw [beforeAdmit_cons (by simp)]
    exact List.mem_cons_self ..

theorem subscribe_complete {s : QState} {g : Grant} {t0 : Time} {f : QFilter} {evs : List Ev}
    {e : Entry} :
    NoRevokeBefore evs e → Ev.admit e ∈ evs → t0 < e.record.addedAt →
    visibleAfter s g evs e = true → f.matches e = true →
    (subscribe s g t0 f evs).count (.deliver e.record.id) = 1 := by
  intro hnr hmem ht hvis hm
  unfold visibleAfter at hvis
  rw [applyRevokes_none _ _ hnr] at hvis
  unfold subscribe
  rw [subscribeFrom_complete hvis ht hm evs [] hnr hmem]
  simp

/-! ## A chain revocation ends the subscription -/

theorem subscribeFrom_ends {s : QState} {g : Grant} {t0 : Time} {f : QFilter} :
    ∀ (evs : List Ev) (a : State) (sent : List Hash),
    (∃ gid tr, Ev.revoke gid tr ∈ evs ∧ gid ∈ chainIds s g) →
    (subscribeFrom s g t0 f a sent evs).getLast? = some (.ended "grant-revoked")
  | [], _, _, ⟨_, _, h, _⟩ => absurd h List.not_mem_nil
  | .admit e' :: rest, a, sent, ⟨gid, tr, hm, hc⟩ => by
    have hm' : Ev.revoke gid tr ∈ rest := by
      rcases List.mem_cons.mp hm with h | h
      · cases h
      · exact h
    simp only [subscribeFrom]
    split
    · rw [List.getLast?_cons, subscribeFrom_ends rest a _ ⟨gid, tr, hm', hc⟩]
      rfl
    · exact subscribeFrom_ends rest a sent ⟨gid, tr, hm', hc⟩
  | .revoke gid' tr' :: rest, a, sent, ⟨gid, tr, hm, hc⟩ => by
    simp only [subscribeFrom]
    split
    · rfl
    · rename_i hnot
      have hm' : Ev.revoke gid tr ∈ rest := by
        rcases List.mem_cons.mp hm with h | h
        · cases h; exact absurd (List.elem_eq_true_of_mem hc) (by simpa using hnot)
        · exact h
      exact subscribeFrom_ends rest _ sent ⟨gid, tr, hm', hc⟩

theorem subscribeFrom_noDeliverAfter {s : QState} {g : Grant} {t0 : Time} {f : QFilter}
    {gid : Hash} {tr : Time} (hg : gid ∈ chainIds s g) :
    ∀ (pre post : List Ev) (a : State) (sent : List Hash) (id : Hash),
    Out.deliver id ∈ subscribeFrom s g t0 f a sent (pre ++ Ev.revoke gid tr :: post) →
    ∃ e, Ev.admit e ∈ pre ∧ e.record.id = id
  | [], post, a, sent, id, h => by
    simp [subscribeFrom, hg] at h
  | .admit e' :: pre, post, a, sent, id, h => by
    simp only [List.cons_append, subscribeFrom] at h
    split at h
    · rcases List.mem_cons.mp h with h | h
      · cases h; exact ⟨e', List.mem_cons_self .., rfl⟩
      · obtain ⟨e, he, hid⟩ := subscribeFrom_noDeliverAfter hg pre post a _ id h
        exact ⟨e, List.mem_cons_of_mem _ he, hid⟩
    · obtain ⟨e, he, hid⟩ := subscribeFrom_noDeliverAfter hg pre post a sent id h
      exact ⟨e, List.mem_cons_of_mem _ he, hid⟩
  | .revoke gid' tr' :: pre, post, a, sent, id, h => by
    simp only [List.cons_append, subscribeFrom] at h
    split at h
    · simp at h
    · obtain ⟨e, he, hid⟩ := subscribeFrom_noDeliverAfter hg pre post _ sent id h
      exact ⟨e, List.mem_cons_of_mem _ he, hid⟩

theorem subscribe_ends_on_revoke {s : QState} {g : Grant} {t0 : Time} {f : QFilter}
    {evs : List Ev} {gid : Hash} {tr : Time} :
    Ev.revoke gid tr ∈ evs → gid ∈ (chainOfGrant s.authz g).map (·.id) →
    (subscribe s g t0 f evs).getLast? = some (.ended "grant-revoked") ∧
    noDeliverAfter (subscribe s g t0 f evs) evs gid tr := by
  intro hm hg
  refine ⟨subscribeFrom_ends evs s.authz [] ⟨gid, tr, hm, hg⟩, ?_⟩
  intro pre post hsplit id hd
  unfold subscribe at hd
  rw [hsplit] at hd
  exact subscribeFrom_noDeliverAfter hg pre post s.authz [] id hd

end Credenza.Query
