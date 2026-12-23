/-
Paging: completeness, the partition of pages, valid time and cursor stability under appends
(record-queries requirements).

Every theorem that follows pages through `next` cursors assumes `s.idsUnique`: a key cursor
cannot tell two rows with the same key apart, so with a duplicated record id one of the two
rows would be skipped.
-/
import CredenzaProofs.Query.Respond

namespace Credenza.Query
open Credenza.Authz

/-! ## Sorted lists cut at a key -/

/-- In a strictly sorted list, the entries after the key of the `i`-th one are those after it. -/
theorem filter_after_getElem : ∀ {M : List Entry} {i : Nat} (hi : i < M.length),
    M.Pairwise KeyLt → M.filter (afterKey (some (keyOf M[i]))) = M.drop (i + 1)
  | [], _, hi, _ => absurd hi (Nat.not_lt_zero _)
  | a :: t, 0, _, hs => by
    rw [List.pairwise_cons] at hs
    simp only [List.getElem_cons_zero, List.filter_cons, afterKey, key_lt_irrefl,
      decide_false, Bool.false_eq_true, ite_false, List.drop_succ_cons, List.drop_zero]
    apply List.filter_eq_self.mpr
    intro b hb
    simpa [afterKey] using hs.1 b hb
  | a :: t, j + 1, hi, hs => by
    rw [List.pairwise_cons] at hs
    have hj : j < t.length := by simpa using hi
    have hlt : keyOf a < keyOf t[j] := hs.1 _ (List.getElem_mem hj)
    have hna : ¬ keyOf t[j] < keyOf a := fun h => key_lt_asymm hlt h
    simp only [List.getElem_cons_succ, List.filter_cons, afterKey, hna, decide_false,
      Bool.false_eq_true, ite_false, List.drop_succ_cons]
    exact filter_after_getElem hj hs.2

theorem matchesQ_cursor {q : Request} {c : Option Key} :
    matchesQ { q with cursor := c } = matchesQ q := rfl

/-- Paging from cursor `c` returns every matching row after `c`, when the view is strictly
sorted, `limit ≥ 1` and the fuel exceeds the number of those rows. -/
theorem pagesFrom_eq {view : List Entry} {q : Request} (hs : view.Pairwise KeyLt)
    (hl : 1 ≤ q.limit) : ∀ (n : Nat) (c : Option Key),
    ((view.filter (matchesQ q)).filter (afterKey c)).length < n →
    pagesFrom view q n c = (view.filter (matchesQ q)).filter (afterKey c)
  | 0, _, h => absurd h (Nat.not_lt_zero _)
  | n + 1, c, h => by
    have hL : (view.filter (matchesQ q)).Pairwise KeyLt := hs.sublist List.filter_sublist
    generalize hM : (view.filter (matchesQ q)).filter (afterKey c) = M at h ⊢
    have hMs : M.Pairwise KeyLt := hM ▸ hL.sublist List.filter_sublist
    simp only [pagesFrom, pageOf, matchesQ_cursor, hM]
    by_cases hlt : q.limit < M.length
    · have hi : q.limit - 1 < M.length := by omega
      have hlast : (M.take q.limit).getLast? = some M[q.limit - 1] := by
        rw [List.getLast?_take]
        have : q.limit ≠ 0 := by omega
        simp [this, List.getElem?_eq_getElem hi]
      simp only [hlt, ite_true, hlast, Option.map_some]
      -- the rows after the last key are the rest of `M`
      have hck : ∀ c0, c = some c0 → c0 < keyOf M[q.limit - 1] := by
        intro c0 hc0
        have hall : ∀ x ∈ M, afterKey c x = true := by
          rw [← hM]; intro x hx; exact (List.mem_filter.mp hx).2
        simpa [afterKey, hc0] using hall _ (List.getElem_mem hi)
      have hcut := filter_after_getElem hi hMs
      rw [show q.limit - 1 + 1 = q.limit by omega] at hcut
      generalize keyOf M[q.limit - 1] = k at hcut hck ⊢
      have hrest : (view.filter (matchesQ q)).filter (afterKey (some k)) = M.drop q.limit := by
        rw [← hcut, ← hM]
        simp only [List.filter_filter]
        apply List.filter_congr
        intro e _
        cases c with
        | none => simp [afterKey]
        | some c0 =>
          have := hck c0 rfl
          by_cases hk : k < keyOf e
          · simp [afterKey, hk, key_lt_trans this hk]
          · simp [afterKey, hk]
      have ih := pagesFrom_eq hs hl n (some k) (by
        rw [hrest, List.length_drop]; omega)
      rw [ih, hrest, List.take_append_drop]
    · simp only [hlt, ite_false, List.append_nil]
      exact List.take_of_length_le (by omega)

theorem limit_pos_of_validate {q : Request} {t : Time} (h : validate (.query q) t = .ok ()) :
    1 ≤ q.limit := by
  unfold validate at h
  by_cases hl : q.limit < 1
  · simp [hl] at h
  · omega

theorem idsUnique_of_prefix {s s' : QState} (h : s.entries <+: s'.entries) (hwf : s'.idsUnique) :
    s.idsUnique :=
  (h.sublist.map _).nodup hwf

/-- `resume` is the matching rows of the view after the cursor. -/
theorem resume_eq {s : QState} {p : Principal} {q : Request} {c : Option Key} {t : Time}
    (hwf : s.idsUnique) (hl : 1 ≤ q.limit) :
    resume s p q c t = ((viewSet s p t (q.asAt.getD t)).filter (matchesQ q)).filter (afterKey c) := by
  unfold resume
  apply pagesFrom_eq (viewSet_sorted hwf) hl
  have h1 := List.length_filter_le (afterKey c) ((viewSet s p t (q.asAt.getD t)).filter (matchesQ q))
  have h2 := List.length_filter_le (matchesQ q) (viewSet s p t (q.asAt.getD t))
  omega

theorem allPages_eq {s : QState} {p : Principal} {q : Request} {t : Time} (hwf : s.idsUnique)
    (hl : 1 ≤ q.limit) : allPages s p q t = (viewSet s p t (q.asAt.getD t)).filter (matchesQ q) := by
  unfold allPages
  rw [resume_eq hwf hl]
  exact List.filter_eq_self.mpr fun _ _ => rfl

/-! ## Every visible match is returned -/

-- @tg: verifies:: [[openspec:record-queries#Every visible match is returned#Machine-checked completeness]]
theorem query_complete {s : QState} {p : Principal} {q : Request} {t : Time} {e : Entry} :
    s.idsUnique → validate (.query q) t = .ok () → e ∈ viewSet s p t (q.asAt.getD t) →
    matchesQ q e → e ∈ allPages s p q t := by
  intro hwf hv he hm
  rw [allPages_eq hwf (limit_pos_of_validate hv)]
  exact List.mem_filter.mpr ⟨he, hm⟩

theorem pages_partition {s : QState} {p : Principal} {q : Request} {t : Time} :
    s.idsUnique → validate (.query q) t = .ok () → (allPages s p q t).Nodup ∧
    allPages s p q t = (viewSet s p t (q.asAt.getD t)).filter (matchesQ q) := by
  intro hwf hv
  have heq := allPages_eq (p := p) (t := t) hwf (limit_pos_of_validate hv)
  refine ⟨?_, heq⟩
  rw [heq]
  exact ((viewSet_sorted hwf).sublist List.filter_sublist).imp fun h he => by
    subst he; exact key_lt_irrefl _ h

/-! ## Valid time selects with asOf -/

-- @tg: verifies:: [[openspec:record-queries#Valid time selects with asOf#Machine-checked valid-time filter]]
theorem asof_filter {s : QState} {p : Principal} {q : Request} {t : Time} {pg : Page}
    {v : ValidTime} :
    s.idsUnique → respond s p (.query q) t = .page pg → q.asOf = some v →
    (∀ e ∈ pg.rows, validAt e v = true) ∧
    (∀ e ∈ viewSet s p t (q.asAt.getD t), matchesQ q e → validAt e v → e ∈ allPages s p q t) := by
  intro hwf h hv
  obtain ⟨hval, rfl⟩ := validate_of_respond_page h
  refine ⟨?_, fun e he hm _ => query_complete hwf hval he hm⟩
  intro e he
  have hm := (mem_pageOf he).2.1
  simp only [matchesQ, hv, Bool.and_eq_true] at hm
  exact hm.2

/-! ## Pagination is stable under appends -/

theorem canSee_congr {s s' : QState} (h : s'.authz = s.authz) (p : Principal) (e : Entry) (t : Time) :
    canSee s' p e t = canSee s p e t := by
  cases p <;> simp [canSee, h]

theorem mergeSort_append_of_lt {A B : List Entry} (hn : ((A ++ B).map keyOf).Nodup)
    (hab : ∀ x ∈ A, ∀ y ∈ B, keyOf x < keyOf y) :
    (A ++ B).mergeSort keyLe = A.mergeSort keyLe ++ B.mergeSort keyLe := by
  apply eq_of_perm_of_strict (r := KeyLt) (fun a b h1 h2 => key_lt_asymm h1 h2)
  · exact (List.mergeSort_perm _ _).trans
      ((List.mergeSort_perm A keyLe).append (List.mergeSort_perm B keyLe)).symm
  · exact pairwise_lt_of_le (pairwise_keyLe_mergeSort _)
      (((List.mergeSort_perm _ keyLe).map keyOf).nodup_iff.mpr hn)
  · rw [List.map_append] at hn
    have hnA := (List.nodup_append.mp hn).1
    have hnB := (List.nodup_append.mp hn).2.1
    rw [List.pairwise_append]
    refine ⟨pairwise_lt_of_le (pairwise_keyLe_mergeSort _)
        (((List.mergeSort_perm _ keyLe).map keyOf).nodup_iff.mpr hnA),
      pairwise_lt_of_le (pairwise_keyLe_mergeSort _)
        (((List.mergeSort_perm _ keyLe).map keyOf).nodup_iff.mpr hnB), ?_⟩
    intro x hx y hy
    exact hab x (List.mem_mergeSort.mp hx) y (List.mem_mergeSort.mp hy)

-- @tg: verifies:: [[openspec:record-queries#Pagination is stable under appends#Machine-checked cursor stability]]
theorem cursor_append_stable {s s' : QState} {p : Principal} {q : Request} {c : Option Key}
    {t : Time} :
    s'.idsUnique → validate (.query q) t = .ok () → (∀ k, c = some k → ∃ e ∈ s.entries, keyOf e = k) →
    Extends s s' →
    (∀ e ∈ newEntries s s', ∀ e' ∈ s.entries, e'.record.addedAt < e.record.addedAt) →
    resume s' p q c t = resume s p q c t ++ newVisible s s' p q t := by
  intro hwf' hv hc ⟨hauthz, hpre⟩ hnew
  have hl := limit_pos_of_validate hv
  have hwf := idsUnique_of_prefix hpre hwf'
  have happ : s'.entries = s.entries ++ newEntries s s' :=
    (List.prefix_iff_eq_append.mp hpre).symm
  -- the view of `s'` is the view of `s` followed by the new visible entries
  let P := fun e => presentAt e (q.asAt.getD t) && canSee s' p e t
  have hview : viewSet s' p t (q.asAt.getD t) =
      viewSet s p t (q.asAt.getD t) ++ ((newEntries s s').filter P).mergeSort keyLe := by
    have hold : s.entries.filter P =
        s.entries.filter (fun e => presentAt e (q.asAt.getD t) && canSee s p e t) := by
      apply List.filter_congr
      intro e _
      simp only [P, canSee_congr hauthz]
    unfold viewSet
    rw [happ, List.filter_append]
    show (s.entries.filter P ++ (newEntries s s').filter P).mergeSort keyLe = _
    rw [mergeSort_append_of_lt, hold]
    · rw [← List.filter_append, ← happ]
      exact (List.filter_sublist.map _).nodup (keys_nodup_of_ids hwf')
    · intro x hx y hy
      exact Or.inl (hnew y (List.mem_filter.mp hy).1 x (List.mem_filter.mp hx).1)
  rw [resume_eq hwf' hl, resume_eq hwf hl, hview, List.filter_append, List.filter_append]
  congr 1
  apply List.filter_eq_self.mpr
  intro y hy
  cases c with
  | none => rfl
  | some k =>
    obtain ⟨e0, he0, rfl⟩ := hc k rfl
    have hyn := (List.mem_filter.mp (List.mem_mergeSort.mp (List.mem_filter.mp hy).1)).1
    simp only [afterKey, decide_eq_true_eq]
    exact Or.inl (hnew y hyn e0 he0)

end Credenza.Query
