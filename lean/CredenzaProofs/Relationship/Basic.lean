/-
Lemmas about the relationship book's helpers (`lookup`, `put`, `cancelAll`, `accepted`,
`nestedUnder`), used by the requirement theorems in `CredenzaProofs.Relationship.*`.
-/
import Credenza.Relationship.Step

namespace Credenza.Relationship
open Credenza.Authz

/-! ## Lookup -/

theorem lookup_filter_ne {v p : Vid} {l : List (Vid × Entry)} :
    lookup v (l.filter fun x => !decide (x.1 = p)) = if v = p then none else lookup v l := by
  induction l with
  | nil => simp [lookup]
  | cons x rest ih =>
    obtain ⟨k, e⟩ := x
    by_cases hv : v = p
    · subst hv
      by_cases hk : k = v
      · subst hk; simpa [List.filter] using ih
      · simpa [List.filter, lookup, hk] using ih
    · by_cases hk : k = p
      · subst hk
        have : k ≠ v := fun h => hv h.symm
        simpa [List.filter, lookup, this, hv] using ih
      · by_cases hkv : k = v
        · simp [List.filter, lookup, hkv, hv]
        · simpa [List.filter, lookup, hk, hkv, hv] using ih

theorem lookup_map_if {v : Vid} {c : Vid → Bool} {f : Vid → Entry} {l : List (Vid × Entry)} :
    lookup v (l.map fun x => if c x.1 then (x.1, f x.1) else x) =
      if c v then (lookup v l).map (fun _ => f v) else lookup v l := by
  induction l with
  | nil => simp [lookup]
  | cons x rest ih =>
    obtain ⟨k, e⟩ := x
    by_cases hk : k = v
    · subst hk; by_cases hc : c k <;> simp [lookup, hc]
    · by_cases hc : c k <;> simp [lookup, hc, hk, ih]

theorem lookup_mem {v : Vid} {e : Entry} {l : List (Vid × Entry)} (h : lookup v l = some e) :
    v ∈ l.map Prod.fst := by
  induction l with
  | nil => simp [lookup] at h
  | cons x rest ih =>
    obtain ⟨k, e'⟩ := x
    by_cases hk : k = v
    · simp [hk]
    · simp only [lookup, hk, ite_false] at h
      exact List.mem_cons_of_mem _ (ih h)

/-! ## Entries and states -/

theorem entryOf_none {b : Book} {v : Vid} (h : lookup v b.entries = none) :
    entryOf b v = Entry.empty := by
  simp [entryOf, h]

theorem stateOf_mem {b : Book} {v : Vid} (h : stateOf b v ≠ .none) :
    v ∈ b.entries.map Prod.fst := by
  cases hl : lookup v b.entries with
  | none => simp [stateOf, entryOf_none hl, Entry.empty] at h
  | some e => exact lookup_mem hl

theorem live_ne_none {s : RState} (h : live s = true) : s ≠ .none := by
  cases s <;> simp_all [live]

theorem accepted_live {s : RState} (h : s = .accepted) : live s = true := by
  subst h; rfl

theorem mem_accepted {b : Book} {v : Vid} : v ∈ accepted b ↔ stateOf b v = .accepted := by
  constructor
  · intro h; simp only [accepted, List.mem_filter, decide_eq_true_eq] at h; exact h.2
  · intro h
    simp only [accepted, List.mem_filter, decide_eq_true_eq]
    exact ⟨stateOf_mem (by rw [h]; decide), h⟩

theorem mem_nestedUnder {b : Book} {v w : Vid} (h : w ∈ nestedUnder b v) :
    (entryOf b w).outer = some v := by
  simp only [nestedUnder, List.mem_filter, decide_eq_true_eq] at h; exact h.2

theorem outer_of_not_nested {b : Book} {v w : Vid} (h : w ∉ nestedUnder b v) :
    (entryOf b w).outer ≠ some v := by
  intro ho
  cases hl : lookup w b.entries with
  | none => simp [entryOf_none hl, Entry.empty] at ho
  | some e =>
    exact h (by simp only [nestedUnder, List.mem_filter, decide_eq_true_eq];
                exact ⟨lookup_mem hl, ho⟩)

/-! ## `put` -/

@[simp] theorem put_owner {b : Book} {p : Vid} {e : Entry} : (put b p e).owner = b.owner := rfl
@[simp] theorem put_blocked {b : Book} {p : Vid} {e : Entry} : (put b p e).blocked = b.blocked := rfl
@[simp] theorem put_mode {b : Book} {p : Vid} {e : Entry} : (put b p e).mode = b.mode := rfl
@[simp] theorem put_nodeMayAccept {b : Book} {p : Vid} {e : Entry} :
    (put b p e).nodeMayAccept = b.nodeMayAccept := rfl
@[simp] theorem put_cooldown {b : Book} {p : Vid} {e : Entry} :
    (put b p e).cooldown = b.cooldown := rfl

theorem entryOf_put {b : Book} {p v : Vid} {e : Entry} :
    entryOf (put b p e) v = if v = p then e else entryOf b v := by
  by_cases hv : v = p
  · subst hv; simp [entryOf, put, lookup]
  · have : p ≠ v := fun h => hv h.symm
    simp [entryOf, put, lookup, this, lookup_filter_ne, hv]

theorem stateOf_put {b : Book} {p v : Vid} {e : Entry} :
    stateOf (put b p e) v = if v = p then e.state else stateOf b v := by
  by_cases hv : v = p <;> simp [stateOf, entryOf_put, hv]

@[simp] theorem entryOf_put_self {b : Book} {p : Vid} {e : Entry} : entryOf (put b p e) p = e := by
  simp [entryOf_put]

@[simp] theorem stateOf_put_self {b : Book} {p : Vid} {e : Entry} :
    stateOf (put b p e) p = e.state := by
  simp [stateOf_put]

theorem lookup_put {b : Book} {p v : Vid} {e : Entry} (h : v ≠ p) :
    lookup v (put b p e).entries = lookup v b.entries := by
  have : p ≠ v := fun h' => h h'.symm
  simp [put, lookup, this, lookup_filter_ne, h]

/-! ## `cancelAll` -/

@[simp] theorem cancelAll_owner {b : Book} {p : Vid} {t : Time} :
    (cancelAll b p t).owner = b.owner := rfl
@[simp] theorem cancelAll_blocked {b : Book} {p : Vid} {t : Time} :
    (cancelAll b p t).blocked = b.blocked := rfl

theorem lookup_cancelAll {b : Book} {p v : Vid} {t : Time} :
    lookup v (cancelAll b p t).entries =
      if cancels b p v then (lookup v b.entries).map
        (fun _ => { entryOf b v with state := .cancelled, since := t })
      else lookup v b.entries :=
  lookup_map_if (c := cancels b p) (f := fun w => { entryOf b w with state := .cancelled, since := t })

theorem entryOf_cancelAll {b : Book} {p v : Vid} {t : Time} :
    entryOf (cancelAll b p t) v =
      if cancels b p v then { entryOf b v with state := .cancelled, since := t } else entryOf b v := by
  show (lookup v (cancelAll b p t).entries).getD Entry.empty = _
  rw [lookup_cancelAll]
  by_cases hc : cancels b p v
  · simp only [hc, ite_true]
    cases hl : lookup v b.entries with
    | none =>
      have : live (stateOf b v) = true := by simp [cancels] at hc; exact hc.2
      simp [stateOf, entryOf, hl, Entry.empty, live] at this
    | some e => simp
  · simp only [hc]; rfl

theorem stateOf_cancelAll {b : Book} {p v : Vid} {t : Time} :
    stateOf (cancelAll b p t) v = if cancels b p v then .cancelled else stateOf b v := by
  by_cases hc : cancels b p v <;> simp [stateOf, entryOf_cancelAll, hc]

theorem lookup_cancelAll_none {b : Book} {p v : Vid} {t : Time} (h : lookup v b.entries = none) :
    lookup v (cancelAll b p t).entries = none := by
  rw [lookup_cancelAll]; simp [h]

/-- After a cancel of `p`, neither `p` nor a peer nested under it is accepted. -/
theorem stateOf_cancelAll_ne_accepted {b : Book} {p w : Vid} {t : Time}
    (h : w = p ∨ (entryOf b w).outer = some p) : stateOf (cancelAll b p t) w ≠ .accepted := by
  rw [stateOf_cancelAll]
  by_cases hc : cancels b p w
  · simp [hc]
  · simp only [hc]
    intro ha
    apply hc
    simp only [cancels, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq]
    exact ⟨h, accepted_live ha⟩

theorem cancels_cancelAll {b : Book} {p w : Vid} {t : Time} :
    cancels (cancelAll b p t) p w = false := by
  by_cases hc : cancels b p w
  · have hs : stateOf (cancelAll b p t) w = .cancelled := by simp [stateOf_cancelAll, hc]
    unfold cancels; rw [hs]; simp [live]
  · have he : entryOf (cancelAll b p t) w = entryOf b w := by simp [entryOf_cancelAll, hc]
    have hs : stateOf (cancelAll b p t) w = stateOf b w := by simp only [stateOf, he]
    unfold cancels; rw [hs, he]
    exact Bool.eq_false_iff.mpr hc

theorem cancelAll_eq_self {b : Book} {p : Vid} {t : Time} (h : ∀ w, cancels b p w = false) :
    cancelAll b p t = b := by
  obtain ⟨o, es, bl, m, n, c⟩ := b
  simp only [cancelAll]
  congr 1
  simp [h]

theorem cancelAll_idem {b : Book} {p : Vid} {t : Time} :
    cancelAll (cancelAll b p t) p t = cancelAll b p t :=
  cancelAll_eq_self fun _ => cancels_cancelAll

/-! ## Books with another block list -/

/-- The book with block list `l` (what `block` and `unblock` write). -/
def Book.withBlocked (b : Book) (l : List Vid) : Book := { b with blocked := l }

@[simp] theorem stateOf_withBlocked {b : Book} {l : List Vid} {v : Vid} :
    stateOf (b.withBlocked l) v = stateOf b v := rfl
@[simp] theorem entryOf_withBlocked {b : Book} {l : List Vid} {v : Vid} :
    entryOf (b.withBlocked l) v = entryOf b v := rfl
@[simp] theorem withBlocked_owner {b : Book} {l : List Vid} : (b.withBlocked l).owner = b.owner := rfl
@[simp] theorem withBlocked_blocked {b : Book} {l : List Vid} : (b.withBlocked l).blocked = l := rfl
@[simp] theorem withBlocked_withBlocked {b : Book} {l l' : List Vid} :
    (b.withBlocked l).withBlocked l' = b.withBlocked l' := rfl
@[simp] theorem lookup_withBlocked {b : Book} {l : List Vid} {v : Vid} :
    lookup v (b.withBlocked l).entries = lookup v b.entries := rfl
@[simp] theorem cancels_withBlocked {b : Book} {l : List Vid} {p w : Vid} :
    cancels (b.withBlocked l) p w = cancels b p w := rfl
theorem cancelAll_withBlocked {b : Book} {l : List Vid} {p : Vid} {t : Time} :
    cancelAll (b.withBlocked l) p t = (cancelAll b p t).withBlocked l := rfl

end Credenza.Relationship
