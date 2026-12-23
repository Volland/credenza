/-
Basic facts about the query model: the key order, the view, and `respond` unfolded.
-/
import Credenza
import CredenzaProofs.Authz.View
import CredenzaProofs.Authz.Revoke

namespace Credenza.Query
open Credenza.Authz

/-! ## The key order -/

theorem key_lt_def {a b : Key} :
    a < b ↔ a.addedAt < b.addedAt ∨ (a.addedAt = b.addedAt ∧ a.id < b.id) := Iff.rfl

theorem key_le_def {a b : Key} :
    a ≤ b ↔ a.addedAt < b.addedAt ∨ (a.addedAt = b.addedAt ∧ a.id ≤ b.id) := Iff.rfl

theorem string_lt_of_le_of_ne {x y : String} (h1 : x ≤ y) (h2 : x ≠ y) : x < y := by
  rcases Classical.em (x < y) with h | h
  · exact h
  · have : y ≤ x := Classical.byContradiction fun hn => h (String.not_le.mp hn)
    exact absurd (String.le_antisymm h1 this) h2

theorem string_lt_irrefl (x : String) : ¬ x < x := fun h => (String.not_le.mpr h) (String.le_refl x)

theorem string_le_of_lt {x y : String} (h : x < y) : x ≤ y :=
  (String.le_total x y).resolve_right (String.not_le.mpr h)

theorem string_lt_trans {x y z : String} (h1 : x < y) (h2 : y < z) : x < z := by
  apply String.not_le.mp
  intro hzx
  have hyx : y ≤ x := String.le_trans (string_le_of_lt h2) hzx
  exact String.not_le.mpr h1 hyx

theorem string_lt_of_lt_of_le {x y z : String} (h1 : x < y) (h2 : y ≤ z) : x < z := by
  apply String.not_le.mp
  intro hzx
  exact String.not_le.mpr h1 (String.le_trans h2 hzx)

theorem string_lt_of_le_of_lt {x y z : String} (h1 : x ≤ y) (h2 : y < z) : x < z := by
  apply String.not_le.mp
  intro hzx
  exact String.not_le.mpr h2 (String.le_trans hzx h1)

theorem key_le_refl (a : Key) : a ≤ a := Or.inr ⟨rfl, String.le_refl _⟩

theorem key_le_total (a b : Key) : a ≤ b ∨ b ≤ a := by
  rcases Nat.lt_trichotomy a.addedAt b.addedAt with h | h | h
  · exact Or.inl (Or.inl h)
  · rcases String.le_total a.id b.id with h' | h'
    · exact Or.inl (Or.inr ⟨h, h'⟩)
    · exact Or.inr (Or.inr ⟨h.symm, h'⟩)
  · exact Or.inr (Or.inl h)

theorem key_le_trans {a b c : Key} (h1 : a ≤ b) (h2 : b ≤ c) : a ≤ c := by
  rcases h1 with h1 | ⟨h1, h1'⟩ <;> rcases h2 with h2 | ⟨h2, h2'⟩
  · exact Or.inl (Nat.lt_trans h1 h2)
  · exact Or.inl (h2 ▸ h1)
  · exact Or.inl (h1 ▸ h2)
  · exact Or.inr ⟨h1.trans h2, String.le_trans h1' h2'⟩

theorem key_lt_irrefl (a : Key) : ¬ a < a := by
  rintro (h | ⟨_, h⟩)
  · exact Nat.lt_irrefl _ h
  · exact string_lt_irrefl _ h

theorem key_lt_trans {a b c : Key} (h1 : a < b) (h2 : b < c) : a < c := by
  rcases h1 with h1 | ⟨h1, h1'⟩ <;> rcases h2 with h2 | ⟨h2, h2'⟩
  · exact Or.inl (Nat.lt_trans h1 h2)
  · exact Or.inl (h2 ▸ h1)
  · exact Or.inl (h1 ▸ h2)
  · exact Or.inr ⟨h1.trans h2, string_lt_trans h1' h2'⟩

theorem key_lt_of_lt_of_le {a b c : Key} (h1 : a < b) (h2 : b ≤ c) : a < c := by
  rcases h1 with h1 | ⟨h1, h1'⟩ <;> rcases h2 with h2 | ⟨h2, h2'⟩
  · exact Or.inl (Nat.lt_trans h1 h2)
  · exact Or.inl (h2 ▸ h1)
  · exact Or.inl (h1 ▸ h2)
  · exact Or.inr ⟨h1.trans h2, string_lt_of_lt_of_le h1' h2'⟩

theorem key_lt_asymm {a b : Key} (h1 : a < b) (h2 : b < a) : False :=
  key_lt_irrefl a (key_lt_trans h1 h2)

theorem key_not_lt_of_le {a b : Key} (h : a ≤ b) : ¬ b < a := by
  rintro (h' | ⟨h', h''⟩) <;> rcases h with h | ⟨h, hh⟩
  · exact Nat.lt_asymm h h'
  · rw [h] at h'; exact Nat.lt_irrefl _ h'
  · rw [h'] at h; exact Nat.lt_irrefl _ h
  · exact string_lt_irrefl _ (string_lt_of_lt_of_le h'' hh)

theorem key_lt_of_le_of_ne {a b : Key} (h1 : a ≤ b) (h2 : a ≠ b) : a < b := by
  rcases h1 with h1 | ⟨h1, h1'⟩
  · exact Or.inl h1
  · refine Or.inr ⟨h1, string_lt_of_le_of_ne h1' ?_⟩
    intro hid
    apply h2
    cases a; cases b
    simp_all

/-- The `Bool` comparison `viewSet` sorts by. -/
abbrev keyLe (a b : Entry) : Bool := decide (keyOf a ≤ keyOf b)

/-- Strict key order on entries. -/
abbrev KeyLt (a b : Entry) : Prop := keyOf a < keyOf b

theorem keyOf_injective_id {a b : Entry} (h : keyOf a = keyOf b) : a.record.id = b.record.id := by
  simp only [keyOf, Key.mk.injEq] at h
  exact h.2

/-! ## Sorted lists -/

/-- Two lists sorted by a strict order that are permutations of each other are equal. -/
theorem eq_of_perm_of_strict {α : Type} {r : α → α → Prop} (asymm : ∀ a b, r a b → r b a → False) :
    ∀ {l₁ l₂ : List α}, l₁.Perm l₂ → l₁.Pairwise r → l₂.Pairwise r → l₁ = l₂
  | [], l₂, hp, _, _ => (List.Perm.nil_eq hp)
  | a :: t₁, [], hp, _, _ => absurd hp.symm (List.Perm.nil_eq · |> fun h => by simp at h)
  | a :: t₁, b :: t₂, hp, h₁, h₂ => by
    rw [List.pairwise_cons] at h₁ h₂
    have hab : a = b := by
      apply Classical.byContradiction
      intro hne
      have ha : a ∈ t₂ := by
        have : a ∈ b :: t₂ := hp.subset (List.mem_cons_self ..)
        rcases List.mem_cons.mp this with h | h
        · exact absurd h hne
        · exact h
      have hb : b ∈ t₁ := by
        have : b ∈ a :: t₁ := hp.symm.subset (List.mem_cons_self ..)
        rcases List.mem_cons.mp this with h | h
        · exact absurd h.symm hne
        · exact h
      exact asymm a b (h₁.1 b hb) (h₂.1 a ha)
    subst hab
    rw [eq_of_perm_of_strict asymm (List.Perm.cons_inv hp) h₁.2 h₂.2]

theorem pairwise_keyLe_mergeSort (l : List Entry) :
    (l.mergeSort keyLe).Pairwise (fun a b => keyLe a b = true) := by
  apply List.pairwise_mergeSort
  · intro a b c h1 h2
    simp only [keyLe, decide_eq_true_eq] at *
    exact key_le_trans h1 h2
  · intro a b
    simp only [keyLe, Bool.or_eq_true, decide_eq_true_eq]
    exact key_le_total _ _

/-- A list sorted by `keyLe` whose keys are distinct is sorted strictly. -/
theorem pairwise_lt_of_le {l : List Entry} (h : l.Pairwise (fun a b => keyLe a b = true))
    (hn : (l.map keyOf).Nodup) : l.Pairwise KeyLt := by
  rw [List.Nodup, List.pairwise_map] at hn
  refine (h.and hn).imp ?_
  intro a b ⟨h1, h2⟩
  simp only [keyLe, decide_eq_true_eq] at h1
  exact key_lt_of_le_of_ne h1 h2

theorem keys_nodup_of_ids {l : List Entry} (h : (l.map (·.record.id)).Nodup) :
    (l.map keyOf).Nodup := by
  rw [List.Nodup, List.pairwise_map] at h ⊢
  exact h.imp fun hne hk => hne (keyOf_injective_id hk)

/-! ## The view -/

theorem mem_viewSet {s : QState} {p : Principal} {t a : Time} {e : Entry} :
    e ∈ viewSet s p t a ↔ e ∈ s.entries ∧ presentAt e a = true ∧ canSee s p e t = true := by
  simp [viewSet, List.mem_filter]

theorem viewSet_sorted {s : QState} {p : Principal} {t a : Time} (hwf : s.idsUnique) :
    (viewSet s p t a).Pairwise KeyLt := by
  apply pairwise_lt_of_le (pairwise_keyLe_mergeSort _)
  apply keys_nodup_of_ids
  have hperm := List.mergeSort_perm (s.entries.filter (fun e => presentAt e a && canSee s p e t))
    keyLe
  exact (hperm.map _).nodup_iff.mpr ((List.filter_sublist.map _).nodup hwf)

theorem canSee_grantee {s : QState} {g : Grant} {e : Entry} {t : Time} :
    canSee s (.grantee g) e t = visible s.authz g e.record t := rfl

theorem visible_of_mem_viewSet {s : QState} {g : Grant} {t a : Time} {e : Entry}
    (h : e ∈ viewSet s (.grantee g) t a) : visible s.authz g e.record t = true :=
  (mem_viewSet.mp h).2.2

/-! ## `respond` unfolded -/

theorem validate_of_respond_page {s : QState} {p : Principal} {q : Request} {t : Time} {pg : Page}
    (h : respond s p (.query q) t = .page pg) :
    validate (.query q) t = .ok () ∧ pg = pageOf (viewSet s p t (q.asAt.getD t)) q := by
  unfold respond at h
  split at h
  · simp at h
  · rename_i hv
    simp only [gateNamed, eval, asAtOf, Response.page.injEq] at h
    exact ⟨hv, h.symm⟩

theorem respond_query_ok {s : QState} {p : Principal} {q : Request} {t : Time}
    (h : validate (.query q) t = .ok ()) :
    respond s p (.query q) t = .page (pageOf (viewSet s p t (q.asAt.getD t)) q) := by
  simp [respond, h, gateNamed, eval, asAtOf]

theorem mem_pageOf {view : List Entry} {q : Request} {e : Entry} (h : e ∈ (pageOf view q).rows) :
    e ∈ view ∧ matchesQ q e = true ∧ afterKey q.cursor e = true := by
  simp only [pageOf] at h
  have := List.mem_of_mem_take h
  simp only [List.mem_filter] at this
  exact ⟨this.1.1, this.1.2, this.2⟩

end Credenza.Query
