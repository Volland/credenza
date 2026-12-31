/-
Orders behind `resolve` (m3-sync): the string order of `core`, the key order `keyLe` and the
`(originTx, sid)` order `newer`, with the lemmas the convergence proofs need. Core lemmas only.
-/
import CredenzaProofs.Sync.Basic

namespace Credenza.Sync
open Credenza.Authz (Vid Hash Time State)

/-! ## Strings -/

theorem str_cases (x y : String) : x < y ∨ x = y ∨ y < x := by
  by_cases h1 : x < y
  · exact Or.inl h1
  · by_cases h2 : y < x
    · exact Or.inr (Or.inr h2)
    · exact Or.inr (Or.inl (String.le_antisymm (String.not_lt.mp h2) (String.not_lt.mp h1)))

theorem str_lt_of_le_of_lt {a b c : String} (h1 : a ≤ b) (h2 : b < c) : a < c := by
  refine Classical.byContradiction fun h => ?_
  exact (String.not_lt.mpr (String.le_trans (String.not_lt.mp h) h1)) h2

theorem str_lt_of_lt_of_le {a b c : String} (h1 : a < b) (h2 : b ≤ c) : a < c := by
  refine Classical.byContradiction fun h => ?_
  exact (String.not_lt.mpr (String.le_trans h2 (String.not_lt.mp h))) h1

/-! ## The `(originTx, sid)` order -/

def LexLt (p q : Nat × String) : Prop := p.1 < q.1 ∨ (p.1 = q.1 ∧ p.2 < q.2)

theorem LexLt.irrefl (p : Nat × String) : ¬ LexLt p p := by
  rintro (h | ⟨_, h⟩)
  · omega
  · exact String.lt_irrefl _ h

theorem LexLt.trans {p q r : Nat × String} (h1 : LexLt p q) (h2 : LexLt q r) : LexLt p r := by
  rcases h1 with h1 | ⟨e1, h1⟩ <;> rcases h2 with h2 | ⟨e2, h2⟩
  · exact Or.inl (by omega)
  · exact Or.inl (by omega)
  · exact Or.inl (by omega)
  · exact Or.inr ⟨by omega, String.lt_trans h1 h2⟩

theorem LexLt.cotrans {c a : Nat × String} (b : Nat × String) (h : LexLt c a) :
    LexLt c b ∨ LexLt b a := by
  rcases h with h | ⟨e, h⟩
  · by_cases hb : b.1 < a.1
    · exact Or.inr (Or.inl hb)
    · exact Or.inl (Or.inl (by omega))
  · by_cases hb1 : b.1 < c.1
    · exact Or.inr (Or.inl (by omega))
    · by_cases hb2 : c.1 < b.1
      · exact Or.inl (Or.inl hb2)
      · have hbc : c.1 = b.1 := by omega
        by_cases hs : c.2 < b.2
        · exact Or.inl (Or.inr ⟨hbc, hs⟩)
        · exact Or.inr (Or.inr ⟨by omega, str_lt_of_le_of_lt (String.not_lt.mp hs) h⟩)

theorem LexLt.tricho {p q : Nat × String} (h1 : ¬ LexLt p q) (h2 : ¬ LexLt q p) : p = q := by
  have e : p.1 = q.1 := by
    refine Classical.byContradiction fun hne => ?_
    rcases Nat.lt_or_gt_of_ne hne with h | h
    · exact h1 (Or.inl h)
    · exact h2 (Or.inl h)
  have : p.2 = q.2 := by
    rcases str_cases p.2 q.2 with h | h | h
    · exact absurd (Or.inr ⟨e, h⟩) h1
    · exact h
    · exact absurd (Or.inr ⟨e.symm, h⟩) h2
  exact Prod.ext e this

def kOf (m : Merged) : Nat × String := (m.stmt.originTx, m.stmt.sid)

theorem newer_iff (a b : Merged) : newer a b = true ↔ LexLt (kOf b) (kOf a) := by
  simp only [newer, LexLt, kOf, Bool.or_eq_true, decide_eq_true_eq, Bool.and_eq_true, beq_iff_eq]
  constructor
  · rintro (h | ⟨h1, h2⟩)
    · exact Or.inl h
    · exact Or.inr ⟨h1.symm, h2⟩
  · rintro (h | ⟨h1, h2⟩)
    · exact Or.inl h
    · exact Or.inr ⟨h1.symm, h2⟩

theorem newer_trans {a b c : Merged} (h1 : newer a b = true) (h2 : newer b c = true) :
    newer a c = true := by
  rw [newer_iff] at *
  exact LexLt.trans h2 h1

theorem newer_irrefl (a : Merged) : ¬ newer a a = true := by
  rw [newer_iff]; exact LexLt.irrefl _

theorem newer_asymm {a b : Merged} (h : newer a b = true) : ¬ newer b a = true :=
  fun h' => newer_irrefl a (newer_trans h h')

theorem not_newer_trans {a b c : Merged} (h1 : ¬ newer a b = true) (h2 : ¬ newer b c = true) :
    ¬ newer a c = true := by
  intro h
  rw [newer_iff] at h h1 h2
  rcases LexLt.cotrans (kOf b) h with h' | h'
  · exact h2 h'
  · exact h1 h'

theorem newest_step {acc y r acc' : Merged} {rest : List Merged}
    (hacc : acc' = acc ∨ acc' = y) (h1 : ¬ newer acc acc' = true) (h2 : ¬ newer y acc' = true)
    (hm : r ∈ acc' :: rest) (hmax : ∀ x ∈ acc' :: rest, ¬ newer x r = true) :
    r ∈ acc :: y :: rest ∧ ∀ x ∈ acc :: y :: rest, ¬ newer x r = true := by
  have hr' : ¬ newer acc' r = true := hmax acc' List.mem_cons_self
  refine ⟨?_, ?_⟩
  · rcases List.mem_cons.mp hm with rfl | hm
    · rcases hacc with rfl | rfl
      · exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ List.mem_cons_self
    · exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hm)
  · intro x hx
    rcases List.mem_cons.mp hx with rfl | hx
    · exact not_newer_trans h1 hr'
    · rcases List.mem_cons.mp hx with rfl | hx
      · exact not_newer_trans h2 hr'
      · exact hmax x (List.mem_cons_of_mem _ hx)

/-- A fold of `newest` returns a member that no member is newer than. -/
theorem foldl_newest (l : List Merged) :
    ∀ acc : Merged, (l.foldl (fun acc x => if newer x acc then x else acc) acc) ∈ acc :: l ∧
      ∀ x ∈ acc :: l, ¬ newer x (l.foldl (fun acc x => if newer x acc then x else acc) acc) = true := by
  induction l with
  | nil =>
    intro acc
    refine ⟨List.mem_cons_self, ?_⟩
    intro x hx
    simp only [List.mem_singleton] at hx
    subst hx
    exact newer_irrefl _
  | cons y rest ih =>
    intro acc
    simp only [List.foldl_cons]
    by_cases h : newer y acc = true
    · have hacc : (if newer y acc = true then y else acc) = y := by simp [h]
      simp only [h]
      obtain ⟨hm, hmax⟩ := ih y
      exact newest_step (Or.inr rfl) (newer_asymm h) (newer_irrefl y) hm hmax
    · have hacc : (if newer y acc = true then y else acc) = acc := by simp [h]
      simp only [h]
      obtain ⟨hm, hmax⟩ := ih acc
      exact newest_step (Or.inl rfl) (newer_irrefl acc) h hm hmax

theorem newest_spec {l : List Merged} {m : Merged} (h : newest l = some m) :
    m ∈ l ∧ ∀ x ∈ l, ¬ newer x m = true := by
  cases l with
  | nil => simp [newest] at h
  | cons a rest =>
    simp only [newest, Option.some.injEq] at h
    subst h
    exact foldl_newest rest a

theorem newest_isSome {l : List Merged} (h : l ≠ []) : ∃ m, newest l = some m := by
  cases l with
  | nil => exact absurd rfl h
  | cons a rest => exact ⟨_, rfl⟩

theorem newest_none {l : List Merged} (h : newest l = none) : l = [] := by
  cases l with
  | nil => rfl
  | cons a rest => simp [newest] at h

end Credenza.Sync
