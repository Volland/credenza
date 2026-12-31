/-
The sorted key list of `resolve` (m3-sync): `dedupKeys` is a set without repeats, `keyLe` is a total
order on keys, so equal key sets give equal `sortedKeys`.
-/
import CredenzaProofs.Sync.Order

namespace Credenza.Sync
open Credenza.Authz (Vid Hash Time State)

theorem mem_dedupKeys {l : List (Hash × String)} {k : Hash × String} :
    k ∈ dedupKeys l ↔ k ∈ l := by
  induction l generalizing k with
  | nil => simp [dedupKeys]
  | cons x xs ih =>
    unfold dedupKeys
    split
    · rename_i h
      have hx : x ∈ xs := (ih (k := x)).mp (List.contains_iff_mem.mp h)
      rw [ih, List.mem_cons]
      constructor
      · exact Or.inr
      · rintro (rfl | h)
        · exact hx
        · exact h
    · rw [List.mem_cons, List.mem_cons, ih]

theorem nodup_dedupKeys (l : List (Hash × String)) : (dedupKeys l).Nodup := by
  induction l with
  | nil => simp [dedupKeys]
  | cons x xs ih =>
    unfold dedupKeys
    split
    · exact ih
    · rename_i h
      exact List.nodup_cons.mpr ⟨fun hm => h (List.contains_iff_mem.mpr hm), ih⟩

def KLe (a b : Hash × String) : Prop := a.1 < b.1 ∨ (a.1 = b.1 ∧ a.2 ≤ b.2)

theorem keyLe_iff (a b : Hash × String) : keyLe a b = true ↔ KLe a b := by
  simp only [keyLe, KLe, Bool.or_eq_true, decide_eq_true_eq, Bool.and_eq_true, beq_iff_eq,
    Bool.not_eq_true', decide_eq_false_iff_not, String.not_lt]

theorem KLe.total (a b : Hash × String) : KLe a b ∨ KLe b a := by
  rcases str_cases a.1 b.1 with h | h | h
  · exact Or.inl (Or.inl h)
  · rcases String.le_total a.2 b.2 with h2 | h2
    · exact Or.inl (Or.inr ⟨h, h2⟩)
    · exact Or.inr (Or.inr ⟨h.symm, h2⟩)
  · exact Or.inr (Or.inl h)

theorem KLe.trans {a b c : Hash × String} (h1 : KLe a b) (h2 : KLe b c) : KLe a c := by
  rcases h1 with h1 | ⟨e1, h1⟩ <;> rcases h2 with h2 | ⟨e2, h2⟩
  · exact Or.inl (String.lt_trans h1 h2)
  · exact Or.inl (e2 ▸ h1)
  · exact Or.inl (e1 ▸ h2)
  · exact Or.inr ⟨e1.trans e2, String.le_trans h1 h2⟩

theorem KLe.antisymm {a b : Hash × String} (h1 : KLe a b) (h2 : KLe b a) : a = b := by
  rcases h1 with h1 | ⟨e1, h1⟩
  · rcases h2 with h2 | ⟨e2, _⟩
    · exact absurd h1 (String.lt_asymm h2)
    · exact absurd (e2 ▸ h1) (String.lt_irrefl _)
  · rcases h2 with h2 | ⟨_, h2⟩
    · exact absurd (e1 ▸ h2) (String.lt_irrefl _)
    · exact Prod.ext e1 (String.le_antisymm h1 h2)

theorem sortedKeys_ext {ms₁ ms₂ : List Merged} (h : ∀ gk, gk ∈ keysOf ms₁ ↔ gk ∈ keysOf ms₂) :
    sortedKeys ms₁ = sortedKeys ms₂ := by
  have hp : (keysOf ms₁).Perm (keysOf ms₂) :=
    (List.perm_ext_iff_of_nodup (nodup_dedupKeys _) (nodup_dedupKeys _)).mpr h
  have htr : ∀ a b c, keyLe a b = true → keyLe b c = true → keyLe a c = true := by
    intro a b c; simp only [keyLe_iff]; exact KLe.trans
  have hto : ∀ a b, (keyLe a b || keyLe b a) = true := by
    intro a b; simp only [Bool.or_eq_true, keyLe_iff]; exact KLe.total a b
  have s1 := List.pairwise_mergeSort htr hto (keysOf ms₁)
  have s2 := List.pairwise_mergeSort htr hto (keysOf ms₂)
  have hperm : (sortedKeys ms₁).Perm (sortedKeys ms₂) :=
    (List.mergeSort_perm _ _).trans (hp.trans (List.mergeSort_perm _ _).symm)
  refine List.Perm.eq_of_pairwise ?_ s1 s2 hperm
  intro a b _ _ hab hba
  simp only [keyLe_iff] at hab hba
  exact KLe.antisymm hab hba

end Credenza.Sync
