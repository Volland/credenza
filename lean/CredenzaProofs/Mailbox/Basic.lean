/-
Lemmas about the mailbox helpers (`findEntry`, `mayPull`, the invariant `Wf`), used by the
requirement theorems in `CredenzaProofs.Mailbox.*` (m2-mailbox).
-/
import CredenzaProofs.Authz.View
import Credenza.Mailbox

namespace Credenza.Mailbox
open Credenza.Authz

theorem findEntry_some {b : Box} {h : Hash} {e : Entry} (hf : findEntry b h = some e) :
    e ∈ b.entries ∧ e.hash = h := by
  unfold findEntry at hf
  exact ⟨List.mem_of_find?_eq_some hf, by simpa using List.find?_some hf⟩

theorem findEntry_none {b : Box} {h : Hash} (hf : findEntry b h = none) :
    ∀ e ∈ b.entries, e.hash ≠ h := by
  unfold findEntry at hf
  intro e he heq
  have := List.find?_eq_none.mp hf e he
  simp [heq] at this

theorem nodup_map_inj {α β : Type} {f : α → β} :
    ∀ {l : List α}, (l.map f).Nodup → ∀ {a b : α}, a ∈ l → b ∈ l → f a = f b → a = b
  | [], _, _, _, ha, _, _ => by simp at ha
  | x :: xs, hn, a, b, ha, hb, hf => by
    simp only [List.map_cons, List.nodup_cons, List.mem_map] at hn
    simp only [List.mem_cons] at ha hb
    rcases ha with rfl | ha <;> rcases hb with rfl | hb
    · rfl
    · exact absurd ⟨b, hb, hf.symm⟩ hn.1
    · exact absurd ⟨a, ha, hf⟩ hn.1
    · exact nodup_map_inj hn.2 ha hb hf

/-- In a list whose keys strictly increase, two members with the same key are equal. -/
theorem pairwise_lt_inj {α : Type} {k : α → Nat} {R : α → α → Prop} :
    ∀ {l : List α}, l.Pairwise (fun a b => k a < k b ∧ R a b) → ∀ {a b : α}, a ∈ l → b ∈ l →
      k a = k b → a = b
  | [], _, _, _, ha, _, _ => by simp at ha
  | x :: xs, hp, a, b, ha, hb, hk => by
    rw [List.pairwise_cons] at hp
    simp only [List.mem_cons] at ha hb
    rcases ha with rfl | ha <;> rcases hb with rfl | hb
    · rfl
    · have := (hp.1 b hb).1; omega
    · have := (hp.1 a ha).1; omega
    · exact pairwise_lt_inj hp.2 ha hb hk

/-- With unique hashes, the entry found for `h` is the one with that hash. -/
theorem findEntry_of_nodup {b : Box} {e : Entry} (hn : (b.entries.map (·.hash)).Nodup)
    (he : e ∈ b.entries) : findEntry b e.hash = some e := by
  cases hf : findEntry b e.hash with
  | none => exact absurd rfl (findEntry_none hf e he)
  | some e' =>
    obtain ⟨he', hh⟩ := findEntry_some hf
    have : e' = e := nodup_map_inj hn he' he hh
    rw [this]

theorem Wf.nodup {b : Box} (h : Wf b) : (b.entries.map (·.hash)).Nodup := h.2.2.1

/-- Distinct entries of a well-formed box have distinct sequence numbers. -/
theorem Wf.seq_inj {b : Box} (h : Wf b) {e₁ e₂ : Entry} (h₁ : e₁ ∈ b.entries)
    (h₂ : e₂ ∈ b.entries) (hs : e₁.seq = e₂.seq) : e₁ = e₂ :=
  pairwise_lt_inj (k := Entry.seq) h.1 h₁ h₂ hs

theorem mayPull_owner {s : State} {b : Box} {g : Option Grant} {e : Entry} {t : Time} :
    mayPull s b b.owner g e t = true := by
  simp [mayPull]

end Credenza.Mailbox
