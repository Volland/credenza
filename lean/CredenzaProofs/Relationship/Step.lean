/-
Requirement theorems of the `relationships` capability (m2-relay-relationships design
"Capability model").
-/
import CredenzaProofs.Relationship.Basic
import CredenzaProofs.Authz.Envelope

namespace Credenza.Relationship
open Credenza.Authz

/-! ## `step` unfolded -/

/-- The book a move leaves. -/
def Move.book : Move → Book → Book
  | .write b', _ => b'
  | .ignore _, b => b

@[simp] theorem Move.book_write {b b' : Book} : (Move.write b').book b = b' := rfl
@[simp] theorem Move.book_ignore {b : Book} {r : String} : (Move.ignore r).book b = b := rfl
@[simp] theorem Move.book_ite {c : Prop} [Decidable c] {x y : Move} {b : Book} :
    (if c then x else y).book b = if c then x.book b else y.book b := by
  split <;> rfl

theorem step_fst {b : Book} {h : Actor} {t : Time} {e : Event} :
    (step b h t e).1 =
      if peerOf e = b.owner ∨ authOf e = some false then b else (apply b h t e).book b := by
  unfold step
  by_cases h1 : peerOf e = b.owner
  · simp [h1]
  · by_cases h2 : authOf e = some false
    · simp [h1, h2]
    · simp only [h1, h2, ite_false, false_or]
      split <;> rename_i heq <;> simp [heq]

/-- The events whose writes `put` the event's peer. -/
def Event.isPut : Event → Bool
  | .recvCancel _ _ | .cancel _ | .block _ | .unblock _ => false
  | _ => true

/-- What a `put` write guarantees: a table row from a non-accepted state, a cause for entering
`accepted`, and an outer VID only under an accepted, non-nested outer peer. -/
structure PutOk (b : Book) (h : Actor) (e : Event) (en : Entry) : Prop where
  allowed : Allowed (stateOf b (peerOf e)) en.state e
  notAccepted : stateOf b (peerOf e) ≠ .accepted
  cause : en.state = .accepted → AcceptCause b h e (peerOf e)
  outer : en.outer = none ∨
    ∃ o, en.outer = some o ∧ stateOf b o = .accepted ∧ (entryOf b o).outer = none
  changed : en.state ≠ stateOf b (peerOf e)
  kind : e.isPut = true

/-- Every write of `apply`, for an event that passed the self and authentication checks. -/
theorem apply_cases {b b' : Book} {h : Actor} {t : Time} {e : Event}
    (hp : peerOf e ≠ b.owner) (ha : authOf e ≠ some false) (hw : apply b h t e = .write b') :
    (∃ en, b' = put b (peerOf e) en ∧ PutOk b h e en) ∨
    (((∃ a, e = .recvCancel (peerOf e) a) ∨ e = .cancel (peerOf e)) ∧
      b' = cancelAll b (peerOf e) t) ∨
    (e = .block (peerOf e) ∧ ∃ l, b' = (cancelAll b (peerOf e) t).withBlocked l ∧
      ∀ w, w ∈ l ↔ w = peerOf e ∨ w ∈ b.blocked) ∨
    (e = .unblock (peerOf e) ∧ ∃ l, b' = b.withBlocked l ∧ peerOf e ∉ l ∧
      ∀ w ∈ l, w ∈ b.blocked) := by
  cases e with
  | request p =>
    simp only [peerOf] at hp ⊢
    simp only [apply] at hw
    by_cases hb : p ∈ b.blocked
    · simp [hb] at hw
    · simp only [hb, ite_false] at hw
      left
      have hok : stateOf b p ∈ [.none, .cancelled, .declined] →
          PutOk b h (.request p) (entry .requested t) := fun hsn =>
        ⟨by simp only [Allowed, entry, peerOf]; exact ⟨hsn, trivial⟩,
         by simp only [peerOf]; intro ha; rw [ha] at hsn; simp at hsn,
         by simp [entry], by simp [entry],
         by simp only [entry, peerOf]; intro ha; rw [← ha] at hsn; simp at hsn, rfl⟩
      cases hs : stateOf b p <;> simp only [hs] at hw <;> try simp at hw
      · cases hw; exact ⟨_, rfl, hok (by simp [hs])⟩
      · split at hw
        · cases hw; exact ⟨_, rfl, hok (by simp [hs])⟩
        · simp at hw
      · cases hw; exact ⟨_, rfl, hok (by simp [hs])⟩
  | recvRequest p a vp o =>
    have haT : a = true := by cases a <;> simp_all [authOf]
    subst haT
    simp only [peerOf] at hp ⊢
    left
    cases o with
    | none =>
      simp only [apply] at hw
      by_cases hb : p ∈ b.blocked
      · simp [hb] at hw
      · simp only [hb, ite_false] at hw
        have hfresh : ∀ s, s = stateOf b p → s ≠ .accepted → s ≠ .requested → s ≠ .pending →
            fresh b h t p vp = .write b' →
            ∃ en, b' = put b p en ∧ PutOk b h (.recvRequest p true vp none) en := by
          intro s hs h1 h2 h3 hf
          unfold fresh at hf
          refine ⟨entry (if ModeAdmits b h vp then .accepted else .pending) t, ?_, ?_⟩
          · split at hf
            · simp at hf
            · simp at hf
            · injection hf with hf; exact hf.symm
          · have hsn : stateOf b p ∈ [.none, .cancelled, .declined] := by
              cases hq : stateOf b p <;> simp_all
            refine ⟨?_, by simp only [peerOf]; rw [← hs]; exact h1, ?_, by simp [entry], ?_, rfl⟩
            · simp only [peerOf, Allowed, entry]
              refine ⟨trivial, Or.inl ⟨hsn, ?_⟩⟩
              split <;> simp
            · intro hacc
              refine ⟨hp, hb, rfl, rfl, Or.inr ?_⟩
              simp only [entry] at hacc
              split at hacc
              · assumption
              · simp at hacc
            · simp only [peerOf, entry]
              split <;> (intro heq; rw [← heq] at hsn; simp at hsn)
        cases hs : stateOf b p <;> simp only [hs] at hw
        · exact hfresh _ hs.symm (by simp) (by simp) (by simp) hw
        · cases hw
          exact ⟨_, rfl, ⟨by simp [Allowed, entry, hs, peerOf], by simp [hs, peerOf],
            fun _ => ⟨hp, hb, rfl, rfl, Or.inl hs⟩, by simp [entry], by simp [entry, hs, peerOf], rfl⟩⟩
        · simp at hw
        · simp at hw
        · split at hw
          · exact hfresh _ hs.symm (by simp) (by simp) (by simp) hw
          · simp at hw
        · exact hfresh _ hs.symm (by simp) (by simp) (by simp) hw
    | some o =>
      simp only [apply] at hw
      by_cases hb : p ∈ b.blocked
      · simp [hb] at hw
      · simp only [hb, ite_false] at hw
        have hput : (stateOf b p = .none ∨ stateOf b p = .cancelled) →
            (stateOf b o = .accepted ∧ (entryOf b o).outer = none) →
            ∃ en, put b p (entry .accepted t (some o)) = put b p en ∧
              PutOk b h (.recvRequest p true vp (some o)) en := by
          intro hs ho
          refine ⟨_, rfl, ⟨?_, ?_, fun _ => ⟨hp, hb, rfl, rfl, ho.1, ho.2⟩,
            Or.inr ⟨o, rfl, ho.1, ho.2⟩, ?_, rfl⟩⟩
          · rcases hs with hs | hs <;> simp [Allowed, entry, hs, peerOf]
          · rcases hs with hs | hs <;> simp [hs, peerOf]
          · rcases hs with hs | hs <;> simp [entry, hs, peerOf]
        cases hs : stateOf b p <;> simp only [hs] at hw <;> try simp at hw
        all_goals
          split at hw
          · rename_i ho; cases hw; exact hput (by simp [hs]) ho
          · simp at hw
  | recvAccept p a =>
    have haT : a = true := by cases a <;> simp_all [authOf]
    subst haT
    simp only [peerOf] at hp ⊢
    simp only [apply] at hw
    by_cases hb : p ∈ b.blocked
    · simp [hb] at hw
    · simp only [hb, ite_false] at hw
      left
      cases hs : stateOf b p <;> simp only [hs] at hw <;> try simp at hw
      cases hw
      exact ⟨_, rfl, ⟨by simp [Allowed, entry, hs, peerOf], by simp [hs, peerOf],
        fun _ => ⟨hp, hb, rfl, rfl, hs⟩, by simp [entry], by simp [entry, hs, peerOf], rfl⟩⟩
  | approve p a =>
    simp only [peerOf] at hp ⊢
    simp only [apply] at hw
    by_cases hb : p ∈ b.blocked
    · simp [hb] at hw
    · by_cases hs : stateOf b p = .pending
      · by_cases hc : a = .owner ∨ (b.nodeMayAccept = true ∧ b.mode ≠ .ownerApproved)
        · simp only [hb, hs, hc, ite_false, ite_true, ne_eq, not_true_eq_false] at hw
          cases hw
          left
          exact ⟨_, rfl, ⟨by simp [Allowed, entry, hs, peerOf], by simp [hs, peerOf],
            fun _ => ⟨hp, hb, rfl, hs, hc⟩, by simp [entry], by simp [entry, hs, peerOf], rfl⟩⟩
        · simp [hb, hs, hc] at hw
      · simp [hb, hs] at hw
  | decline p =>
    simp only [peerOf] at hp ⊢
    simp only [apply] at hw
    by_cases hs : stateOf b p = .pending
    · simp only [hs, ite_true] at hw
      cases hw
      left
      exact ⟨_, rfl, ⟨by simp [Allowed, entry, hs, peerOf], by simp [hs, peerOf],
        by simp [entry], by simp [entry], by simp [entry, hs, peerOf], rfl⟩⟩
    · simp [hs] at hw
  | recvCancel p a =>
    simp only [peerOf] at hp
    simp only [apply] at hw
    split at hw
    · simp at hw
    · cases hw; exact Or.inr (Or.inl ⟨Or.inl ⟨a, rfl⟩, rfl⟩)
  | cancel p =>
    simp only [peerOf] at hp
    simp only [apply] at hw
    split at hw
    · simp at hw
    · cases hw; exact Or.inr (Or.inl ⟨Or.inr rfl, rfl⟩)
  | block p =>
    simp only [peerOf] at hp
    simp only [apply] at hw
    cases hw
    refine Or.inr (Or.inr (Or.inl ⟨rfl, _, rfl, ?_⟩))
    intro w
    simp only [cancelAll_blocked, peerOf]
    by_cases hp' : p ∈ b.blocked
    · simp only [hp', ite_true]
      constructor
      · exact Or.inr
      · rintro (rfl | hw)
        · exact hp'
        · exact hw
    · simp [hp', or_comm]
  | unblock p =>
    simp only [peerOf] at hp
    simp only [apply] at hw
    cases hw
    refine Or.inr (Or.inr (Or.inr ⟨rfl, _, rfl, by simp [peerOf], ?_⟩))
    intro w hw; simp at hw; exact hw.1
/-- A step leaves the book unchanged, or writes the book `apply` returns. -/
theorem step_cases {b : Book} {h : Actor} {t : Time} {e : Event} :
    (step b h t e).1 = b ∨
    (peerOf e ≠ b.owner ∧ authOf e ≠ some false ∧ apply b h t e = .write (step b h t e).1) := by
  rw [step_fst]
  by_cases h1 : peerOf e = b.owner ∨ authOf e = some false
  · simp [h1]
  · simp only [h1, ite_false]
    simp only [not_or] at h1
    cases hm : apply b h t e with
    | write b' => exact Or.inr ⟨h1.1, h1.2, rfl⟩
    | ignore r => exact Or.inl rfl

theorem apply_cancel {b : Book} {h : Actor} {t : Time} {p : Vid} :
    apply b h t (.cancel p) =
      if cancelAll b p t = b then .ignore "relationship-duplicate" else .write (cancelAll b p t) :=
  rfl

theorem apply_recvCancel {b : Book} {h : Actor} {t : Time} {p : Vid} {a : Bool} :
    apply b h t (.recvCancel p a) =
      if cancelAll b p t = b then .ignore "relationship-duplicate" else .write (cancelAll b p t) :=
  rfl

theorem apply_block {b : Book} {h : Actor} {t : Time} {p : Vid} :
    apply b h t (.block p) = .write ((cancelAll b p t).withBlocked
      (if p ∈ b.blocked then b.blocked else b.blocked ++ [p])) := rfl

theorem apply_unblock {b : Book} {h : Actor} {t : Time} {p : Vid} :
    apply b h t (.unblock p) =
      .write (b.withBlocked (b.blocked.filter fun w => !decide (w = p))) := rfl

end Credenza.Relationship
