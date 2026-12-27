/-
Arrivals (m2-mailbox): the sequence is the transaction number, exactly one entry per accepted
arrival, idempotent duplicates, late and unmatched replies, refusals outside the sequence.
-/
import CredenzaProofs.Mailbox.Basic

namespace Credenza.Mailbox
open Credenza.Authz

theorem findEntry_none_of {b : Box} {h : Hash} (hn : ∀ e ∈ b.entries, e.hash ≠ h) :
    findEntry b h = none := by
  unfold findEntry
  exact List.find?_eq_none.mpr fun e he => by simpa using hn e he

-- @tg: verifies:: [[openspec:mailbox#The mailbox sequence is the transaction number#Machine-checked sequence]]
theorem seq_is_tx {s : State} {b : Box} {tx n : Nat} {t : Time} {a : Arrival}
    (h : (apply s b (.arrive tx t a)).2 = .appended n) : n = tx := by
  simp only [apply, arrive, arrive.appendArrival, withRefusal] at h
  repeat' split at h
  all_goals simp_all

-- @tg: verifies:: [[openspec:mailbox#Duplicate arrivals are idempotent#Machine-checked idempotent arrival]]
theorem duplicate_existing {s : State} {b : Box} {e : Entry} {tx : Nat} {t : Time} {a : Arrival}
    (hw : Wf b) (he : e ∈ b.entries) (hh : e.hash = a.hash) :
    apply s b (.arrive tx t a) = (b, .existing e.seq) := by
  have hf := findEntry_of_nodup hw.nodup he
  rw [hh] at hf
  simp [apply, arrive, hf]

-- @tg: verifies:: [[openspec:mailbox#Refused arrivals get a receipt but no entry#Machine-checked refusals]]
theorem refused_no_entry {s : State} {b : Box} {tx : Nat} {t : Time} {a : Arrival} {st : Stage}
    {r : String} (hn : ∀ e ∈ b.entries, e.hash ≠ a.hash) (htx : tx > b.last) (ht : t ≥ b.lastAt)
    (ho : a.outcome = .refused st r) :
    (apply s b (.arrive tx t a)).1.entries = b.entries ∧
    (apply s b (.arrive tx t a)).1.refused = b.refused ++ [⟨a.hash, st, r, t⟩] := by
  have hf := findEntry_none_of hn
  have h1 : ¬ (tx ≤ b.last ∨ t < b.lastAt) := not_or.mpr ⟨Nat.not_le.mpr htx, Nat.not_lt.mpr ht⟩
  simp [apply, arrive, hf, h1, ho, withRefusal]

/-- The outcome routes to an entry (it is not a refusal). -/
def Accepted (a : Arrival) : Prop := ∀ st r, a.outcome ≠ .refused st r

theorem arrive_accepted {b : Box} {tx : Nat} {t : Time} {a : Arrival} (ha : Accepted a)
    (hf : findEntry b a.hash = none) (h1 : ¬ (tx ≤ b.last ∨ t < b.lastAt)) :
    arrive b tx t a =
      match a.replyTo with
      | some h =>
        match findEntry b h with
        | none => withRefusal b tx t a.hash .admission "reply-unknown-request"
        | some r =>
          if deadlinePassed r t then withRefusal b tx t a.hash .admission "reply-after-timeout"
          else arrive.appendArrival b tx t a
      | none => arrive.appendArrival b tx t a := by
  unfold arrive
  rw [hf]
  simp only [h1, ite_false]
  cases ho : a.outcome with
  | refused st r => exact absurd ho (ha st r)
  | _ => rfl

-- @tg: verifies:: [[openspec:mailbox#Late and unmatched replies are refused#Machine-checked late replies]]
theorem late_reply_refused {s : State} {b : Box} {tx : Nat} {t : Time} {a : Arrival} {h : Hash}
    {r : Entry} {d : Time} (hw : Wf b) (hn : ∀ e ∈ b.entries, e.hash ≠ a.hash) (htx : tx > b.last)
    (ht : t ≥ b.lastAt) (ha : Accepted a) (hr : a.replyTo = some h) (hm : r ∈ b.entries)
    (hrh : r.hash = h) (hd : r.deadline = some d) (hdt : d ≤ t) :
    (apply s b (.arrive tx t a)).2 = .refused .admission "reply-after-timeout" := by
  have h1 : ¬ (tx ≤ b.last ∨ t < b.lastAt) := not_or.mpr ⟨Nat.not_le.mpr htx, Nat.not_lt.mpr ht⟩
  have hfr := findEntry_of_nodup hw.nodup hm
  rw [hrh] at hfr
  have hp : deadlinePassed r t = true := by simp [deadlinePassed, hd, hdt]
  simp only [apply]
  rw [arrive_accepted ha (findEntry_none_of hn) h1, hr]
  simp [hfr, hp, withRefusal]

-- @tg: verifies:: [[openspec:mailbox#Late and unmatched replies are refused#Machine-checked late replies]]
theorem reply_unknown_refused {s : State} {b : Box} {tx : Nat} {t : Time} {a : Arrival} {h : Hash}
    (hn : ∀ e ∈ b.entries, e.hash ≠ a.hash) (htx : tx > b.last) (ht : t ≥ b.lastAt)
    (ha : Accepted a) (hr : a.replyTo = some h) (hu : ∀ e ∈ b.entries, e.hash ≠ h) :
    (apply s b (.arrive tx t a)).2 = .refused .admission "reply-unknown-request" := by
  have h1 : ¬ (tx ≤ b.last ∨ t < b.lastAt) := not_or.mpr ⟨Nat.not_le.mpr htx, Nat.not_lt.mpr ht⟩
  simp only [apply]
  rw [arrive_accepted ha (findEntry_none_of hn) h1, hr]
  simp [findEntry_none_of hu, withRefusal]

theorem count_hash_one {l : List Entry} {e : Entry} (hn : (l.map (·.hash)).Nodup) (he : e ∈ l) :
    (l.filter fun x => x.hash = e.hash).length = 1 := by
  induction l with
  | nil => simp at he
  | cons x xs ih =>
    simp only [List.map_cons, List.nodup_cons, List.mem_map] at hn
    simp only [List.mem_cons] at he
    rcases he with rfl | he
    · have : (xs.filter fun y => y.hash = e.hash).length = 0 := by
        simp only [List.length_eq_zero_iff, List.filter_eq_nil_iff, decide_eq_true_eq]
        intro y hy hyh; exact hn.1 ⟨y, hy, hyh⟩
      simp [this]
    · have hx : x.hash ≠ e.hash := fun hxe => hn.1 ⟨e, he, hxe.symm⟩
      simp [List.filter_cons, hx, ih hn.2 he]

-- @tg: verifies:: [[openspec:mailbox#Every accepted arrival has exactly one entry#Machine-checked no loss]]
theorem arrive_exactly_once {s : State} {b : Box} {tx : Nat} {t : Time} {a : Arrival} (hw : Wf b)
    (htx : tx > b.last) (ht : t ≥ b.lastAt) (ha : Accepted a)
    (h2 : (apply s b (.arrive tx t a)).2 ≠ .refused .admission "reply-after-timeout")
    (h3 : (apply s b (.arrive tx t a)).2 ≠ .refused .admission "reply-unknown-request") :
    ((apply s b (.arrive tx t a)).1.entries.filter (·.hash = a.hash)).length = 1 := by
  cases hf : findEntry b a.hash with
  | some e =>
    obtain ⟨he, hh⟩ := findEntry_some hf
    simp only [apply, arrive, hf]
    rw [← hh]; exact count_hash_one hw.nodup he
  | none =>
    have hn := findEntry_none hf
    have h1 : ¬ (tx ≤ b.last ∨ t < b.lastAt) := not_or.mpr ⟨Nat.not_le.mpr htx, Nat.not_lt.mpr ht⟩
    have happ : ((arrive.appendArrival b tx t a).1.entries.filter (·.hash = a.hash)).length = 1 := by
      have : (b.entries.filter fun x => x.hash = a.hash) = [] := by
        simp only [List.filter_eq_nil_iff, decide_eq_true_eq]
        exact fun x hx => hn x hx
      simp [arrive.appendArrival, List.filter_append, this]
    simp only [apply] at h2 h3 ⊢
    rw [arrive_accepted ha hf h1] at h2 h3 ⊢
    cases hr : a.replyTo with
    | none => simpa using happ
    | some h =>
      rw [hr] at h2 h3
      dsimp only at h2 h3 ⊢
      cases hfr : findEntry b h with
      | none => rw [hfr] at h3; simp [withRefusal] at h3
      | some r =>
        rw [hfr] at h2
        dsimp only at h2 ⊢
        by_cases hp : deadlinePassed r t = true
        · simp [hp, withRefusal] at h2
        · simpa [hp] using happ

end Credenza.Mailbox
