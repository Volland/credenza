/-
Acks and leases (m2-mailbox): ack keeps the receipt and applies retention, `upTo` acks exactly what
the acker may ack, leases are exclusive, bounded, historyless, and end at expiry or revocation.
-/
import CredenzaProofs.Mailbox.Basic

namespace Credenza.Mailbox
open Credenza.Authz

@[simp] theorem ackEntry_hash (e : Entry) : (ackEntry e).hash = e.hash := rfl
@[simp] theorem ackEntry_seq (e : Entry) : (ackEntry e).seq = e.seq := rfl
@[simp] theorem ackEntry_acked (e : Entry) : (ackEntry e).acked = true := rfl
@[simp] theorem ackEntry_retention (e : Entry) : (ackEntry e).retention = e.retention := rfl
@[simp] theorem ackEntry_isOpaque (e : Entry) : (ackEntry e).isOpaque = e.isOpaque := rfl

/-! ## The shapes of `ack` and `claim` -/

/-- An ack of one entry either leaves the box alone and replies something other than `acked 1`,
or acks that entry, which was not acked yet, and replies `acked 1`. -/
theorem ack_one_shape {s : State} {b : Box} {who : Vid} {g : Option Grant} {h : Hash} {t : Time} :
    ((ack s b who g (.one h) t).1 = b ∧ (ack s b who g (.one h) t).2 ≠ .acked 1) ∨
      ((ack s b who g (.one h) t) = (ackOneBox b h, .acked 1) ∧
        ∃ e, findEntry b h = some e ∧ e.acked = false) := by
  simp only [ack]
  cases hf : findEntry b h with
  | none => exact Or.inl ⟨rfl, by simp⟩
  | some e =>
    dsimp only
    cases h1 : mayAck s b who g e t
    · exact Or.inl (by simp)
    · cases h2 : (who != b.owner && leasedByOther s b who h t)
      · cases h3 : e.acked
        · exact Or.inr ⟨by simp, e, rfl, h3⟩
        · exact Or.inl (by simp)
      · exact Or.inl (by simp)

theorem ack_one_acked1 {s : State} {b : Box} {who : Vid} {g : Option Grant} {h : Hash} {t : Time}
    (hr : (ack s b who g (.one h) t).2 = .acked 1) : (ack s b who g (.one h) t).1 = ackOneBox b h := by
  rcases ack_one_shape (s := s) (b := b) (who := who) (g := g) (h := h) (t := t) with ⟨_, hne⟩ | ⟨he, _⟩
  · exact absurd hr hne
  · rw [he]

/-- An ack of an entry that is already acked leaves the box alone. -/
theorem ack_one_of_acked {s : State} {b : Box} {who : Vid} {g : Option Grant} {h : Hash} {t : Time}
    {e : Entry} (hf : findEntry b h = some e) (ha : e.acked = true) :
    (ack s b who g (.one h) t).1 = b := by
  rcases ack_one_shape (s := s) (b := b) (who := who) (g := g) (h := h) (t := t) with
    ⟨hb, _⟩ | ⟨_, e', hf', ha'⟩
  · exact hb
  · rw [hf] at hf'
    cases hf'
    simp [ha] at ha'

theorem find?_ackOne {l : List Entry} {h : Hash} :
    (l.map fun e => if e.hash == h then ackEntry e else e).find? (fun e => e.hash == h) =
      (l.find? fun e => e.hash == h).map ackEntry := by
  induction l with
  | nil => rfl
  | cons x xs ih =>
    rw [List.map_cons, List.find?_cons, List.find?_cons]
    cases hx : x.hash == h
    · simp only [hx, Bool.false_eq_true, ↓reduceIte]
      exact ih
    · simp only [hx, ↓reduceIte, ackEntry_hash, Option.map_some]

theorem findEntry_ackOneBox {b : Box} {h : Hash} :
    findEntry (ackOneBox b h) h = (findEntry b h).map ackEntry :=
  find?_ackOne

/-- What a `leased` reply says about the claim. -/
theorem claim_leased {s : State} {b : Box} {w : Vid} {g : Option Grant} {h : Hash} {d t x : Time}
    (hr : (claim s b w g h d t).2 = .leased x) :
    (∃ e, findEntry b h = some e ∧ mayAck s b w g e t = true) ∧ min d b.maxLease ≠ 0 ∧
      leasedByOther s b w h t = false ∧ x = t + min d b.maxLease := by
  unfold claim at hr
  cases hf : findEntry b h with
  | none => rw [hf] at hr; simp at hr
  | some e =>
    rw [hf] at hr
    dsimp only at hr
    cases h1 : mayAck s b w g e t
    · simp [h1] at hr
    · by_cases h2 : min d b.maxLease = 0
      · simp [h1, h2] at hr
      · cases h3 : leasedByOther s b w h t
        · simp only [h1, h2, h3, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
            Reply.leased.injEq] at hr
          exact ⟨⟨e, rfl, h1⟩, h2, rfl, hr.symm⟩
        · simp [h1, h2, h3] at hr

/-! ## Ack -/

-- @tg: verifies:: [[openspec:mailbox#Ack keeps the receipt and applies retention#Machine-checked ack]]
theorem ack_requires_permission {s : State} {b : Box} {who : Vid} {g : Option Grant} {e : Entry}
    {h : Hash} {t : Time} (hw : Wf b) (he : e ∈ b.entries) (hh : e.hash = h)
    (hm : mayAck s b who g e t = false) :
    apply s b (.ack who g (.one h) t) = (b, .error "ack-not-permitted") := by
  have hf := findEntry_of_nodup hw.nodup he
  rw [hh] at hf
  simp [apply, ack, hf, hm]

-- @tg: verifies:: [[openspec:mailbox#Ack keeps the receipt and applies retention#Machine-checked ack]]
theorem ack_until_ack_releases_blob {s : State} {b : Box} {who : Vid} {g : Option Grant} {h : Hash}
    {t : Time} {e : Entry} (hr : (apply s b (.ack who g (.one h) t)).2 = .acked 1)
    (he : e ∈ (apply s b (.ack who g (.one h) t)).1.entries) (hh : e.hash = h)
    (hret : e.retention = .untilAck ∨ e.isOpaque = true) : e.acked = true ∧ e.blob = false := by
  simp only [apply] at hr he
  rw [ack_one_acked1 hr] at he
  obtain ⟨x, _, rfl⟩ := List.mem_map.mp he
  cases hx : x.hash == h
  · simp only [hx, Bool.false_eq_true, ↓reduceIte] at hh
    simp [hh] at hx
  · simp only [hx, ↓reduceIte, ackEntry_retention, ackEntry_isOpaque] at hret ⊢
    refine ⟨rfl, ?_⟩
    rcases hret with hu | ho
    · simp [ackEntry, hu]
    · simp [ackEntry, ho]

theorem ackUpToPick_ackUpToBox {s : State} {b : Box} {who : Vid} {g : Option Grant} {n : Nat}
    {t : Time} {p : Entry → Bool} :
    ackUpToPick s (ackUpToBox p b) who g n t = ackUpToPick s b who g n t := rfl

theorem ackUpToPick_ackEntry {s : State} {b : Box} {who : Vid} {g : Option Grant} {n : Nat}
    {t : Time} (e : Entry) : ackUpToPick s b who g n t (ackEntry e) = false := by
  simp [ackUpToPick]

-- @tg: verifies:: [[openspec:mailbox#Ack keeps the receipt and applies retention#Machine-checked ack]]
theorem ack_idempotent {s : State} {b : Box} {who : Vid} {g : Option Grant} {x : AckTarget}
    {t : Time} :
    (apply s (apply s b (.ack who g x t)).1 (.ack who g x t)).1 = (apply s b (.ack who g x t)).1 := by
  simp only [apply]
  cases x with
  | one h =>
    rcases ack_one_shape (s := s) (b := b) (who := who) (g := g) (h := h) (t := t) with
      ⟨hb, _⟩ | ⟨he, e, hf, _⟩
    · rw [hb, hb]
    · rw [he]
      exact ack_one_of_acked (e := ackEntry e) (by rw [findEntry_ackOneBox, hf]; rfl) rfl
  | upTo n =>
    show ackUpToBox (ackUpToPick s (ackUpToBox (ackUpToPick s b who g n t) b) who g n t)
        (ackUpToBox (ackUpToPick s b who g n t) b) = ackUpToBox (ackUpToPick s b who g n t) b
    rw [ackUpToPick_ackUpToBox]
    simp only [ackUpToBox, List.map_map]
    congr 1
    apply List.map_congr_left
    intro e _
    cases hp : ackUpToPick s b who g n t e
    · simp [hp]
    · simp [hp, ackUpToPick_ackEntry]

-- @tg: verifies:: [[openspec:mailbox#Ack up to a cursor covers only what the acker may ack#Machine-checked bounded ack]]
theorem ack_upto_exact {s : State} {b : Box} {who : Vid} {g : Option Grant} {n : Nat} {t : Time}
    {e e' : Entry} (hw : Wf b) (he : e ∈ b.entries)
    (he' : e' ∈ (apply s b (.ack who g (.upTo n) t)).1.entries) (hs : e'.seq = e.seq) :
    (e'.acked ≠ e.acked ↔ (e.seq ≤ n ∧ mayAck s b who g e t = true ∧
      leasedByOther s b who e.hash t = false ∧ e.acked = false)) := by
  change e' ∈ (ackUpToBox (ackUpToPick s b who g n t) b).entries at he'
  obtain ⟨x, hx, rfl⟩ := List.mem_map.mp he'
  have hxs : x.seq = e.seq := by
    cases hp : ackUpToPick s b who g n t x <;> simpa [hp] using hs
  have hxe : x = e := hw.seq_inj hx he hxs
  subst hxe
  cases hp : ackUpToPick s b who g n t x
  · simp only [hp, Bool.false_eq_true, ↓reduceIte, ne_eq, not_true_eq_false, false_iff]
    intro ⟨h1, h2, h3, h4⟩
    simp [ackUpToPick, h1, h2, h3, h4] at hp
  · simp only [ackUpToPick, Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true'] at hp
    obtain ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩ := hp
    simp [ackUpToPick, h1, h2, h3, h4]

/-! ## Leases -/

-- @tg: verifies:: [[openspec:mailbox#Leases are exclusive and expire at node time#Machine-checked leases]]
theorem claim_exclusive {s : State} {b : Box} {w : Vid} {g : Option Grant} {h : Hash} {d t x : Time}
    (hr : (apply s b (.claim w g h d t)).2 = .leased x) :
    ∀ l ∈ b.leases, l.hash = h → leaseLive s l t = true → l.holder = w := by
  intro l hl hh hlive
  obtain ⟨_, _, hfree, _⟩ := claim_leased hr
  have := List.any_eq_false.mp hfree l hl
  by_cases hw : l.holder = w
  · exact hw
  · exact absurd (by simp [hh, hlive, hw]) this

-- @tg: verifies:: [[openspec:mailbox#Leases are exclusive and expire at node time#Machine-checked leases]]
theorem claim_after_expiry {s : State} {b : Box} {w : Vid} {g : Option Grant} {h : Hash} {d t : Time}
    {e : Entry} (hw : Wf b) (he : e ∈ b.entries) (hh : e.hash = h) (hm : mayAck s b w g e t = true)
    (hd : 0 < min d b.maxLease)
    (hl : ∀ l ∈ b.leases, l.hash = h → leaseLive s l t = false ∨ l.holder = w) :
    (apply s b (.claim w g h d t)).2 = .leased (t + min d b.maxLease) := by
  have hf := findEntry_of_nodup hw.nodup he
  rw [hh] at hf
  have hfree : leasedByOther s b w h t = false := by
    unfold leasedByOther
    apply List.any_eq_false.mpr
    intro l hm' hp
    simp only [Bool.and_eq_true, beq_iff_eq, bne_iff_ne, ne_eq] at hp
    obtain ⟨⟨hlh, hlive⟩, hne⟩ := hp
    rcases hl l hm' hlh with h' | h'
    · simp [hlive] at h'
    · exact hne h'
  have hd' : min d b.maxLease ≠ 0 := Nat.pos_iff_ne_zero.mp hd
  simp [apply, claim, hf, hm, hd', hfree]

-- @tg: verifies:: [[openspec:mailbox#Leases are exclusive and expire at node time#Machine-checked leases]]
theorem lease_bounded {s : State} {b : Box} {w : Vid} {g : Option Grant} {h : Hash} {d t x : Time}
    (hr : (apply s b (.claim w g h d t)).2 = .leased x) : x ≤ t + b.maxLease := by
  obtain ⟨_, _, _, rfl⟩ := claim_leased hr
  exact Nat.add_le_add_left (Nat.min_le_right _ _) t

-- @tg: verifies:: [[openspec:mailbox#Leases are exclusive and expire at node time#Machine-checked leases]]
theorem lease_no_history {s : State} {b : Box} {op : Op} {w : Vid} {g : Option Grant} {h : Hash}
    {d t : Time} (hop : op = .claim w g h d t ∨ op = .release w h t) :
    (apply s b op).1.entries = b.entries ∧ (apply s b op).1.refused = b.refused := by
  rcases hop with rfl | rfl
  · simp only [apply, claim]
    cases findEntry b h with
    | none => exact ⟨rfl, rfl⟩
    | some e =>
      dsimp only
      split
      · exact ⟨rfl, rfl⟩
      · split
        · exact ⟨rfl, rfl⟩
        · split
          · exact ⟨rfl, rfl⟩
          · exact ⟨rfl, rfl⟩
  · exact ⟨rfl, rfl⟩

-- @tg: verifies:: [[openspec:mailbox#Leases end when their grant is revoked#Machine-checked revocation releases leases]]
theorem revoked_lease_not_live {s : State} {l : Lease} {gid : Hash} {t : Time}
    (hg : l.grant = some gid) (hrev : chainRevoked s gid t = true) : leaseLive s l t = false := by
  simp [leaseLive, hg, hrev]

-- @tg: verifies:: [[openspec:mailbox#Leases end when their grant is revoked#Machine-checked revocation releases leases]]
theorem claim_after_revocation {s : State} {b : Box} {w : Vid} {g : Option Grant} {h : Hash}
    {d t : Time} {e : Entry} (hw : Wf b) (he : e ∈ b.entries) (hh : e.hash = h)
    (hm : mayAck s b w g e t = true) (hd : 0 < min d b.maxLease)
    (hl : ∀ l ∈ b.leases, l.hash = h → l.holder ≠ w →
      l.expires ≤ t ∨ ∃ gid, l.grant = some gid ∧ chainRevoked s gid t = true) :
    (apply s b (.claim w g h d t)).2 = .leased (t + min d b.maxLease) := by
  refine claim_after_expiry hw he hh hm hd fun l hm' hlh => ?_
  by_cases hw' : l.holder = w
  · exact Or.inr hw'
  · left
    rcases hl l hm' hlh hw' with hexp | ⟨gid, hg, hrev⟩
    · simp [leaseLive, Nat.not_lt.mpr hexp]
    · exact revoked_lease_not_live hg hrev

end Credenza.Mailbox
