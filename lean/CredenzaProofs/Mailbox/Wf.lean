/-
The box invariant (m2-mailbox): every operation keeps `Wf` and never removes an entry; FIFO per
sender, one timeout per request and opacity on the relay follow from it.
-/
import CredenzaProofs.Mailbox.Ack

namespace Credenza.Mailbox
open Credenza.Authz

/-! ## Entry maps that keep identity -/

/-- `f` changes only an entry's ack and blob state. -/
structure Keeps (f : Entry → Entry) : Prop where
  seq : ∀ e, (f e).seq = e.seq
  hash : ∀ e, (f e).hash = e.hash
  kind : ∀ e, (f e).kind = e.kind
  sender : ∀ e, (f e).sender = e.sender
  record : ∀ e, (f e).record = e.record
  custody : ∀ e, (f e).custody = e.custody
  isOpaque : ∀ e, (f e).isOpaque = e.isOpaque
  deadline : ∀ e, (f e).deadline = e.deadline

theorem Keeps.ite {f : Entry → Entry} (hf : Keeps f) (p : Entry → Bool) :
    Keeps fun e => if p e then f e else e := by
  constructor <;> intro e <;> cases p e <;>
    simp [hf.seq, hf.hash, hf.kind, hf.sender, hf.record, hf.custody, hf.isOpaque, hf.deadline]

theorem keeps_ackEntry : Keeps ackEntry :=
  ⟨fun _ => rfl, fun _ => rfl, fun _ => rfl, fun _ => rfl, fun _ => rfl, fun _ => rfl, fun _ => rfl,
    fun _ => rfl⟩

theorem keeps_unblob : Keeps fun e => { e with blob := false } :=
  ⟨fun _ => rfl, fun _ => rfl, fun _ => rfl, fun _ => rfl, fun _ => rfl, fun _ => rfl, fun _ => rfl,
    fun _ => rfl⟩

theorem keeps_expire (b : Box) (t : Time) :
    Keeps fun e => if blobExpired b t e then { e with blob := false } else e :=
  keeps_unblob.ite _

/-! ## `Wf` under the box updates the operations make -/

theorem Wf.map {b : Box} {f : Entry → Entry} (hw : Wf b) (hf : Keeps f) :
    Wf { b with entries := b.entries.map f } := by
  unfold Wf at hw ⊢
  obtain ⟨hp, hb, hn, hk, hl, ho⟩ := hw
  dsimp only
  refine ⟨?_, ?_, ?_, ?_, hl, ?_⟩
  · exact List.pairwise_map.mpr (hp.imp fun h => by simpa [hf.seq, hf.record] using h)
  · intro e he
    obtain ⟨x, hx, rfl⟩ := List.mem_map.mp he
    simpa [hf.seq, hf.record] using hb x hx
  · simpa [List.map_map, Function.comp_def, hf.hash] using hn
  · intro h
    simpa [List.filter_map, Function.comp_def, hf.kind] using hk h
  · intro e he hr hc
    obtain ⟨x, hx, rfl⟩ := List.mem_map.mp he
    rw [hf.isOpaque]
    exact ho x hx hr (by rw [← hf.custody]; exact hc)

theorem Wf.push {b : Box} {e : Entry} {tx : Nat} {t : Time} (hw : Wf b) (htx : b.last < tx)
    (ht : b.lastAt ≤ t) (hs : e.seq = tx) (ha : e.record.addedAt = t)
    (hh : ∀ x ∈ b.entries, x.hash ≠ e.hash)
    (hk : ∀ h, e.kind = .timedOut h → ∀ x ∈ b.entries, x.kind ≠ .timedOut h)
    (ho : b.host = .relay → e.custody = .owner → e.isOpaque = true) :
    Wf { b with entries := b.entries ++ [e], last := tx, lastAt := t } := by
  unfold Wf at hw ⊢
  obtain ⟨hp, hb, hn, hc, hl, hr⟩ := hw
  dsimp only
  refine ⟨?_, ?_, ?_, ?_, hl, ?_⟩
  · refine List.pairwise_append.mpr ⟨hp, List.pairwise_singleton _ _, ?_⟩
    intro x hx y hy
    simp only [List.mem_singleton] at hy
    subst hy
    obtain ⟨h1, h2⟩ := hb x hx
    exact ⟨by omega, by rw [ha]; exact Nat.le_trans h2 ht⟩
  · intro x hx
    simp only [List.mem_append, List.mem_singleton] at hx
    rcases hx with hx | rfl
    · obtain ⟨h1, h2⟩ := hb x hx
      exact ⟨by omega, Nat.le_trans h2 ht⟩
    · exact ⟨Nat.le_of_eq hs, Nat.le_of_eq ha⟩
  · rw [List.map_append, List.nodup_append]
    refine ⟨hn, by simp, ?_⟩
    intro a ha' c hc'
    simp only [List.map_cons, List.map_nil, List.mem_singleton] at hc'
    subst hc'
    obtain ⟨x, hx, rfl⟩ := List.mem_map.mp ha'
    exact hh x hx
  · intro h
    rw [List.filter_append, List.length_append]
    by_cases hek : e.kind = .timedOut h
    · have h0 : (b.entries.filter fun x => x.kind == .timedOut h).length = 0 := by
        rw [List.length_eq_zero_iff, List.filter_eq_nil_iff]
        intro x hx
        simpa using hk h hek x hx
      rw [h0]
      simp [hek]
    · simpa [hek] using hc h
  · intro x hx hrel hcu
    simp only [List.mem_append, List.mem_singleton] at hx
    rcases hx with hx | rfl
    · exact hr x hx hrel hcu
    · exact ho hrel hcu

theorem Wf.withLast {b : Box} {rs : List Refusal} {tx : Nat} {t : Time} (hw : Wf b)
    (htx : b.last ≤ tx) (ht : b.lastAt ≤ t) : Wf { b with refused := rs, last := tx, lastAt := t } := by
  unfold Wf at hw ⊢
  obtain ⟨hp, hb, hn, hc, hl, hr⟩ := hw
  refine ⟨hp, fun x hx => ?_, hn, hc, hl, hr⟩
  obtain ⟨h1, h2⟩ := hb x hx
  exact ⟨Nat.le_trans h1 htx, Nat.le_trans h2 ht⟩

theorem Wf.setLeases {b : Box} {ls : List Lease} (hw : Wf b) (hn : (ls.map (·.hash)).Nodup) :
    Wf { b with leases := ls } := by
  unfold Wf at hw ⊢
  obtain ⟨hp, hb, hn', hc, _, hr⟩ := hw
  exact ⟨hp, hb, hn', hc, hn, hr⟩

theorem Wf.leases_nodup {b : Box} (hw : Wf b) : (b.leases.map (·.hash)).Nodup := hw.2.2.2.2.1

theorem nodup_replace {ls : List Lease} {l : Lease} (hn : (ls.map (·.hash)).Nodup) :
    (((ls.filter fun l' => l'.hash != l.hash) ++ [l]).map (·.hash)).Nodup := by
  rw [List.map_append, List.nodup_append]
  refine ⟨(List.filter_sublist.map _).nodup hn, by simp, ?_⟩
  intro a ha c hc
  simp only [List.map_cons, List.map_nil, List.mem_singleton] at hc
  subst hc
  obtain ⟨x, hx, rfl⟩ := List.mem_map.mp ha
  simpa using (List.mem_filter.mp hx).2

/-! ## The shape of `tick` -/

theorem tick_shape {b : Box} {tx : Nat} {t : Time} :
    ((tick b tx t).1 = expireBlobs b t ∧
      ((expireBlobs b t).entries.find? (timeoutDue (expireBlobs b t) t) = none ∨
        (tx ≤ b.last ∨ t < b.lastAt))) ∨
    ∃ r, (expireBlobs b t).entries.find? (timeoutDue (expireBlobs b t) t) = some r ∧
      ¬(tx ≤ b.last ∨ t < b.lastAt) ∧
      tick b tx t = ({ expireBlobs b t with
        entries := (expireBlobs b t).entries ++ [timeoutEntry (expireBlobs b t) tx t r],
        last := tx, lastAt := t }, .appended tx) := by
  unfold tick
  dsimp only
  split
  · next r hr =>
    split
    · next hreg => exact Or.inl ⟨rfl, Or.inr hreg⟩
    · next hreg => exact Or.inr ⟨r, hr, hreg, rfl⟩
  · next hr => exact Or.inl ⟨rfl, Or.inl hr⟩

/-! ## Every operation keeps `Wf` -/

theorem wf_withRefusal {b : Box} {tx : Nat} {t : Time} {h : Hash} {st : Stage} {r : String}
    (hw : Wf b) (htx : b.last < tx) (ht : b.lastAt ≤ t) : Wf (withRefusal b tx t h st r).1 :=
  Wf.withLast hw (Nat.le_of_lt htx) ht

theorem wf_appendArrival {b : Box} {tx : Nat} {t : Time} {a : Arrival} (hw : Wf b)
    (htx : b.last < tx) (ht : b.lastAt ≤ t) (hn : ∀ x ∈ b.entries, x.hash ≠ a.hash) :
    Wf (arrive.appendArrival b tx t a).1 := by
  unfold arrive.appendArrival
  exact Wf.push hw htx ht rfl rfl hn (fun _ hk => by cases hk)
    (fun hrel hcu => by dsimp only at hcu ⊢; simp [hrel, hcu])

theorem wf_arrive {b : Box} {tx : Nat} {t : Time} {a : Arrival} (hw : Wf b) :
    Wf (arrive b tx t a).1 := by
  unfold arrive
  split
  · exact hw
  · next hf =>
    split
    · exact hw
    · next hreg =>
      have htx : b.last < tx := Nat.lt_of_not_le (not_or.mp hreg).1
      have ht : b.lastAt ≤ t := Nat.le_of_not_lt (not_or.mp hreg).2
      have hn := findEntry_none hf
      repeat' split
      all_goals first
        | exact wf_withRefusal hw htx ht
        | exact wf_appendArrival hw htx ht hn

theorem wf_ack {s : State} {b : Box} {who : Vid} {g : Option Grant} {x : AckTarget} {t : Time}
    (hw : Wf b) : Wf (ack s b who g x t).1 := by
  cases x with
  | one h =>
    rcases ack_one_shape (s := s) (b := b) (who := who) (g := g) (h := h) (t := t) with
      ⟨hb, _⟩ | ⟨he, _⟩
    · rw [hb]; exact hw
    · rw [he]; exact Wf.map hw (keeps_ackEntry.ite fun e => e.hash == h)
  | upTo n =>
    show Wf (ackUpToBox (ackUpToPick s b who g n t) b)
    exact Wf.map hw (keeps_ackEntry.ite _)

theorem wf_claim {s : State} {b : Box} {who : Vid} {g : Option Grant} {h : Hash} {d t : Time}
    (hw : Wf b) : Wf (claim s b who g h d t).1 := by
  unfold claim
  split
  · exact hw
  · split
    · exact hw
    · split
      · exact hw
      · split
        · exact hw
        · exact Wf.setLeases hw (nodup_replace (l := ⟨h, who, t + min d b.maxLease,
            leaseGrant b who g⟩) hw.leases_nodup)

theorem wf_tick {b : Box} {tx : Nat} {t : Time} (hw : Wf b) : Wf (tick b tx t).1 := by
  have h1 : Wf (expireBlobs b t) := Wf.map hw (keeps_expire b t)
  rcases tick_shape (b := b) (tx := tx) (t := t) with ⟨h, _⟩ | ⟨r, hr, hreg, h⟩
  · rw [h]; exact h1
  · rw [h]
    have hmem := List.mem_of_find?_eq_some hr
    have hdue := List.find?_some hr
    have hto : hasTimeout (expireBlobs b t) r = false := by
      simp only [timeoutDue, Bool.and_eq_true, Bool.not_eq_true'] at hdue
      exact hdue.2
    refine Wf.push h1 (Nat.lt_of_not_le (not_or.mp hreg).1) (Nat.le_of_not_lt (not_or.mp hreg).2)
      rfl rfl ?_ ?_ (fun hrel hcu => h1.2.2.2.2.2 r hmem hrel hcu)
    · intro x hx heq
      have := List.any_eq_false.mp hto x hx
      simp [timeoutEntry] at heq
      simp [heq] at this
    · intro h' hk x hx hxk
      simp only [timeoutEntry, Kind.timedOut.injEq] at hk
      subst hk
      have := List.any_eq_false.mp hto x hx
      simp [hxk] at this

-- @tg: verifies:: [[openspec:mailbox#The mailbox sequence is the transaction number#Machine-checked sequence]]
theorem wf_preserved {s : State} {b : Box} {op : Op} (hw : Wf b) : Wf (apply s b op).1 := by
  cases op with
  | arrive tx t a => exact wf_arrive hw
  | pull who g c f n t => exact hw
  | ack who g x t => exact wf_ack hw
  | claim who g h d t => exact wf_claim hw
  | release who h t =>
    exact Wf.setLeases hw ((List.filter_sublist.map _).nodup hw.leases_nodup)
  | tick tx t => exact wf_tick hw

/-! ## Entries are never removed -/

/-- Every entry of `b` is still in `b'`, with the same sequence, hash, sender and kind. -/
def Grows (b b' : Box) : Prop :=
  ∀ e ∈ b.entries, ∃ e' ∈ b'.entries, e'.seq = e.seq ∧ e'.hash = e.hash ∧ e'.sender = e.sender ∧
    e'.kind = e.kind

theorem grows_of_prefix {b b' : Box} {l : List Entry} (h : b'.entries = b.entries ++ l) :
    Grows b b' :=
  fun e he => ⟨e, by rw [h]; exact List.mem_append_left _ he, rfl, rfl, rfl, rfl⟩

theorem grows_of_eq {b b' : Box} (h : b'.entries = b.entries) : Grows b b' :=
  grows_of_prefix (l := []) (by rw [h, List.append_nil])

theorem grows_of_map {b b' : Box} {f : Entry → Entry} (hf : Keeps f)
    (h : b'.entries = b.entries.map f) : Grows b b' :=
  fun e he => ⟨f e, by rw [h]; exact List.mem_map_of_mem he, hf.seq e, hf.hash e, hf.sender e,
    hf.kind e⟩

theorem grows_trans {b b' b'' : Box} (h₁ : Grows b b') (h₂ : Grows b' b'') : Grows b b'' := by
  intro e he
  obtain ⟨e', he', h1, h2, h3, h4⟩ := h₁ e he
  obtain ⟨e'', he'', h1', h2', h3', h4'⟩ := h₂ e' he'
  exact ⟨e'', he'', h1'.trans h1, h2'.trans h2, h3'.trans h3, h4'.trans h4⟩

theorem grows_arrive {b : Box} {tx : Nat} {t : Time} {a : Arrival} :
    Grows b (arrive b tx t a).1 := by
  unfold arrive
  repeat' split
  all_goals first
    | exact grows_of_eq rfl
    | exact grows_of_prefix rfl

theorem grows_apply {s : State} {b : Box} {op : Op} : Grows b (apply s b op).1 := by
  cases op with
  | arrive tx t a => exact grows_arrive
  | pull who g c f n t => exact grows_of_eq rfl
  | ack who g x t =>
    cases x with
    | one h =>
      rcases ack_one_shape (s := s) (b := b) (who := who) (g := g) (h := h) (t := t) with
        ⟨hb, _⟩ | ⟨he, _⟩
      · exact grows_of_eq (by simp only [apply]; rw [hb])
      · exact grows_of_map (keeps_ackEntry.ite fun e => e.hash == h)
          (by simp only [apply]; rw [he]; rfl)
    | upTo n => exact grows_of_map (keeps_ackEntry.ite _) rfl
  | claim who g h d t => exact grows_of_eq (lease_no_history (Or.inl rfl)).1
  | release who h t => exact grows_of_eq rfl
  | tick tx t =>
    have h1 : Grows b (expireBlobs b t) := grows_of_map (keeps_expire b t) rfl
    rcases tick_shape (b := b) (tx := tx) (t := t) with ⟨h, _⟩ | ⟨r, _, _, h⟩
    · simp only [apply]; rw [h]; exact h1
    · simp only [apply]; rw [h]; exact grows_trans h1 (grows_of_prefix rfl)

-- @tg: verifies:: [[openspec:mailbox#Every accepted arrival has exactly one entry#Machine-checked no loss]]
theorem entries_never_removed {s : State} {b : Box} {op : Op} {e : Entry} (he : e ∈ b.entries) :
    ∃ e' ∈ (apply s b op).1.entries, e'.seq = e.seq ∧ e'.hash = e.hash ∧ e'.sender = e.sender ∧
      e'.kind = e.kind :=
  grows_apply e he

/-! ## Consequences of `Wf` -/

theorem pairwise_cases {α : Type} {R : α → α → Prop} :
    ∀ {l : List α}, l.Pairwise R → ∀ {a b : α}, a ∈ l → b ∈ l → a = b ∨ R a b ∨ R b a
  | [], _, _, _, ha, _ => by simp at ha
  | x :: xs, hp, a, b, ha, hb => by
    rw [List.pairwise_cons] at hp
    simp only [List.mem_cons] at ha hb
    rcases ha with rfl | ha <;> rcases hb with rfl | hb
    · exact Or.inl rfl
    · exact Or.inr (Or.inl (hp.1 b hb))
    · exact Or.inr (Or.inr (hp.1 a ha))
    · exact pairwise_cases hp.2 ha hb

-- @tg: verifies:: [[openspec:mailbox#Order is FIFO per sender only#Machine-checked per-sender order]]
theorem fifo_per_sender {b : Box} {e₁ e₂ : Entry} (hw : Wf b) (h₁ : e₁ ∈ b.entries)
    (h₂ : e₂ ∈ b.entries) (_hs : e₁.sender = e₂.sender)
    (ht : e₁.record.addedAt < e₂.record.addedAt) : e₁.seq < e₂.seq := by
  rcases pairwise_cases hw.1 h₁ h₂ with rfl | ⟨h, _⟩ | ⟨_, h⟩
  · exact absurd ht (Nat.lt_irrefl _)
  · exact h
  · exact absurd ht (Nat.not_lt.mpr h)

-- @tg: verifies:: [[openspec:mailbox#Requests time out at their deadline#Machine-checked timeouts]]
theorem timeout_once {s : State} {b : Box} {op : Op} {r : Entry} (hw : Wf b) (_hr : r ∈ b.entries) :
    ((apply s b op).1.entries.filter (·.kind = .timedOut r.hash)).length ≤ 1 :=
  (wf_preserved (s := s) (op := op) hw).2.2.2.1 r.hash

-- @tg: verifies:: [[openspec:mailbox#Owner-custody entries stay opaque on the relay#Machine-checked opacity]]
theorem relay_owner_custody_opaque {b : Box} {e : Entry} (hw : Wf b) (hrel : b.host = .relay)
    (he : e ∈ b.entries) (hc : e.custody = .owner) : e.isOpaque = true :=
  hw.2.2.2.2.2 e he hrel hc

end Credenza.Mailbox
