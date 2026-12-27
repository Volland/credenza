/-
The node-time tick (m2-mailbox): due requests get their timeout entry, and unfetched owner-custody
payloads on the relay expire after the operator's lifetime, while fetched ones are kept.
-/
import CredenzaProofs.Mailbox.Wf

namespace Credenza.Mailbox
open Credenza.Authz

theorem timeoutDue_map {b : Box} {f : Entry → Entry} (hf : Keeps f) (t : Time) (e : Entry) :
    timeoutDue { b with entries := b.entries.map f } t (f e) = timeoutDue b t e := by
  simp only [timeoutDue, hasReply, hasTimeout, deadlinePassed, List.any_map, Function.comp_def,
    hf.kind, hf.record, hf.hash, hf.deadline]

/-- The request `tick` times out is the earliest due one, with its blob state after expiry. -/
theorem find_due_expire {b : Box} {t : Time} {r : Entry} (he : EarliestExpired b t r) :
    (expireBlobs b t).entries.find? (timeoutDue (expireBlobs b t) t) =
      some (if blobExpired b t r then { r with blob := false } else r) := by
  show (b.entries.map _).find? _ = _
  rw [List.find?_map]
  have : (timeoutDue (expireBlobs b t) t ∘ fun e => if blobExpired b t e then { e with blob := false } else e) =
      timeoutDue b t := funext fun e => timeoutDue_map (keeps_expire b t) t e
  rw [this]
  unfold EarliestExpired at he
  rw [he]
  rfl

-- @tg: verifies:: [[openspec:mailbox#Requests time out at their deadline#Machine-checked timeouts]]
theorem tick_times_out {s : State} {b : Box} {tx : Nat} {t d : Time} {r : Entry} (_hw : Wf b)
    (htx : tx > b.last) (ht : t ≥ b.lastAt) (_hr : r ∈ b.entries) (_hd : r.deadline = some d)
    (_hdt : d ≤ t) (_hrep : hasReply b r = false) (_hto : hasTimeout b r = false)
    (he : EarliestExpired b t r) :
    ∃ e ∈ (apply s b (.tick tx t)).1.entries, e.kind = .timedOut r.hash ∧ e.seq = tx := by
  have hfind := find_due_expire he
  have hreg : ¬(tx ≤ b.last ∨ t < b.lastAt) :=
    not_or.mpr ⟨Nat.not_le.mpr htx, Nat.not_lt.mpr ht⟩
  simp only [apply]
  rcases tick_shape (b := b) (tx := tx) (t := t) with ⟨_, hnone | hbad⟩ | ⟨r', hr', _, h⟩
  · rw [hfind] at hnone; cases hnone
  · exact absurd hbad hreg
  · rw [hfind] at hr'
    cases hr'
    rw [h]
    refine ⟨timeoutEntry (expireBlobs b t) tx t _, List.mem_append_right _ (List.mem_singleton_self _),
      ?_, rfl⟩
    simp only [timeoutEntry]
    cases blobExpired b t r <;> rfl

/-- The blobs of the entries `tick` leaves behind at sequence `e.seq`, when `e` is an entry of a
well-formed box: `tick`'s own timeout entry never has that sequence. -/
theorem tick_entry_of_seq {b : Box} {tx : Nat} {t : Time} {e e' : Entry} (hw : Wf b)
    (he : e ∈ b.entries) (he' : e' ∈ (tick b tx t).1.entries) (hs : e'.seq = e.seq) :
    e' = if blobExpired b t e then { e with blob := false } else e := by
  have key : e' ∈ (expireBlobs b t).entries → e' = if blobExpired b t e then { e with blob := false } else e := by
    intro hx
    obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx
    have hys : y.seq = e.seq := by rw [← hs]; exact ((keeps_expire b t).seq y).symm
    have := hw.seq_inj hy he hys
    subst this
    rfl
  rcases tick_shape (b := b) (tx := tx) (t := t) with ⟨h, _⟩ | ⟨r, _, hreg, h⟩
  · rw [h] at he'; exact key he'
  · rw [h] at he'
    dsimp only at he'
    rcases List.mem_append.mp he' with hx | hx
    · exact key hx
    · rw [List.mem_singleton] at hx
      subst hx
      have hle := (hw.2.1 e he).1
      have : b.last < tx := Nat.lt_of_not_le (not_or.mp hreg).1
      simp only [timeoutEntry] at hs
      omega

-- @tg: verifies:: [[openspec:mailbox#Unfetched owner-custody payloads expire on the relay#Machine-checked unfetched expiry]]
theorem unfetched_blob_expires {s : State} {b : Box} {tx : Nat} {t : Time} {e e' : Entry}
    (hw : Wf b) (hrel : b.host = .relay) (he : e ∈ b.entries) (ho : e.isOpaque = true)
    (ha : e.acked = false) (hexp : e.record.addedAt + b.unfetchedTtl ≤ t)
    (he' : e' ∈ (apply s b (.tick tx t)).1.entries) (hs : e'.seq = e.seq) : e'.blob = false := by
  have hb : blobExpired b t e = true := by simp [blobExpired, hrel, ho, ha, hexp]
  rw [tick_entry_of_seq hw he he' hs, hb]
  rfl

-- @tg: verifies:: [[openspec:mailbox#Unfetched owner-custody payloads expire on the relay#Machine-checked unfetched expiry]]
theorem unfetched_blob_kept {s : State} {b : Box} {tx : Nat} {t : Time} {e e' : Entry}
    (hw : Wf b) (he : e ∈ b.entries) (_ho : e.isOpaque = true) (hu : e.retention = .untilAck)
    (hlt : t < e.record.addedAt + b.unfetchedTtl)
    (he' : e' ∈ (apply s b (.tick tx t)).1.entries) (hs : e'.seq = e.seq) : e'.blob = e.blob := by
  have hb : blobExpired b t e = false := by simp [blobExpired, hu, Nat.not_le.mpr hlt]
  rw [tick_entry_of_seq hw he he' hs, hb]
  rfl

end Credenza.Mailbox
