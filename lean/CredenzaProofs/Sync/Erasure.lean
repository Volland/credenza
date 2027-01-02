/-
Erasure through sync (m3-sync): a shred in the relay partition reaches the other side in one full
exchange, and importing any change set, however old, never makes erased content readable again.
-/
import CredenzaProofs.Sync.Converge

namespace Credenza.Sync
open Credenza.Authz (Vid Hash Time State)

theorem shred_survives_replay {sd sd' : Side} {cs : ChangeSet} {t : Time} {g : Hash}
    (hs : contentReadable sd g = false) (h : importCS sd cs t = .ok sd') :
    contentReadable sd' g = false := by
  rw [importCS_ok_eq h]
  unfold contentReadable at hs ⊢
  simp only [Bool.and_eq_false_iff, Bool.not_eq_false', Bool.not_eq_eq_eq_not, Bool.not_true] at hs ⊢
  rcases hs with hs | hs
  · left
    simp only [merge, shreddedIn, List.any_append] at hs ⊢
    simp [hs]
  · right
    simp only [merge, mergeLog, List.any_append] at hs ⊢
    simp [hs]

/-- The relay after a full exchange is the relay with the owner's export merged. -/
theorem exchange_relay_eq {o r o' r' : Side} {t : Time} (hw : WfPair o r t)
    (hx : FullExchange o r o' r' t) : r' = merge r (exportOwner o r.cursorIn) t := by
  obtain ⟨cs1, hcs1⟩ : ∃ cs, cs = exportOwner o r.cursorIn := ⟨_, rfl⟩
  have hr1 : importCS r cs1 t = .ok (merge r cs1 t) := by
    refine importCS_ok_of hw.gate_r (by rw [hcs1]; exact hw.peer_r.symm) (by rw [hcs1]; exact hw.peer_r.symm)
      (by rw [hcs1]; exact hw.key_r.symm) (by rw [hcs1]; rfl) (by rw [hcs1]; exact Nat.le_refl _)
      (fun _ st hst => export_excludes_owner_custody (hcs1 ▸ hst)) ?_ ?_
    · intro st hst
      have := export_excludes_owner_custody (hcs1 ▸ hst)
      simp [peerOrigin, hw.role_r, allowedFrom, this]
    · intro st _
      simp [ingestOk, hw.ok_r]
  have := congrArg Prod.snd hx
  simp only [fullExchange] at this
  rw [← hcs1] at this
  simp only [importCSState, hr1] at this
  rw [hcs1] at this
  exact this

/-- After a full exchange of a well-formed pair, every relay-partition statement of the owner is
held by the relay. -/
theorem owner_partition_reaches_relay {o r o' r' : Side} {t : Time} (hw : WfPair o r t)
    (hx : FullExchange o r o' r' t) {m : Merged} (hm : m ∈ o.stmts)
    (hrel : inRelayPartition m.stmt = true) : StmtIn r'.stmts m.stmt := by
  obtain ⟨cs1, hcs1⟩ : ∃ cs, cs = exportOwner o r.cursorIn := ⟨_, rfl⟩
  have hr' : r' = merge r cs1 t := by rw [hcs1]; exact exchange_relay_eq hw hx
  rw [hr']
  have uni : ∀ a b : Stmt, (∃ m ∈ o.stmts ++ r.stmts, m.stmt = a) → (∃ m ∈ o.stmts ++ r.stmts, m.stmt = b) →
      a.sid = b.sid → a = b := by
    rintro a b ⟨m, hm, rfl⟩ ⟨n, hn, rfl⟩ hs
    exact hw.sids m hm n hn hs
  have F1 : ∀ st ∈ cs1.stmts, StmtIn o.stmts st ∧ inRelayPartition st = true := by
    intro st hst
    obtain ⟨m, hm, he, _, _, hp⟩ := export_exact.mp (hcs1 ▸ hst)
    exact ⟨⟨m, hm, he⟩, hp⟩
  have U1 : ∀ st ∈ cs1.stmts, ∃ m ∈ o.stmts ++ r.stmts, m.stmt = st := fun st hst =>
    let ⟨m, hm, he⟩ := (F1 st hst).1
    ⟨m, List.mem_append_left _ hm, he⟩
  have hm1 : ∀ x ∈ r.stmts, ∀ y ∈ cs1.stmts, x.stmt.sid = y.sid → x.stmt = y := by
    intro x hx y hy hs
    exact uni x.stmt y ⟨x, List.mem_append_right _ hx, rfl⟩ (U1 y hy) hs
  have hm2 : ∀ a ∈ cs1.stmts, ∀ b ∈ cs1.stmts, a.sid = b.sid → a = b :=
    fun a ha b hb hs => uni a b (U1 a ha) (U1 b hb) hs
  rw [merge_stmtIn hm1 hm2]
  by_cases hc : m.localTx ≤ r.cursorIn
  · exact Or.inl (hw.owner_in_r m hm hrel hc)
  · exact Or.inr (hcs1 ▸ export_exact.mpr ⟨m, hm, rfl, Nat.lt_of_not_le hc, hw.last_o m hm, hrel⟩)

-- @tg: verifies:: [[openspec:owner-sync#Erasure propagates through sync#Machine-checked erasure propagation]]
theorem shred_propagates {o r o' r' : Side} {t : Time} {g : Hash} (hw : WfPair o r t)
    (hx : FullExchange o r o' r' t)
    (h : ∃ m ∈ o.stmts, m.stmt.graph = g ∧ m.stmt.op = .shred ∧ inRelayPartition m.stmt = true) :
    contentReadable r' g = false := by
  obtain ⟨m, hm, hg, hop, hrel⟩ := h
  obtain ⟨m', hm', he⟩ := owner_partition_reaches_relay hw hx hm hrel
  unfold contentReadable
  have : shreddedIn r'.stmts g = true := by
    simp only [shreddedIn, List.any_eq_true, Bool.and_eq_true, beq_iff_eq]
    exact ⟨m', hm', by rw [he]; exact hg, by rw [he]; exact hop⟩
  simp [this]

-- @tg: verifies:: [[openspec:owner-sync#The erasure log reaches the relay#Machine-checked erasure log]]
theorem erasure_log_exported {o : Side} {c : Time} {e : ErasureReq}
    (hm : e ∈ o.erasureLog) (hc : c < e.tx) : e ∈ (exportOwner o c).erasures := by
  simp only [exportOwner, mkCS, List.mem_filter, decide_eq_true_eq]
  exact ⟨hm, hc⟩

/-- A restore that replays the relay's returned log leaves no readable content for a record whose
erasure the owner logged, however old the backup. -/
theorem restore_replays_erasures {o rl o' rl' : Side} {t : Time} {e : ErasureReq} (b : Side)
    (hw : WfPair o rl t) (hx : FullExchange o rl o' rl' t) (he : e ∈ o.erasureLog) :
    contentReadable (restore b (returnErasures rl')) e.graph = false := by
  have hr' := exchange_relay_eq hw hx
  have hin : e ∈ rl'.erasureLog := by
    rw [hr']
    simp only [merge]
    refine mem_mergeLog.mpr ?_
    by_cases hc : e.tx ≤ rl.cursorIn
    · exact Or.inl (hw.log_in_r e he hc)
    · exact Or.inr (erasure_log_exported he (Nat.lt_of_not_le hc))
  have : e ∈ (restore b (returnErasures rl')).erasureLog := by
    simp only [restore, returnErasures]
    exact mem_mergeLog.mpr (Or.inr hin)
  unfold contentReadable
  have h2 : ((restore b (returnErasures rl')).erasureLog.any (·.graph == e.graph)) = true :=
    List.any_eq_true.mpr ⟨e, this, by simp⟩
  simp [h2]

end Credenza.Sync
