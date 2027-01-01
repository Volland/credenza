/-
Convergence (m3-sync): after one full exchange between a well-formed owner and relay, both sides
resolve the relay partition to the same list.
-/
import CredenzaProofs.Sync.MergeSet
import CredenzaProofs.Sync.Conflicts
import CredenzaProofs.Sync.Partition

namespace Credenza.Sync
open Credenza.Authz (Vid Hash Time State)

/-- Every check of `importCS` passes, so the import is the merge. -/
theorem importCS_ok_of {sd : Side} {cs : ChangeSet} {t : Time}
    (hg : gateOpen sd t = true) (hs : cs.sender = sd.peer) (hsg : cs.signer = sd.peer)
    (hk : cs.keyAt = sd.peerKey) (hsig : cs.sigOk = true) (hc : cs.since ≤ sd.cursorIn)
    (hoc : sd.role = .node → ∀ st ∈ cs.stmts, st.part ≠ .ownerRecord)
    (hfp : ∀ st ∈ cs.stmts, allowedFrom (peerOrigin sd) st.part = true)
    (hing : ∀ st ∈ cs.stmts, ingestOk sd st = true) :
    importCS sd cs t = .ok (merge sd cs t) := by
  have c1 : ¬ ((!gateOpen sd t) = true) := by simp [hg]
  have c2 : ¬ ((cs.sender != sd.peer) = true) := by simp [hs]
  have c3 : ¬ ((cs.signer != sd.peer || cs.keyAt != sd.peerKey) = true) := by simp [hsg, hk]
  have c4 : ¬ ((!cs.sigOk) = true) := by simp [hsig]
  have c5 : ¬ sd.cursorIn < cs.since := Nat.not_lt.mpr hc
  have c6 : ¬ ((sd.role == .node && cs.stmts.any (·.part == .ownerRecord)) = true) := by
    intro h
    simp only [Bool.and_eq_true, beq_iff_eq, List.any_eq_true] at h
    obtain ⟨hr, st, hst, hp⟩ := h
    exact hoc hr st hst (by simpa using hp)
  have c7 : ¬ ((cs.stmts.any fun st => !allowedFrom (peerOrigin sd) st.part) = true) := by
    simp only [List.any_eq_true]
    rintro ⟨st, hst, hp⟩
    simp [hfp st hst] at hp
  have c8 : ¬ ((cs.stmts.any fun st => !ingestOk sd st) = true) := by
    simp only [List.any_eq_true]
    rintro ⟨st, hst, hp⟩
    simp [hing st hst] at hp
  unfold importCS
  rw [if_neg c1, if_neg c2, if_neg c3, if_neg c4, if_neg c5, if_neg c6, if_neg c7, if_neg c8]

theorem exportRelay_mem {r : Side} {c : Time} {m : Merged} (hm : m ∈ r.stmts) (h1 : c < m.localTx)
    (h2 : m.localTx ≤ r.last) (ho : m.stmt.origin = .node) (hp : allowedFrom .node m.stmt.part = true) :
    m.stmt ∈ (exportRelay r c).stmts := by
  simp only [exportRelay, mkCS, List.mem_map, List.mem_filter, inRange, Bool.and_eq_true,
    decide_eq_true_eq, beq_iff_eq]
  exact ⟨m, ⟨hm, by simp [h1, h2, ho, hp]⟩, rfl⟩

/-- `partition` of a statement list. -/
def partition' (X : List Merged) : List Merged := X.filter fun m => inRelayPartition m.stmt

theorem partition'_eq (sd : Side) : partition sd = partition' sd.stmts := rfl

theorem StmtIn_partition {X : List Merged} {st : Stmt} :
    StmtIn (partition' X) st ↔ StmtIn X st ∧ inRelayPartition st = true := by
  unfold StmtIn partition'
  simp only [List.mem_filter]
  constructor
  · rintro ⟨m, ⟨hm, hp⟩, rfl⟩
    exact ⟨⟨m, hm, rfl⟩, hp⟩
  · rintro ⟨⟨m, hm, rfl⟩, hp⟩
    exact ⟨m, ⟨hm, hp⟩, rfl⟩

/-- The owner `o` and the relay `r` are consistent at node time `t`: they are each other's peers
with open delegations, every statement one holds that the other should have is covered by the
cursors, and statement ids are content ids across both. -/
structure WfPair (o r : Side) (t : Time) : Prop where
  role_o : o.role = .owner
  role_r : r.role = .node
  peer_o : o.peer = r.me
  peer_r : r.peer = o.me
  key_o : o.peerKey = r.myKey
  key_r : r.peerKey = o.myKey
  gate_o : gateOpen o t = true
  gate_r : gateOpen r t = true
  ok_o : o.badGraphs = []
  ok_r : r.badGraphs = []
  last_o : ∀ m ∈ o.stmts, m.localTx ≤ o.last
  last_r : ∀ m ∈ r.stmts, m.localTx ≤ r.last
  owner_in_r : ∀ m ∈ o.stmts, inRelayPartition m.stmt = true → m.localTx ≤ r.cursorIn →
    StmtIn r.stmts m.stmt
  r_owner_in_o : ∀ m ∈ r.stmts, m.stmt.origin = .owner → inRelayPartition m.stmt = true →
    StmtIn o.stmts m.stmt
  r_node_in_o : ∀ m ∈ r.stmts, m.stmt.origin = .node → m.localTx ≤ o.cursorIn → StmtIn o.stmts m.stmt
  log_in_r : ∀ e ∈ o.erasureLog, e.tx ≤ r.cursorIn → e ∈ r.erasureLog
  node_parts : ∀ m ∈ r.stmts, m.stmt.origin = .node → allowedFrom .node m.stmt.part = true
  sids : ∀ a ∈ o.stmts ++ r.stmts, ∀ b ∈ o.stmts ++ r.stmts, a.stmt.sid = b.stmt.sid → a.stmt = b.stmt

/-- `o'` and `r'` result from one full exchange of `o` and `r`. -/
def FullExchange (o r o' r' : Side) (t : Time) : Prop := (o', r') = fullExchange o r t

-- @tg: verifies:: [[openspec:owner-sync#Owner and relay converge#Machine-checked convergence]]
theorem converge {o r o' r' : Side} {t : Time} (hw : WfPair o r t) (hx : FullExchange o r o' r' t) :
    resolve (partition o') = resolve (partition r') := by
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
  obtain ⟨R, hR⟩ : ∃ R, R = merge r cs1 t := ⟨_, rfl⟩
  obtain ⟨cs2, hcs2⟩ : ∃ cs, cs = exportRelay R o.cursorIn := ⟨_, rfl⟩
  have hs2 : importCS o cs2 t = .ok (merge o cs2 t) := by
    have hme : R.me = r.me := by rw [hR]; rfl
    have hkey : R.myKey = r.myKey := by rw [hR]; rfl
    refine importCS_ok_of hw.gate_o (by rw [hcs2]; exact hme.trans hw.peer_o.symm)
      (by rw [hcs2]; exact hme.trans hw.peer_o.symm) (by rw [hcs2]; exact hkey.trans hw.key_o.symm)
      (by rw [hcs2]; rfl) (by rw [hcs2]; exact Nat.le_refl _)
      (fun h => absurd (hw.role_o ▸ h) (by decide)) ?_ ?_
    · intro st hst
      obtain ⟨_, hp⟩ := relay_export_parts (hcs2 ▸ hst)
      rcases hp with hp | hp <;> simp [peerOrigin, hw.role_o, allowedFrom, hp]
    · intro st _
      simp [ingestOk, hw.ok_o]
  have hfx : o' = merge o cs2 t ∧ r' = R := by
    simp only [FullExchange, fullExchange] at hx
    rw [← hcs1] at hx
    simp only [importCSState, hr1] at hx
    rw [← hR, ← hcs2] at hx
    simp only [hs2, Prod.mk.injEq] at hx
    exact hx
  obtain ⟨ho', hr'⟩ := hfx
  rw [ho', hr']
  -- everything involved is a statement of `o` or `r`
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
  have F3 : ∀ st, StmtIn R.stmts st ↔ StmtIn r.stmts st ∨ st ∈ cs1.stmts := by
    intro st; rw [hR]; exact merge_stmtIn hm1 hm2
  have UR : ∀ st, StmtIn R.stmts st → ∃ m ∈ o.stmts ++ r.stmts, m.stmt = st := by
    intro st h
    rcases (F3 st).mp h with ⟨m, hm, he⟩ | h
    · exact ⟨m, List.mem_append_right _ hm, he⟩
    · exact U1 st h
  have F2 : ∀ st ∈ cs2.stmts, StmtIn R.stmts st ∧ st.origin = .node ∧ inRelayPartition st = true := by
    intro st hst
    obtain ⟨ho, hp⟩ := relay_export_parts (hcs2 ▸ hst)
    have hst' := hcs2 ▸ hst
    simp only [exportRelay, mkCS, List.mem_map, List.mem_filter] at hst'
    obtain ⟨m, ⟨hm, _⟩, hme⟩ := hst'
    refine ⟨⟨m, hm, hme⟩, ho, ?_⟩
    rcases hp with hp | hp <;> simp [inRelayPartition, hp]
  have U2 : ∀ st ∈ cs2.stmts, ∃ m ∈ o.stmts ++ r.stmts, m.stmt = st := fun st hst =>
    UR st (F2 st hst).1
  have hn1 : ∀ x ∈ o.stmts, ∀ y ∈ cs2.stmts, x.stmt.sid = y.sid → x.stmt = y := by
    intro x hx y hy hs
    exact uni x.stmt y ⟨x, List.mem_append_left _ hx, rfl⟩ (U2 y hy) hs
  have hn2 : ∀ a ∈ cs2.stmts, ∀ b ∈ cs2.stmts, a.sid = b.sid → a = b :=
    fun a ha b hb hs => uni a b (U2 a ha) (U2 b hb) hs
  have F4 : ∀ st, StmtIn (merge o cs2 t).stmts st ↔ StmtIn o.stmts st ∨ st ∈ cs2.stmts :=
    fun st => merge_stmtIn hn1 hn2
  have hset : SameStmts (partition (merge o cs2 t)) (partition R) := by
    intro st
    show StmtIn (partition' (merge o cs2 t).stmts) st ↔ StmtIn (partition' R.stmts) st
    rw [StmtIn_partition, StmtIn_partition, F3 st, F4 st]
    constructor
    · rintro ⟨h | h, hrel⟩
      · obtain ⟨m, hm, rfl⟩ := h
        by_cases hc : m.localTx ≤ r.cursorIn
        · exact ⟨Or.inl (hw.owner_in_r m hm hrel hc), hrel⟩
        · exact ⟨Or.inr (hcs1 ▸ export_exact.mpr ⟨m, hm, rfl, Nat.lt_of_not_le hc, hw.last_o m hm, hrel⟩), hrel⟩
      · exact ⟨(F3 st).mp (F2 st h).1, (F2 st h).2.2⟩
    · rintro ⟨h | h, hrel⟩
      · obtain ⟨m, hm, rfl⟩ := h
        cases ho : m.stmt.origin
        · exact ⟨Or.inl (hw.r_owner_in_o m hm ho hrel), hrel⟩
        · by_cases hc : m.localTx ≤ o.cursorIn
          · exact ⟨Or.inl (hw.r_node_in_o m hm ho hc), hrel⟩
          · have hmR : m ∈ R.stmts := by
              rw [hR]; exact List.mem_append_left _ hm
            have hlast : m.localTx ≤ R.last :=
              Nat.le_trans (hw.last_r m hm) (hR ▸ merge_last_ge r cs1 t)
            have := exportRelay_mem (c := o.cursorIn) hmR (Nat.lt_of_not_le hc) hlast ho
              (hw.node_parts m hm ho)
            exact ⟨Or.inr (hcs2 ▸ this), hrel⟩
      · exact ⟨Or.inl (F1 st h).1, hrel⟩
  refine resolve_ext hset ?_
  intro a ha b hb hs
  have mem : ∀ {m : Merged}, m ∈ partition (merge o cs2 t) → ∃ n ∈ o.stmts ++ r.stmts, n.stmt = m.stmt := by
    intro m hm
    have : StmtIn (merge o cs2 t).stmts m.stmt := ⟨m, (List.mem_filter.mp hm).1, rfl⟩
    rcases (F4 m.stmt).mp this with ⟨n, hn, he⟩ | h
    · exact ⟨n, List.mem_append_left _ hn, he⟩
    · exact U2 _ h
  exact uni _ _ (mem ha) (mem hb) hs

end Credenza.Sync
