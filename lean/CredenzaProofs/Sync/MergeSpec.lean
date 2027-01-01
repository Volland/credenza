/-
What a merge records and what the re-check guarantees (m3-sync): valid time and origin are kept,
every merged statement passes the receiver's ingest checks, and a failing one refuses the whole
change set with the state as it was.
-/
import CredenzaProofs.Sync.Converge

namespace Credenza.Sync
open Credenza.Authz (Vid Hash Time State)

theorem merge_new_stmt {sd : Side} {cs : ChangeSet} {t : Time} {m : Merged}
    (hm : m ∈ (merge sd cs t).stmts) (hn : m ∉ sd.stmts) :
    m.stmt ∈ cs.stmts ∧ m.localTx = t ∧ m.bundle = cs.bundle := by
  simp only [merge, List.mem_append, List.mem_map] at hm
  rcases hm with hm | ⟨st, hst, rfl⟩
  · exact absurd hm hn
  · exact ⟨mem_freshStmts hst, rfl, rfl⟩

-- @tg: verifies:: [[openspec:owner-sync#Merge preserves valid time and origin#Machine-checked provenance]]
theorem merge_preserves_valid {sd : Side} {cs : ChangeSet} {t : Time} {m : Merged}
    (hm : m ∈ (merge sd cs t).stmts) (hn : m ∉ sd.stmts) :
    ∃ st ∈ cs.stmts, st.sid = m.stmt.sid ∧ st.valid = m.stmt.valid :=
  ⟨m.stmt, (merge_new_stmt hm hn).1, rfl, rfl⟩

theorem merge_records_origin {sd : Side} {cs : ChangeSet} {t : Time} {m : Merged}
    (hm : m ∈ (merge sd cs t).stmts) (hn : m ∉ sd.stmts) :
    m.localTx = t ∧ m.bundle = cs.bundle :=
  ⟨(merge_new_stmt hm hn).2.1, (merge_new_stmt hm hn).2.2⟩

theorem import_ok_ingest {sd sd' : Side} {cs : ChangeSet} {t : Time}
    (h : importCS sd cs t = .ok sd') : ∀ st ∈ cs.stmts, ingestOk sd st = true := by
  unfold importCS at h
  repeat' (split at h <;> try (simp at h; done))
  rename_i _ _ _ _ _ _ _ hing
  intro st hst
  by_cases hb : ingestOk sd st = true
  · exact hb
  · exfalso
    apply hing
    exact List.any_eq_true.mpr ⟨st, hst, by cases h : ingestOk sd st <;> simp_all⟩

-- @tg: verifies:: [[openspec:owner-sync#Merged statements pass the ingest checks#Machine-checked merge re-check]]
theorem merge_rechecked {sd sd' : Side} {cs : ChangeSet} {t : Time} {m : Merged}
    (h : importCS sd cs t = .ok sd') (hm : m ∈ sd'.stmts) (hn : m ∉ sd.stmts) :
    ingestOk sd m.stmt = true := by
  rw [importCS_ok_eq h] at hm
  exact import_ok_ingest h _ (merge_new_stmt hm hn).1

/-- The part checks of `importCS` pass. -/
def PartsOk (sd : Side) (cs : ChangeSet) : Prop :=
  (sd.role = .node → ∀ st ∈ cs.stmts, st.part ≠ .ownerRecord) ∧
    ∀ st ∈ cs.stmts, allowedFrom (peerOrigin sd) st.part = true

def PassesAuthAndParts (sd : Side) (cs : ChangeSet) (t : Time) : Prop :=
  PassesAuth sd cs t ∧ PartsOk sd cs

theorem recheck_refusal_unchanged {sd : Side} {cs : ChangeSet} {t : Time}
    (hx : ∃ st ∈ cs.stmts, ¬ ingestOk sd st = true) (hp : PassesAuthAndParts sd cs t) :
    importCS sd cs t = .refused "sync/ingest-check" ∧ importCSState sd cs t = sd := by
  obtain ⟨⟨⟨hg, hs, hk, hkey, hsig⟩, hc⟩, hoc, hfp⟩ := hp
  obtain ⟨st, hst, hb⟩ := hx
  have c1 : ¬ ((!gateOpen sd t) = true) := by simp [hg]
  have c2 : ¬ ((cs.sender != sd.peer) = true) := by simp [hs]
  have c3 : ¬ ((cs.signer != sd.peer || cs.keyAt != sd.peerKey) = true) := by simp [hk, hkey]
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
  have c8 : ((cs.stmts.any fun st => !ingestOk sd st) = true) :=
    List.any_eq_true.mpr ⟨st, hst, by cases h : ingestOk sd st <;> simp_all⟩
  have hr : importCS sd cs t = .refused "sync/ingest-check" := by
    unfold importCS
    rw [if_neg c1, if_neg c2, if_neg c3, if_neg c4, if_neg c5, if_neg c6, if_neg c7, if_pos c8]
  exact ⟨hr, refused_import_unchanged hr⟩

end Credenza.Sync
