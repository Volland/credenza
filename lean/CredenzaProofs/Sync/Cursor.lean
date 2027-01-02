/-
Cursors and idempotence (m3-sync): the cursor advances only on a committed merge, a refused
import changes nothing, a gap is refused, and replaying a change set changes nothing.
-/
import CredenzaProofs.Sync.Basic

namespace Credenza.Sync
open Credenza.Authz (Vid Hash Time State)

/-- A successful import is exactly the merge. -/
theorem importCS_ok_eq {sd sd' : Side} {cs : ChangeSet} {t : Time}
    (h : importCS sd cs t = .ok sd') : sd' = merge sd cs t := by
  unfold importCS at h
  repeat' (split at h <;> try (simp at h; done))
  injection h with h
  exact h.symm

-- @tg: verifies:: [[openspec:owner-sync#Sync cursors advance only on committed merge#Machine-checked cursor discipline]]
theorem cursor_monotone {sd sd' : Side} {cs : ChangeSet} {t : Time}
    (h : importCS sd cs t = .ok sd') :
    sd.cursorIn ≤ sd'.cursorIn ∧ sd'.cursorIn = max sd.cursorIn cs.upto := by
  rw [importCS_ok_eq h]
  exact ⟨Nat.le_max_left _ _, rfl⟩

theorem refused_import_unchanged {sd : Side} {cs : ChangeSet} {t : Time} {r : String}
    (h : importCS sd cs t = .refused r) : importCSState sd cs t = sd := by
  simp [importCSState, h]

theorem cursor_gap_refused {sd : Side} {cs : ChangeSet} {t : Time}
    (hp : PassesPeer sd cs t) (hgap : sd.cursorIn < cs.since) :
    importCS sd cs t = .refused "sync/cursor-gap" := by
  obtain ⟨hg, hs, hk, hkey, hsig⟩ := hp
  simp [importCS, hg, hs, hk, hkey, hsig, hgap]

theorem freshStmts_covered {known : List Hash} {l : List Stmt} {st : Stmt} (h : st ∈ l) :
    st.sid ∈ known ∨ ∃ x ∈ freshStmts known l, x.sid = st.sid := by
  induction l generalizing known with
  | nil => simp at h
  | cons x rest ih =>
    unfold freshStmts
    split
    · rename_i hk
      rcases List.mem_cons.mp h with rfl | h
      · exact Or.inl (by simpa using hk)
      · exact ih h
    · rename_i hk
      rcases List.mem_cons.mp h with rfl | h
      · exact Or.inr ⟨_, List.mem_cons_self, rfl⟩
      · rcases ih (known := x.sid :: known) h with h | ⟨y, hy, hys⟩
        · rcases List.mem_cons.mp h with h | h
          · exact Or.inr ⟨x, List.mem_cons_self, h.symm⟩
          · exact Or.inl h
        · exact Or.inr ⟨y, List.mem_cons_of_mem _ hy, hys⟩

theorem freshStmts_nil {known : List Hash} {l : List Stmt} (h : ∀ st ∈ l, st.sid ∈ known) :
    freshStmts known l = [] := by
  induction l with
  | nil => rfl
  | cons x rest ih =>
    unfold freshStmts
    have hk : x.sid ∈ known := h x List.mem_cons_self
    simpa [hk] using ih fun st hst => h st (List.mem_cons_of_mem _ hst)

theorem mem_mergeLog {log es : List ErasureReq} {e : ErasureReq} :
    e ∈ mergeLog log es ↔ e ∈ log ∨ e ∈ es := by
  unfold mergeLog
  rw [List.mem_append, List.mem_filter]
  constructor
  · rintro (h | ⟨h, _⟩)
    · exact Or.inl h
    · exact Or.inr h
  · rintro (h | h)
    · exact Or.inl h
    · by_cases hl : e ∈ log
      · exact Or.inl hl
      · exact Or.inr ⟨h, by simp [hl]⟩

theorem mergeLog_idem (log es : List ErasureReq) : mergeLog (mergeLog log es) es = mergeLog log es := by
  rw [show mergeLog (mergeLog log es) es =
      mergeLog log es ++ es.filter (fun e => !((mergeLog log es).contains e)) from rfl]
  have : (es.filter fun e => !((mergeLog log es).contains e)) = [] := by
    rw [List.filter_eq_nil_iff]
    intro e he
    have : e ∈ mergeLog log es := mem_mergeLog.mpr (Or.inr he)
    simp [this]
  rw [this, List.append_nil]

theorem merge_of_fresh_nil {sd : Side} {cs : ChangeSet} {t : Time}
    (hf : freshStmts (sd.stmts.map (·.stmt.sid)) cs.stmts = []) :
    merge sd cs t = { sd with cursorIn := max sd.cursorIn cs.upto,
                              erasureLog := mergeLog sd.erasureLog cs.erasures } := by
  simp [merge, hf]

-- @tg: verifies:: [[openspec:owner-sync#Sync replays are idempotent#Machine-checked idempotence]]
theorem merge_idempotent {sd : Side} {cs : ChangeSet} {t t' : Time} :
    merge (merge sd cs t) cs t' = merge sd cs t := by
  have hf : freshStmts ((merge sd cs t).stmts.map (·.stmt.sid)) cs.stmts = [] := by
    apply freshStmts_nil
    intro st hst
    rcases freshStmts_covered (known := sd.stmts.map (·.stmt.sid)) hst with h | ⟨x, hx, hxs⟩
    · simp only [merge, List.map_append, List.mem_append]
      exact Or.inl h
    · simp only [merge, List.map_append, List.mem_append, List.mem_map]
      exact Or.inr ⟨⟨x, t, cs.bundle⟩, ⟨x, hx, rfl⟩, hxs⟩
  rw [merge_of_fresh_nil hf]
  have hc : (merge sd cs t).cursorIn = max sd.cursorIn cs.upto := rfl
  have he : (merge sd cs t).erasureLog = mergeLog sd.erasureLog cs.erasures := rfl
  generalize merge sd cs t = s at hc he ⊢
  cases s
  simp_all [mergeLog_idem, Nat.max_assoc]

theorem import_idempotent {sd sd' sd'' : Side} {cs : ChangeSet} {t t' : Time}
    (h1 : importCS sd cs t = .ok sd') (h2 : importCS sd' cs t' = .ok sd'') :
    resolve (partition sd'') = resolve (partition sd') ∧ sd''.cursorIn = sd'.cursorIn := by
  have e1 := importCS_ok_eq h1
  have e2 := importCS_ok_eq h2
  have : sd'' = sd' := by rw [e2, e1]; exact merge_idempotent
  rw [this]
  exact ⟨rfl, rfl⟩

end Credenza.Sync
