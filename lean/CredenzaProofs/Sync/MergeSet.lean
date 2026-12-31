/-
The statements of a merge (m3-sync): merging adds exactly the change set's statements, so merging
change sets in any order gives the same resolved partition.
-/
import CredenzaProofs.Sync.Resolve
import CredenzaProofs.Sync.Cursor

namespace Credenza.Sync
open Credenza.Authz (Vid Hash Time State)

/-- `st` is held, whatever its local time and bundle. -/
def StmtIn (ms : List Merged) (st : Stmt) : Prop := ∃ m ∈ ms, m.stmt = st

theorem merge_stmtIn {sd : Side} {c : ChangeSet} {t : Time} {st : Stmt}
    (h1 : ∀ x ∈ sd.stmts, ∀ y ∈ c.stmts, x.stmt.sid = y.sid → x.stmt = y)
    (h2 : ∀ a ∈ c.stmts, ∀ b ∈ c.stmts, a.sid = b.sid → a = b) :
    StmtIn (merge sd c t).stmts st ↔ StmtIn sd.stmts st ∨ st ∈ c.stmts := by
  unfold StmtIn
  simp only [merge, List.mem_append, List.mem_map]
  constructor
  · rintro ⟨m, hm | ⟨x, hx, rfl⟩, rfl⟩
    · exact Or.inl ⟨m, hm, rfl⟩
    · exact Or.inr (mem_freshStmts hx)
  · rintro (⟨m, hm, rfl⟩ | hst)
    · exact ⟨m, Or.inl hm, rfl⟩
    · rcases freshStmts_covered (known := sd.stmts.map (·.stmt.sid)) hst with hk | ⟨x, hx, hxs⟩
      · obtain ⟨m, hm, hms⟩ := List.mem_map.mp hk
        exact ⟨m, Or.inl hm, h1 m hm st hst hms⟩
      · have hxe : x = st := h2 x (mem_freshStmts hx) st hst hxs
        exact ⟨⟨x, t, c.bundle⟩, Or.inr ⟨x, hx, rfl⟩, hxe⟩

theorem merge_last_ge (sd : Side) (c : ChangeSet) (t : Time) : sd.last ≤ (merge sd c t).last := by
  simp only [merge]
  split
  · exact Nat.le_refl _
  · exact Nat.le_max_left _ _

theorem merge_me (sd : Side) (c : ChangeSet) (t : Time) : (merge sd c t).me = sd.me := rfl
theorem merge_myKey (sd : Side) (c : ChangeSet) (t : Time) : (merge sd c t).myKey = sd.myKey := rfl

/-- All statements held and carried by the change sets agree on ids. -/
def UnivOK (sd : Side) (cs : List ChangeSet) : Prop :=
  ∀ a b : Stmt, (StmtIn sd.stmts a ∨ ∃ c ∈ cs, a ∈ c.stmts) →
    (StmtIn sd.stmts b ∨ ∃ c ∈ cs, b ∈ c.stmts) → a.sid = b.sid → a = b

theorem mergeAll_stmtIn (t : Time) (cs : List ChangeSet) :
    ∀ (sd : Side), UnivOK sd cs → ∀ st,
      StmtIn (mergeAll sd t cs).stmts st ↔ StmtIn sd.stmts st ∨ ∃ c ∈ cs, st ∈ c.stmts := by
  induction cs with
  | nil => intro sd _ st; simp [mergeAll]
  | cons c rest ih =>
    intro sd hU st
    have hc1 : ∀ x ∈ sd.stmts, ∀ y ∈ c.stmts, x.stmt.sid = y.sid → x.stmt = y := fun x hx y hy hs =>
      hU _ _ (Or.inl ⟨x, hx, rfl⟩) (Or.inr ⟨c, List.mem_cons_self, hy⟩) hs
    have hc2 : ∀ a ∈ c.stmts, ∀ b ∈ c.stmts, a.sid = b.sid → a = b := fun a ha b hb hs =>
      hU _ _ (Or.inr ⟨c, List.mem_cons_self, ha⟩) (Or.inr ⟨c, List.mem_cons_self, hb⟩) hs
    have hU' : UnivOK (merge sd c t) rest := by
      intro a b ha hb hs
      have conv : ∀ x, (StmtIn (merge sd c t).stmts x ∨ ∃ c' ∈ rest, x ∈ c'.stmts) →
          (StmtIn sd.stmts x ∨ ∃ c' ∈ c :: rest, x ∈ c'.stmts) := by
        rintro x (hx | ⟨c', hc', hx⟩)
        · rcases (merge_stmtIn (t := t) hc1 hc2).mp hx with h | h
          · exact Or.inl h
          · exact Or.inr ⟨c, List.mem_cons_self, h⟩
        · exact Or.inr ⟨c', List.mem_cons_of_mem _ hc', hx⟩
      exact hU a b (conv a ha) (conv b hb) hs
    simp only [mergeAll]
    rw [ih _ hU' st, merge_stmtIn hc1 hc2]
    constructor
    · rintro ((h | h) | ⟨c', hc', h⟩)
      · exact Or.inl h
      · exact Or.inr ⟨c, List.mem_cons_self, h⟩
      · exact Or.inr ⟨c', List.mem_cons_of_mem _ hc', h⟩
    · rintro (h | ⟨c', hc', h⟩)
      · exact Or.inl (Or.inl h)
      · rcases List.mem_cons.mp hc' with rfl | hc'
        · exact Or.inl (Or.inr h)
        · exact Or.inr ⟨c', hc', h⟩

theorem resolve_order_independent {sd : Side} {t : Time} {cs₁ cs₂ : List ChangeSet}
    (hp : cs₁.Perm cs₂) (hU : UnivOK sd cs₁) :
    resolve (partition (mergeAll sd t cs₁)) = resolve (partition (mergeAll sd t cs₂)) := by
  have hU₂ : UnivOK sd cs₂ := by
    intro a b ha hb hs
    refine hU a b ?_ ?_ hs
    · rcases ha with h | ⟨c, hc, h⟩
      · exact Or.inl h
      · exact Or.inr ⟨c, hp.symm.mem_iff.mp hc, h⟩
    · rcases hb with h | ⟨c, hc, h⟩
      · exact Or.inl h
      · exact Or.inr ⟨c, hp.symm.mem_iff.mp hc, h⟩
  have hset : SameStmts (mergeAll sd t cs₁).stmts (mergeAll sd t cs₂).stmts := by
    intro st
    have e1 := mergeAll_stmtIn t cs₁ sd hU st
    have e2 := mergeAll_stmtIn t cs₂ sd hU₂ st
    unfold StmtIn at e1 e2
    rw [e1, e2]
    constructor
    · rintro (h | ⟨c, hc, h⟩)
      · exact Or.inl h
      · exact Or.inr ⟨c, hp.mem_iff.mp hc, h⟩
    · rintro (h | ⟨c, hc, h⟩)
      · exact Or.inl h
      · exact Or.inr ⟨c, hp.symm.mem_iff.mp hc, h⟩
  have hpart : SameStmts (partition (mergeAll sd t cs₁)) (partition (mergeAll sd t cs₂)) :=
    hset.filter inRelayPartition
  refine resolve_ext hpart ?_
  intro a ha b hb hs
  have mem : ∀ {m : Merged}, m ∈ partition (mergeAll sd t cs₁) →
      StmtIn sd.stmts m.stmt ∨ ∃ c ∈ cs₁, m.stmt ∈ c.stmts := by
    intro m hm
    have : StmtIn (mergeAll sd t cs₁).stmts m.stmt := ⟨m, (List.mem_filter.mp hm).1, rfl⟩
    exact (mergeAll_stmtIn t cs₁ sd hU m.stmt).mp this
  exact hU _ _ (mem ha) (mem hb) hs

end Credenza.Sync
