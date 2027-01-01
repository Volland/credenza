/-
Conflicts (m3-sync): only node-custody keys conflict, the owner's value wins in `resolve`, and every
conflict has evidence from a write of each origin.
-/
import CredenzaProofs.Sync.Resolve

namespace Credenza.Sync
open Credenza.Authz (Vid Hash Time State)

theorem mem_resolve {ms : List Merged} {e : Hash × String × Option String} :
    e ∈ resolve ms ↔ ∃ gk ∈ keysOf ms, entryOf ms gk = some e := by
  unfold resolve sortedKeys
  rw [List.mem_filterMap]
  constructor
  · rintro ⟨gk, hgk, h⟩
    exact ⟨gk, List.mem_mergeSort.mp hgk, h⟩
  · rintro ⟨gk, hgk, h⟩
    exact ⟨gk, List.mem_mergeSort.mpr hgk, h⟩

theorem entryOf_key {ms : List Merged} {gk : Hash × String} {e : Hash × String × Option String}
    (h : entryOf ms gk = some e) : e.1 = gk.1 ∧ e.2.1 = gk.2 := by
  unfold entryOf at h
  split at h
  · simp at h
  · dsimp only at h
    split at h
    · simp only [Option.some.injEq] at h; subst h; exact ⟨rfl, rfl⟩
    · cases hn : newest (writesOf ms gk.1 gk.2) with
      | none => simp [hn] at h
      | some m =>
        simp only [hn, Option.map_some, Option.some.injEq] at h
        subst h
        exact ⟨rfl, rfl⟩

theorem conflictOf_spec {ms : List Merged} {gk : Hash × String} {c : Conflict}
    (h : conflictOf ms gk = some c) :
    shreddedIn ms gk.1 = false ∧ c.graph = gk.1 ∧ c.key = gk.2 ∧ c.part = .nodeRecord ∧
      ∃ a b, newest ((writesOf ms gk.1 gk.2).filter (·.stmt.origin == .owner)) = some a ∧
        newest ((writesOf ms gk.1 gk.2).filter (·.stmt.origin == .node)) = some b ∧
        c.ownerValue = a.stmt.op.value ∧
        c.evidence = (a.bundle, a.stmt.originTx, b.bundle, b.stmt.originTx) := by
  unfold conflictOf at h
  split at h
  · simp at h
  · rename_i hs
    dsimp only at h
    split at h
    · rename_i a b ha hb
      split at h
      · simp only [Option.some.injEq] at h
        subst h
        exact ⟨by simpa using hs, rfl, rfl, rfl, a, b, ha, hb, rfl, rfl⟩
      · simp at h
    · simp at h

-- @tg: verifies:: [[openspec:owner-sync#Conflicts arise only on node-custody records#Machine-checked conflict scope]]
theorem conflict_only_node_records {ms : List Merged} {c : Conflict}
    (h : c ∈ conflicts ms) : c.part = .nodeRecord := by
  obtain ⟨gk, _, hc⟩ := List.mem_filterMap.mp h
  exact (conflictOf_spec hc).2.2.2.1

theorem system_never_conflicts {ms : List Merged} {c : Conflict}
    (h : c ∈ conflicts ms) : c.part ≠ .system := by
  rw [conflict_only_node_records h]; decide

theorem conflicts_have_evidence {ms : List Merged} {c : Conflict} (h : c ∈ conflicts ms) :
    ∃ a ∈ ms, ∃ b ∈ ms, a.stmt.origin = .owner ∧ b.stmt.origin = .node ∧
      c.evidence = (a.bundle, a.stmt.originTx, b.bundle, b.stmt.originTx) := by
  obtain ⟨gk, _, hc⟩ := List.mem_filterMap.mp h
  obtain ⟨_, _, _, _, a, b, ha, hb, _, he⟩ := conflictOf_spec hc
  obtain ⟨ha1, _⟩ := newest_spec ha
  obtain ⟨hb1, _⟩ := newest_spec hb
  simp only [List.mem_filter, writesOf, beq_iff_eq] at ha1 hb1
  exact ⟨a, ha1.1.1, b, hb1.1.1, ha1.2, hb1.2, he⟩

-- @tg: verifies:: [[openspec:owner-sync#Owner origin takes precedence in conflicts#Machine-checked owner precedence]]
/-- On a conflicting key `resolve` holds exactly the owner's value. -/
theorem conflict_owner_wins {ms : List Merged} {c : Conflict} (h : c ∈ conflicts ms) :
    (c.graph, c.key, c.ownerValue) ∈ resolve ms ∧
      ∀ v, (c.graph, c.key, v) ∈ resolve ms → v = c.ownerValue := by
  obtain ⟨gk, hk, hc⟩ := List.mem_filterMap.mp h
  obtain ⟨hsh, hg, hkey, _, a, b, ha, _, hov, _⟩ := conflictOf_spec hc
  have hent : entryOf ms gk = some (gk.1, gk.2, a.stmt.op.value) := by
    unfold entryOf
    simp [hsh, ha]
  refine ⟨?_, ?_⟩
  · rw [mem_resolve]
    refine ⟨gk, hk, ?_⟩
    rw [hent, hg, hkey, hov]
  · intro v hv
    obtain ⟨gk', hk', he⟩ := mem_resolve.mp hv
    obtain ⟨e1, e2⟩ := entryOf_key he
    have hgk : gk' = gk := Prod.ext (by rw [← e1, hg]) (by rw [← e2, hkey])
    subst hgk
    rw [hent] at he
    simp only [Option.some.injEq, Prod.mk.injEq] at he
    rw [hov]
    exact he.2.2.symm

end Credenza.Sync
