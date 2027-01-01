/-
Partition safety and exact exports (m3-sync): owner-custody content never reaches the relay, the
owner's export is exactly the relay partition in range, the relay exports only node records and
receipts, and the owner refuses anything else.
-/
import CredenzaProofs.Sync.Basic

namespace Credenza.Sync
open Credenza.Authz (Vid Hash Time State)

-- @tg: verifies:: [[openspec:owner-sync#Owner-custody content never reaches the relay#Machine-checked partition safety]]
theorem export_excludes_owner_custody {o : Side} {c : Time} {st : Stmt}
    (h : st ∈ (exportOwner o c).stmts) : st.part ≠ .ownerRecord := by
  simp only [exportOwner, mkCS, List.mem_map, List.mem_filter, Bool.and_eq_true,
    inRelayPartition, bne_iff_ne, ne_eq] at h
  obtain ⟨m, ⟨_, hp⟩, rfl⟩ := h
  exact hp.2

-- @tg: verifies:: [[openspec:owner-sync#Owner export to the relay is exact#Machine-checked exact export]]
theorem export_exact {o : Side} {c : Time} {st : Stmt} :
    st ∈ (exportOwner o c).stmts ↔
      ∃ m ∈ o.stmts, m.stmt = st ∧ c < m.localTx ∧ m.localTx ≤ o.last ∧
        inRelayPartition st = true := by
  simp only [exportOwner, mkCS, List.mem_map, List.mem_filter, Bool.and_eq_true, inRange,
    decide_eq_true_eq]
  constructor
  · rintro ⟨m, ⟨hm, ⟨h1, h2⟩, h3⟩, rfl⟩
    exact ⟨m, hm, rfl, h1, h2, h3⟩
  · rintro ⟨m, hm, rfl, h1, h2, h3⟩
    exact ⟨m, ⟨hm, ⟨h1, h2⟩, h3⟩, rfl⟩

-- @tg: verifies:: [[openspec:owner-sync#Relay exports only node records and receipts#Machine-checked relay export parts]]
theorem relay_export_parts {r : Side} {c : Time} {st : Stmt}
    (h : st ∈ (exportRelay r c).stmts) :
    st.origin = .node ∧ (st.part = .nodeRecord ∨ st.part = .receipt) := by
  simp only [exportRelay, mkCS, List.mem_map, List.mem_filter, Bool.and_eq_true, beq_iff_eq,
    allowedFrom, Bool.or_eq_true] at h
  obtain ⟨m, ⟨_, ho, hp⟩, rfl⟩ := h
  exact ⟨ho.2, by simpa using hp⟩

theorem relay_import_rejects_owner_custody {sd : Side} {cs : ChangeSet} {t : Time}
    (hr : sd.role = .node) (hx : ∃ st ∈ cs.stmts, st.part = .ownerRecord)
    (ha : PassesAuth sd cs t) : importCS sd cs t = .refused "sync/owner-custody" := by
  obtain ⟨⟨hg, hs, hk, hkey, hsig⟩, hc⟩ := ha
  obtain ⟨st, hst, hp⟩ := hx
  have hany : (cs.stmts.any (·.part == .ownerRecord)) = true :=
    List.any_eq_true.mpr ⟨st, hst, by simp [hp]⟩
  have hnc : ¬ sd.cursorIn < cs.since := Nat.not_lt.mpr hc
  simp [importCS, hg, hs, hk, hkey, hsig, hnc, hr, hany]

theorem owner_rejects_node_system {sd : Side} {cs : ChangeSet} {t : Time}
    (hr : sd.role = .owner) (hx : ∃ st ∈ cs.stmts, ¬ allowedFrom .node st.part = true)
    (ha : PassesAuth sd cs t) : importCS sd cs t = .refused "sync/forbidden-part" := by
  obtain ⟨⟨hg, hs, hk, hkey, hsig⟩, hc⟩ := ha
  obtain ⟨st, hst, hp⟩ := hx
  have hany : (cs.stmts.any fun st => !allowedFrom (peerOrigin sd) st.part) = true :=
    List.any_eq_true.mpr ⟨st, hst, by simp [peerOrigin, hr, Bool.not_eq_true] at hp ⊢; simpa using hp⟩
  have hnc : ¬ sd.cursorIn < cs.since := Nat.not_lt.mpr hc
  simp [importCS, hg, hs, hk, hkey, hsig, hnc, hr, hany]

theorem relay_never_holds_owner_custody {sd sd' : Side} {cs : ChangeSet} {t : Time}
    (hr : sd.role = .node) (hn : NoOwnerCustody sd) (h : importCS sd cs t = .ok sd') :
    NoOwnerCustody sd' := by
  unfold importCS at h
  split at h <;> try (simp at h; done)
  repeat' (split at h <;> try (simp at h; done))
  rename_i _ _ _ _ _ hown _ _
  injection h with h
  subst h
  intro m hm
  simp only [merge, List.mem_append, List.mem_map] at hm
  rcases hm with hm | ⟨st, hst, rfl⟩
  · exact hn m hm
  · have := mem_freshStmts hst
    intro hp
    apply hown
    simp only [hr, beq_self_eq_true, Bool.true_and, List.any_eq_true, beq_iff_eq]
    exact ⟨st, this, hp⟩

end Credenza.Sync
