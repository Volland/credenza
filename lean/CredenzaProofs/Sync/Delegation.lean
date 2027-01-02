/-
The delegation gate (m3-sync): a revoked node delegation stops sync from the node time of the
revocation, and a revocation recorded later changes nothing about earlier imports.
-/
import CredenzaProofs.Sync.Cursor

namespace Credenza.Sync
open Credenza.Authz (Vid Hash Time State)

theorem resolveIn_head {gs : List Credenza.Authz.Grant} {n : Nat} {gid : Hash}
    {c : List Credenza.Authz.Grant} (h : Credenza.Authz.resolveIn gs n gid = some c) :
    ∃ g rest, c = g :: rest ∧ g.id = gid := by
  cases n with
  | zero => simp [Credenza.Authz.resolveIn] at h
  | succ n =>
    simp only [Credenza.Authz.resolveIn] at h
    cases hf : Credenza.Authz.findGrantIn gs gid with
    | none => simp [hf] at h
    | some g =>
      have hid : g.id = gid := by
        have := List.find?_some hf
        simpa using this
      cases hp : g.parent with
      | none => simp [hf, hp] at h; exact ⟨g, [], h.symm, hid⟩
      | some pid =>
        simp only [hf, hp] at h
        cases hr : Credenza.Authz.resolveIn gs n pid with
        | none => simp [hr] at h
        | some rest => simp [hr] at h; exact ⟨g, rest, h.symm, hid⟩

theorem gateOpen_revoked {sd : Side} {t : Time}
    (h : Credenza.Authz.revokedBy sd.authz sd.delegation t) : gateOpen sd t = false := by
  unfold gateOpen
  cases hr : Credenza.Authz.resolve sd.authz sd.delegation with
  | none => rfl
  | some c =>
    obtain ⟨g, rest, rfl, hid⟩ := resolveIn_head hr
    simp only [Credenza.Authz.linksOk, Bool.and_eq_false_iff, List.all_eq_false]
    refine Or.inl (Or.inr ⟨g, List.mem_cons_self, ?_⟩)
    have : Credenza.Authz.revokedB sd.authz g.id t = true := by rw [hid]; exact h
    simp [this]

-- @tg: verifies:: [[openspec:owner-sync#Revoked node delegation stops sync#Machine-checked revocation gate]]
theorem revoked_delegation_refuses {sd : Side} {cs : ChangeSet} {t : Time}
    (h : Credenza.Authz.revokedBy sd.authz sd.delegation t) :
    importCS sd cs t = .refused "sync/delegation-revoked" ∧ exportGate sd t = false := by
  have hg := gateOpen_revoked h
  exact ⟨by simp [importCS, hg], hg⟩

theorem revokedB_late {s : State} {gid g : Hash} {tr t : Time} (h : t < tr) :
    Credenza.Authz.revokedB { s with revoked := (gid, tr) :: s.revoked } g t =
      Credenza.Authz.revokedB s g t := by
  have : ¬ tr ≤ t := Nat.not_le.mpr h
  simp [Credenza.Authz.revokedB, this]

theorem gateOpen_late {sd : Side} {tr t : Time} (h : t < tr) :
    gateOpen (sd.revokeDelegation tr) t = gateOpen sd t := by
  unfold gateOpen
  have hr : Credenza.Authz.resolve (sd.revokeDelegation tr).authz sd.delegation =
      Credenza.Authz.resolve sd.authz sd.delegation := rfl
  have hd : (sd.revokeDelegation tr).delegation = sd.delegation := rfl
  rw [hd, hr]
  cases Credenza.Authz.resolve sd.authz sd.delegation with
  | none => rfl
  | some c =>
    simp only [Credenza.Authz.linksOk, Side.revokeDelegation, revokedB_late h]

/-- The import result with the revocation recorded in the state it holds. -/
def ImportResult.revoke (tr : Time) : ImportResult → ImportResult
  | .ok s => .ok (s.revokeDelegation tr)
  | .refused r => .refused r

/-- A revocation recorded at node time `tr` leaves every import at an earlier node time as it was:
the same refusal, or the same merge (the revocation is only recorded in the side's authorization
state). -/
theorem sync_before_revocation_stable {sd : Side} {cs : ChangeSet} {t tr : Time} (h : t < tr) :
    importCS (sd.revokeDelegation tr) cs t = (importCS sd cs t).revoke tr := by
  have hg := gateOpen_late (sd := sd) h
  unfold importCS
  rw [hg]
  simp only [apply_ite (ImportResult.revoke tr)]
  rfl

end Credenza.Sync
