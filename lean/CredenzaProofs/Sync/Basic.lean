/-
Sync proofs (m3-sync): the predicates the theorems are stated with, and the lemmas the proofs share.
-/
import Credenza

namespace Credenza.Sync
open Credenza.Authz (Vid Hash Time State)

/-- The checks of `importCS` that come before the cursor test, passed: the delegation is open, the
sender is the peer, and the bundle is signed by the peer's key. -/
def PassesPeer (sd : Side) (cs : ChangeSet) (t : Time) : Prop :=
  gateOpen sd t = true ∧ cs.sender = sd.peer ∧ cs.signer = sd.peer ∧ cs.keyAt = sd.peerKey ∧
    cs.sigOk = true

/-- Every check up to and including the cursor test passed: only the part checks remain. -/
def PassesAuth (sd : Side) (cs : ChangeSet) (t : Time) : Prop :=
  PassesPeer sd cs t ∧ cs.since ≤ sd.cursorIn

/-- The side holds no `custody: owner` statement. -/
def NoOwnerCustody (sd : Side) : Prop := ∀ m ∈ sd.stmts, m.stmt.part ≠ .ownerRecord

theorem mem_freshStmts {known : List Hash} {l : List Stmt} {st : Stmt}
    (h : st ∈ freshStmts known l) : st ∈ l := by
  induction l generalizing known with
  | nil => simp [freshStmts] at h
  | cons x rest ih =>
    unfold freshStmts at h
    split at h
    · exact List.mem_cons_of_mem _ (ih h)
    · rcases List.mem_cons.mp h with rfl | h
      · exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (ih h)

end Credenza.Sync
