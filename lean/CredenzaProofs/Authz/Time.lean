/-
Grant validity is judged at node time.
-/
import CredenzaProofs.Authz.Spec

namespace Credenza.Authz

-- @tg: verifies:: [[openspec:authorization-model#Grant validity is judged at node time#Machine-checked window]]
theorem chain_window {s : State} {p : Policy} {m : Message} {ids : List Hash}
    (h : decide s p m = .admit (.grantChain ids)) :
    ∀ g ∈ chainGrants s ids, inWindow g.scope.window m.at = true := by
  obtain ⟨_, c, _, _, _, hv, hcg⟩ := admit_chain h
  rw [hcg]
  exact fun g hg => ((linksOk_spec.mp (chainValidB_spec.mp hv).1).2.1 g hg).2.2.2

end Credenza.Authz
