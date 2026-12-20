/-
Author signature and grant proofs (requirement "Author signature verified").
-/
import CredenzaProofs.Authz.Spec

namespace Credenza.Authz

-- @tg: verifies:: [[openspec:authorization-model#Author signature verified#Machine-checked authenticated admission]]
theorem sig_refused {s : State} {p : Policy} {m : Message} (h1 : passesEnvelope s p m)
    (h2 : m.authorSigOk = false) : decide s p m = .refuse .admission "author-signature" := by
  unfold passesEnvelope at h1
  simp [decide, h1, h2]

/-- No admission rests on an unverified author signature or an unverified grant proof. -/
theorem admit_authenticated {s : State} {p : Policy} {m : Message} {w : Witness}
    (h : decide s p m = .admit w) :
    m.authorSigOk = true ∧ ∀ g ∈ witnessGrants s w, g.proofOk = true := by
  refine ⟨(decide_admit_spec h).2.1, ?_⟩
  cases w with
  | owner => simp [witnessGrants]
  | protocolAction _ _ => simp [witnessGrants]
  | grantChain ids =>
    obtain ⟨_, c, _, _, _, hv, hcg⟩ := admit_chain h
    simp only [witnessGrants, hcg]
    intro g hg
    exact ((linksOk_spec.mp (chainValidB_spec.mp hv).1).2.1 g hg).2.1

end Credenza.Authz
