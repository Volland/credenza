/-
Unknown protocol hashes and undeclared paths.
-/
import CredenzaProofs.Authz.Spec

namespace Credenza.Authz

-- @tg: verifies:: [[openspec:authorization-model#Unknown protocol or path is refused#Machine-checked unknown protocol and path]]
theorem unknown_protocol_refused {s : State} {p : Policy} {m : Message} (h1 : passesBinding s p m)
    (h2 : lookupProtocol s m = none) : decide s p m = .refuse .admission "unknown-protocol" := by
  obtain ⟨he, hs, hr⟩ := h1
  unfold passesEnvelope at he
  simp [decide, he, hs, hr, h2]

theorem unknown_path_refused {s : State} {p : Policy} {m : Message} {pr : Protocol}
    (h1 : passesBinding s p m) (h2 : lookupProtocol s m = some pr) (h3 : lookupType pr m = none) :
    decide s p m = .refuse .admission "unknown-path" := by
  obtain ⟨he, hs, hr⟩ := h1
  unfold passesEnvelope at he
  simp [decide, he, hs, hr, h2, h3]

end Credenza.Authz
