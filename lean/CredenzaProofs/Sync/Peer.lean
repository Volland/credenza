/-
Peer and key (m3-sync): a change set is imported only from the delegation's peer, signed by the
peer's key with a valid signature.
-/
import CredenzaProofs.Sync.Basic

namespace Credenza.Sync
open Credenza.Authz (Vid Hash Time State)

-- @tg: verifies:: [[openspec:owner-sync#Change sets travel only between owner and node VIDs over TSP#Machine-checked peer binding]]
theorem import_requires_peer {sd : Side} {cs : ChangeSet} {t : Time}
    (hg : gateOpen sd t = true) (hs : cs.sender ≠ sd.peer) :
    importCS sd cs t = .refused "sync/unknown-peer" := by
  simp [importCS, hg, hs]

-- @tg: verifies:: [[openspec:owner-sync#Import trusts exactly the peer's key#Machine-checked trust policy]]
theorem import_requires_peer_key {sd : Side} {cs : ChangeSet} {t : Time}
    (hg : gateOpen sd t = true) (hs : cs.sender = sd.peer)
    (hk : cs.signer ≠ sd.peer ∨ cs.keyAt ≠ sd.peerKey) :
    importCS sd cs t = .refused "sync/untrusted-signer" := by
  rcases hk with hk | hk <;> simp [importCS, hg, hs, hk]

theorem import_requires_valid_sig {sd sd' : Side} {cs : ChangeSet} {t : Time}
    (h : importCS sd cs t = .ok sd') : cs.sigOk = true ∧ cs.signer = sd.peer := by
  unfold importCS at h
  repeat' (split at h <;> try (simp at h; done))
  rename_i _ _ h2 h3 _ _ _ _
  simp only [Bool.or_eq_true, bne_iff_ne, ne_eq, not_or, Bool.not_eq_true'] at h2 h3
  have h3' : cs.sigOk = true := by simpa using h3
  exact ⟨h3', Classical.not_not.mp h2.1⟩
