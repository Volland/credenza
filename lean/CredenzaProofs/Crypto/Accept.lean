/- Theorems of the acceptance model (openspec:hybrid-signatures). -/
import Credenza.Crypto.Accept

namespace Credenza.Crypto

-- @tg: verifies:: [[openspec:hybrid-signatures#Both halves must verify#Machine-checked composite acceptance]]
/-- Requirement "Both halves must verify". -/
theorem composite_needs_both {c : CompositeCheck} (h : acceptComposite c = true) :
    c.ed25519 = true ∧ c.mlDsa65 = true := by
  simpa [acceptComposite] using h

-- @tg: verifies:: [[openspec:hybrid-signatures#Failing proofs reject the set#Machine-checked failing proofs]]
/-- Requirement "Failing proofs reject the set": one failed proof rejects the set. -/
theorem failed_rejects {req : Strength} {ps : List Proof} (h : ∃ p ∈ ps, p.check = .failed) :
    acceptInbound req ps = .error .signatureInvalid := by
  obtain ⟨p, hp, hf⟩ := h
  have : ps.any (fun p => p.check == .failed) = true := List.any_eq_true.mpr ⟨p, hp, by simp [hf]⟩
  simp [acceptInbound, this]

/-- Requirement "Failing proofs reject the set": an unsupported proof changes nothing. -/
theorem unsupported_ignored {req : Strength} {q : Proof} {ps : List Proof} (h : q.check = .unsupported) :
    acceptInbound req (q :: ps) = acceptInbound req ps := by
  have e : (Check.unsupported == Check.verified) = false := by decide
  simp [acceptInbound, strength, List.any_cons, h, e]

/-- Requirement "Failing proofs reject the set": without a verified proof the set is rejected. -/
theorem none_verified_rejects {req : Strength} {ps : List Proof}
    (hv : ∀ p ∈ ps, p.check ≠ .verified) (hf : ∀ p ∈ ps, p.check ≠ .failed) :
    acceptInbound req ps = .error .noVerifiedProof := by
  have h1 : ps.any (fun p => p.check == .failed) = false := by
    simpa [List.any_eq_false] using hf
  have h2 : ∀ k : PqClass, ps.any (fun p => p.check == .verified && p.cls == k) = false := by
    intro k
    simp only [List.any_eq_false, Bool.and_eq_true, beq_iff_eq, not_and]
    exact fun p hp hc => absurd hc (hv p hp)
  simp [acceptInbound, strength, h1, h2]

private theorem any_mono {f : Proof → Bool} {ps qs : List Proof} (h : ∀ p ∈ ps, p ∈ qs)
    (ha : ps.any f = true) : qs.any f = true := by
  obtain ⟨p, hp, hfp⟩ := List.any_eq_true.mp ha
  exact List.any_eq_true.mpr ⟨p, h p hp, hfp⟩

/-- `none` below every strength, then `Strength.rank`. -/
private def optRank : Option Strength → Nat
  | none => 0
  | some s => s.rank + 1

private theorem opt_le {a b : Option Strength} (h : optRank a ≤ optRank b) : a ≤ b := by
  cases a with
  | none => cases b <;> trivial
  | some x =>
    cases b with
    | none => simp [optRank] at h
    | some y => exact (show x.rank ≤ y.rank by simp [optRank] at h; omega)

-- @tg: verifies:: [[openspec:hybrid-signatures#Proof strength of inbound proofs#Machine-checked strength order]]
/-- Requirement "Proof strength of inbound proofs": more proofs never classify lower. -/
theorem strength_monotone {ps qs : List Proof} (h : ∀ p ∈ ps, p ∈ qs)
    (_hf : ∀ q ∈ qs, q.check ≠ .failed) : strength ps ≤ strength qs := by
  have mc := @any_mono (fun p => p.check == .verified && p.cls == .classical) ps qs h
  have mq := @any_mono (fun p => p.check == .verified && p.cls == .postQuantum) ps qs h
  apply opt_le
  unfold strength
  cases hc : ps.any (fun p => p.check == .verified && p.cls == .classical) <;>
  cases hq : ps.any (fun p => p.check == .verified && p.cls == .postQuantum) <;>
  cases hc' : qs.any (fun p => p.check == .verified && p.cls == .classical) <;>
  cases hq' : qs.any (fun p => p.check == .verified && p.cls == .postQuantum) <;>
  simp_all [optRank, Strength.rank]

/-- Requirement "Proof strength of inbound proofs": an accepted set has the returned
classification, and it reaches the required strength. -/
theorem accept_respects_order {req s : Strength} {ps : List Proof} (h : acceptInbound req ps = .ok s) :
    strength ps = some s ∧ req ≤ s := by
  unfold acceptInbound at h
  split at h
  · cases h
  · split at h
    · cases h
    · rename_i s' hs
      split at h
      · cases h; exact ⟨hs, by assumption⟩
      · cases h

end Credenza.Crypto
