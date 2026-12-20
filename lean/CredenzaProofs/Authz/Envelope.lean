/-
Relationship gating, envelope precedence and envelope observability.
-/
import CredenzaProofs.Authz.Spec

namespace Credenza.Authz

-- @tg: verifies:: [[openspec:authorization-model#Relationship required before admission#Machine-checked stranger refusal]]
/-- Requirement "Relationship required before admission". -/
theorem stranger_refused {s : State} {p : Policy} {m : Message} (h1 : m.sender ≠ s.owner)
    (h2 : m.sender ∉ s.relationships) :
    decide s p m = .refuse .envelope "relationship-required" := by
  have hr : passesRelationshipB s m = false := by simp [passesRelationshipB, h1, h2]
  simp [decide, envelopeOutcome, hr]

-- @tg: verifies:: [[openspec:authorization-model#Envelope policy is evaluated first#Machine-checked envelope precedence]]
/-- Requirement "Envelope policy is evaluated first": the first denying envelope rule decides. -/
theorem envelope_first_rule {s : State} {p : Policy} {m : Message} {r : Rule}
    (h1 : passesRelationship s m) (h2 : firstDeny .envelope s p m = some r) :
    decide s p m = .refuse .envelope r.id := by
  unfold passesRelationship at h1
  simp [decide, envelopeOutcome, h1, h2]

/-- An envelope-observable condition depends on the context's sender only. -/
theorem evalCond_envelope_fragment {f : List (String × Vid)} {x y : Ctx} (hs : x.sender = y.sender) :
    ∀ c : Cond, c.envelopeObservable = true → evalCondF f x c = evalCondF f y c
  | .always, _ => rfl
  | .senderIn _, _ => by simp [evalCondF, hs]
  | .protocolIs _, h => by simp [Cond.envelopeObservable] at h
  | .actionIs _, h => by simp [Cond.envelopeObservable] at h
  | .fact _ .sender, _ => by simp [evalCondF, hs]
  | .fact _ .author, h => by simp [Cond.envelopeObservable] at h
  | .not c, h => by
    simp only [Cond.envelopeObservable] at h
    simp only [evalCondF, evalCond_envelope_fragment hs c h]
  | .and a b, h => by
    simp only [Cond.envelopeObservable, Bool.and_eq_true] at h
    simp only [evalCondF, evalCond_envelope_fragment hs a h.1, evalCond_envelope_fragment hs b h.2]
  | .or a b, h => by
    simp only [Cond.envelopeObservable, Bool.and_eq_true] at h
    simp only [evalCondF, evalCond_envelope_fragment hs a h.1, evalCond_envelope_fragment hs b h.2]

-- @tg: verifies:: [[openspec:authorization-model#Envelope rules see only the envelope#Machine-checked envelope observability]]
/-- Requirement "Envelope rules see only the envelope": under a well-formed policy the envelope
outcome depends only on the sender. -/
theorem envelope_observable {s : State} {p : Policy} {m m' : Message} (hw : p.wf = true)
    (hs : m.sender = m'.sender) : envelopeOutcome s p m = envelopeOutcome s p m' := by
  have hrel : passesRelationshipB s m = passesRelationshipB s m' := by
    simp [passesRelationshipB, hs]
  have hfd : firstDeny .envelope s p m = firstDeny .envelope s p m' := by
    unfold firstDeny
    apply find?_congr
    intro r hr
    by_cases hst : r.stage = .envelope
    · have hobs : r.deny.envelopeObservable = true := by
        unfold Policy.wf at hw
        have := List.all_eq_true.mp hw r hr
        simpa [hst] using this
      simp only [hst, beq_self_eq_true, Bool.true_and, evalCond]
      exact evalCond_envelope_fragment (by simp [ctxOf, hs]) _ hobs
    · have hne : (r.stage == Stage.envelope) = false := by simpa using hst
      simp only [hne, Bool.false_and]
  unfold envelopeOutcome
  rw [hrel, hfd]

end Credenza.Authz
