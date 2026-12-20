/-
Attenuation of scopes, conditions and filters (requirement "Grant chains attenuate").
-/
import CredenzaProofs.Authz.Basic

namespace Credenza.Authz

theorem evalCondF_conjuncts (f : List (String × Vid)) (x : Ctx) :
    ∀ c : Cond, evalCondF f x c = c.conjuncts.all (evalCondF f x)
  | .always => rfl
  | .senderIn _ => by simp [Cond.conjuncts]
  | .protocolIs _ => by simp [Cond.conjuncts]
  | .actionIs _ => by simp [Cond.conjuncts]
  | .fact _ _ => by simp [Cond.conjuncts]
  | .not _ => by simp [Cond.conjuncts]
  | .and a b => by
    simp only [evalCondF, Cond.conjuncts, List.all_append,
      evalCondF_conjuncts f x a, evalCondF_conjuncts f x b]
  | .or _ _ => by simp [Cond.conjuncts]

theorem matches_conjuncts (v : View) :
    ∀ fl : Filter, Filter.matches v fl = fl.conjuncts.all (Filter.matches v)
  | .any => rfl
  | .authorIn _ => by simp [Filter.conjuncts]
  | .recipientIn _ => by simp [Filter.conjuncts]
  | .pathUnder _ => by simp [Filter.conjuncts]
  | .not _ => by simp [Filter.conjuncts]
  | .and a b => by
    simp only [Filter.matches, Filter.conjuncts, List.all_append,
      matches_conjuncts v a, matches_conjuncts v b]
  | .or _ _ => by simp [Filter.conjuncts]

/-- A condition within another implies it: every parent conjunct is a child conjunct. -/
theorem cond_within_sound {s : State} {x : Ctx} {a b : Cond} (hw : condWithin a b = true)
    (ha : evalCond s x a = true) : evalCond s x b = true := by
  unfold evalCond at *
  rw [evalCondF_conjuncts] at ha ⊢
  rw [List.all_eq_true] at ha ⊢
  exact fun c hc => ha c (condWithin_iff.mp hw c hc)

theorem filter_within_sound {v : View} {a b : Filter} (hw : filterWithin a b = true)
    (ha : Filter.matches v a = true) : Filter.matches v b = true := by
  rw [matches_conjuncts] at ha ⊢
  rw [List.all_eq_true] at ha ⊢
  exact fun f hf => ha f (filterWithin_iff.mp hw f hf)

theorem condWithin_trans {a b c : Cond} (h1 : condWithin a b = true) (h2 : condWithin b c = true) :
    condWithin a c = true :=
  condWithin_iff.mpr fun x hx => condWithin_iff.mp h1 x (condWithin_iff.mp h2 x hx)

theorem filterWithin_trans {a b c : Filter} (h1 : filterWithin a b = true)
    (h2 : filterWithin b c = true) : filterWithin a c = true :=
  filterWithin_iff.mpr fun x hx => filterWithin_iff.mp h1 x (filterWithin_iff.mp h2 x hx)

-- @tg: verifies:: [[openspec:authorization-model#Grant chains attenuate#Machine-checked attenuation]]
/-- Scope containment is transitive. -/
theorem within_trans {a b c : Scope} (h1 : Scope.within a b) (h2 : Scope.within b c) :
    Scope.within a c := by
  obtain ⟨p1, q1, r1, w1, d1, h1, c1, f1⟩ := h1
  obtain ⟨p2, q2, r2, w2, d2, h2, c2, f2⟩ := h2
  exact ⟨p1.trans p2, q2.trans q1, fun x hx => r2 x (r1 x hx), inside_trans w1 w2,
    Nat.lt_trans d1 d2, fun h => h2 (h1 h), condWithin_trans c1 c2, filterWithin_trans f1 f2⟩

end Credenza.Authz
