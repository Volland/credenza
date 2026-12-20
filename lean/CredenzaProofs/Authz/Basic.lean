/-
General lemmas about the authorization model's helpers, used by the requirement theorems.
-/
import Credenza.Authz

namespace Credenza.Authz

/-! ## Lists -/

theorem find?_congr {α : Type} {f g : α → Bool} :
    ∀ {l : List α}, (∀ x ∈ l, f x = g x) → l.find? f = l.find? g
  | [], _ => rfl
  | a :: l, h => by
    have ha := h a (by simp)
    have hl : ∀ x ∈ l, f x = g x := fun x hx => h x (by simp [hx])
    simp only [List.find?_cons, ha, find?_congr hl]

theorem findIx_some {α : Type} {p : α → Bool} :
    ∀ {l : List α} {i : Nat}, findIx p l = some i →
      (∃ a, l[i]? = some a ∧ p a = true) ∧ ∀ j, j < i → ∀ a, l[j]? = some a → p a = false
  | [], _, h => by simp [findIx] at h
  | a :: l, i, h => by
    unfold findIx at h
    by_cases hp : p a = true
    · simp only [hp, ite_true, Option.some.injEq] at h
      subst h
      exact ⟨⟨a, by simp, hp⟩, fun j hj => absurd hj (Nat.not_lt_zero j)⟩
    · simp only [hp, Bool.false_eq_true, ite_false, Option.map_eq_some_iff] at h
      obtain ⟨k, hk, rfl⟩ := h
      obtain ⟨⟨b, hb, hpb⟩, hmin⟩ := findIx_some hk
      refine ⟨⟨b, by simpa using hb, hpb⟩, fun j hj c hc => ?_⟩
      cases j with
      | zero => simp at hc; subst hc; simpa using hp
      | succ j => exact hmin j (by omega) c (by simpa using hc)

theorem findIx_none {α : Type} {p : α → Bool} :
    ∀ {l : List α}, findIx p l = none → ∀ a ∈ l, p a = false
  | [], _ => by simp
  | a :: l, h => by
    unfold findIx at h
    by_cases hp : p a = true
    · simp [hp] at h
    · simp only [hp, Bool.false_eq_true, ite_false, Option.map_eq_none_iff] at h
      intro b hb
      simp only [List.mem_cons] at hb
      rcases hb with rfl | hb
      · simpa using hp
      · exact findIx_none h b hb

/-! ## Grant resolution -/

theorem findGrantIn_some {gs : List Grant} {gid : Hash} {g : Grant} (h : findGrantIn gs gid = some g) :
    g ∈ gs ∧ g.id = gid := by
  unfold findGrantIn at h
  exact ⟨List.mem_of_find?_eq_some h, by simpa using List.find?_some h⟩

/-- What `resolveIn` returns: a nonempty leaf-first chain of grants of `gs`, each found by its own
id, no longer than the fuel. -/
theorem resolveIn_spec {gs : List Grant} :
    ∀ {n : Nat} {gid : Hash} {c : List Grant}, resolveIn gs n gid = some c →
      c ≠ [] ∧ c.length ≤ n ∧ (∀ g ∈ c, g ∈ gs ∧ findGrantIn gs g.id = some g) ∧
      (∃ g, c.head? = some g ∧ g.id = gid)
  | 0, _, _, h => by simp [resolveIn] at h
  | n + 1, gid, c, h => by
    unfold resolveIn at h
    split at h
    · simp at h
    · rename_i g hg
      obtain ⟨hmem, hid⟩ := findGrantIn_some hg
      have hfind : findGrantIn gs g.id = some g := by rw [hid]; exact hg
      split at h
      · simp only [Option.some.injEq] at h
        subst h
        exact ⟨by simp, by simp, by simp [hmem, hfind], ⟨g, rfl, hid⟩⟩
      · rename_i pid _
        simp only [Option.map_eq_some_iff] at h
        obtain ⟨c', hc', rfl⟩ := h
        obtain ⟨_, hlen, hall, _⟩ := resolveIn_spec hc'
        refine ⟨by simp, by simp; omega, ?_, ⟨g, rfl, hid⟩⟩
        intro x hx
        simp only [List.mem_cons] at hx
        rcases hx with rfl | hx
        · exact ⟨hmem, hfind⟩
        · exact hall x hx

theorem resolve_spec {s : State} {gid : Hash} {c : List Grant} (h : resolve s gid = some c) :
    c ≠ [] ∧ c.length ≤ s.maxDepth + 1 ∧ (∀ g ∈ c, g ∈ s.grants ∧ findGrant s g.id = some g) ∧
      (∃ g, c.head? = some g ∧ g.id = gid) :=
  resolveIn_spec h

theorem chainGrants_map_id {s : State} :
    ∀ {c : List Grant}, (∀ g ∈ c, findGrant s g.id = some g) → chainGrants s (c.map (·.id)) = c
  | [], _ => rfl
  | g :: c, h => by
    have hg := h g (by simp)
    have hc : ∀ x ∈ c, findGrant s x.id = some x := fun x hx => h x (by simp [hx])
    have ih := chainGrants_map_id hc
    unfold chainGrants at ih ⊢
    simp [hg, ih]

/-! ## Scope containment -/

theorem inside_trans {a b c : Window} (h1 : a.inside b = true) (h2 : b.inside c = true) :
    a.inside c = true := by
  unfold Window.inside at *
  rcases a with ⟨as, ao⟩
  rcases b with ⟨bs, bo⟩
  rcases c with ⟨cs, co⟩
  cases ao <;> cases bo <;> cases co <;> simp only [Time] at * <;> simp_all <;> omega

theorem condWithin_iff {a b : Cond} : condWithin a b = true ↔ ∀ x ∈ b.conjuncts, x ∈ a.conjuncts := by
  simp [condWithin]

theorem filterWithin_iff {a b : Filter} :
    filterWithin a b = true ↔ ∀ x ∈ b.conjuncts, x ∈ a.conjuncts := by
  simp [filterWithin]

theorem within_iff_decide {a b : Scope} : Scope.withinB a b = true ↔ Scope.within a b := by
  have hh : ((!a.history || b.history) = true) ↔ (a.history = true → b.history = true) := by
    cases a.history <;> cases b.history <;> simp
  unfold Scope.withinB Scope.within
  simp only [Bool.and_eq_true]
  rw [hh]
  simp [List.isPrefixOf_iff_prefix, List.all_eq_true, and_assoc]

end Credenza.Authz
