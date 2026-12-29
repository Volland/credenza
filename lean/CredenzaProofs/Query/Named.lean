/-
Theorems about the named-query gate (m3-named-queries task 3.1): a named query answers anything
but `UnknownQuery` only when it is declared and approved, and returns bindings to a grantee only
when the grant carries the `query` action for the protocol.
-/
import Credenza
import CredenzaProofs.Query.Basic

namespace Credenza.Query
open Credenza.Authz

/-- What the gate lets through: the request names a declared, approved query. -/
theorem gate_not_unknown {s : QState} {p : Principal} {pr qid : Hash} {args : List (String × String)} :
    gateNamed s p (.named pr qid args) ≠ .error .unknownQuery →
    (∃ nq, (pr, nq) ∈ s.namedQueries ∧ nq.hash = qid) ∧ qid ∈ s.approved := by
  intro h
  simp only [gateNamed] at h
  cases hf : s.namedQueries.find? (fun e => e.1 == pr && e.2.hash == qid) with
  | none => simp [hf] at h
  | some e =>
    rw [hf] at h
    have hmem := List.mem_of_find?_eq_some hf
    have hp := List.find?_some hf
    simp only [Bool.and_eq_true, beq_iff_eq] at hp
    by_cases hap : qid ∈ s.approved
    · refine ⟨⟨e.2, ?_, hp.2⟩, hap⟩
      rw [← hp.1]
      exact hmem
    · simp [hap] at h

/-- A gate that lets a grantee through checks the `query` action and the protocol. -/
theorem gate_grantee_ok {s : QState} {g : Grant} {pr qid : Hash} {args : List (String × String)}
    {nq : Option (NamedQuery × List (String × String))} :
    gateNamed s (.grantee g) (.named pr qid args) = .ok nq →
    Action.query ∈ g.scope.actions ∧ g.scope.protocol = pr := by
  intro h
  simp only [gateNamed] at h
  cases hf : s.namedQueries.find? (fun e => e.1 == pr && e.2.hash == qid) with
  | none => simp [hf] at h
  | some e =>
    rw [hf] at h
    by_cases hap : qid ∈ s.approved
    · by_cases hau : Action.query ∈ g.scope.actions ∧ g.scope.protocol = pr
      · exact hau
      · simp only [hap, if_true] at h
        rw [if_pos (by by_cases h1 : Action.query ∈ g.scope.actions <;> simp_all)] at h
        cases h
    · simp [hap] at h

/-- `respond` is the gate's error, or an evaluation after the gate lets the request through. -/
theorem respond_named_cases {s : QState} {p : Principal} {pr qid : Hash}
    {args : List (String × String)} {t : Time} :
    (∃ e, gateNamed s p (.named pr qid args) = .error e ∧
       respond s p (.named pr qid args) t = .error e) ∨
    (∃ nq, gateNamed s p (.named pr qid args) = .ok nq ∧
       respond s p (.named pr qid args) t =
         eval (viewSet s p t (asAtOf (.named pr qid args) t)) nq (.named pr qid args)) := by
  cases hg : gateNamed s p (.named pr qid args) with
  | error e => exact Or.inl ⟨e, rfl, by simp [respond, validate, hg]⟩
  | ok nq => exact Or.inr ⟨nq, rfl, by simp [respond, validate, hg]⟩

-- @tg: verifies:: [[openspec:record-queries#Named queries require approval and the query action#Machine-checked named-query gate]]
theorem named_needs_approval {s : QState} {p : Principal} {pr qid : Hash}
    {args : List (String × String)} {t : Time} :
    respond s p (.named pr qid args) t ≠ .error .unknownQuery →
    (∃ nq, (pr, nq) ∈ s.namedQueries ∧ nq.hash = qid) ∧ qid ∈ s.approved := by
  intro h
  refine gate_not_unknown (p := p) (args := args) ?_
  intro hg
  apply h
  simp [respond, validate, hg]

-- @tg: verifies:: [[openspec:record-queries#Named queries require approval and the query action#Machine-checked named-query gate]]
theorem named_needs_query_action {s : QState} {g : Grant} {pr qid : Hash}
    {args : List (String × String)} {t : Time} {bs : List (List (String × String))} :
    respond s (.grantee g) (.named pr qid args) t = .bindings bs →
    Action.query ∈ g.scope.actions ∧ g.scope.protocol = pr := by
  intro h
  rcases respond_named_cases (s := s) (p := .grantee g) (pr := pr) (qid := qid) (args := args)
      (t := t) with ⟨e, _, he⟩ | ⟨nq, hg, _⟩
  · rw [he] at h
    cases h
  · exact gate_grantee_ok hg

/-! ## The dataset bounds every binding (task 3.2) -/

/-- Every value of binding `b` is a component of some triple of `ds`. -/
def FromDs (ds : List Triple) (b : Binding) : Prop :=
  ∀ q ∈ b, ∃ t ∈ ds, q.2 = t.1 ∨ q.2 = t.2.1 ∨ q.2 = t.2.2

theorem unify_vals {args : List (String × String)} {b b' : Binding} {t : Term} {v : String} :
    unify args b t v = some b' → ∀ q ∈ b', q ∈ b ∨ q.2 = v := by
  intro h q hq
  cases t with
  | var x =>
    simp only [unify] at h
    cases hl : b.lookup x with
    | some w =>
      rw [hl] at h
      by_cases hw : (w == v) = true
      · simp [hw] at h; subst h; exact Or.inl hq
      · simp [hw] at h
    | none =>
      rw [hl] at h
      simp at h; subst h
      simp at hq
      rcases hq with hq | hq
      · exact Or.inl hq
      · exact Or.inr (by rw [hq])
  | param x =>
    simp only [unify] at h
    cases hl : args.lookup x with
    | some w =>
      rw [hl] at h
      by_cases hw : (w == v) = true
      · simp [hw] at h; subst h; exact Or.inl hq
      · simp [hw] at h
    | none => rw [hl] at h; simp at h
  | iri c =>
    simp only [unify] at h
    by_cases hw : (c == v) = true
    · simp [hw] at h; subst h; exact Or.inl hq
    · simp [hw] at h
  | lit c =>
    simp only [unify] at h
    by_cases hw : (c == v) = true
    · simp [hw] at h; subst h; exact Or.inl hq
    · simp [hw] at h

theorem matchTriple_vals {args : List (String × String)} {b b' : Binding}
    {pat : Term × Term × Term} {t : Triple} :
    matchTriple args b pat t = some b' →
    ∀ q ∈ b', q ∈ b ∨ q.2 = t.1 ∨ q.2 = t.2.1 ∨ q.2 = t.2.2 := by
  obtain ⟨s, p, o⟩ := pat
  obtain ⟨ts, tp, to⟩ := t
  intro h q hq
  simp only [matchTriple, Option.bind_eq_some_iff] at h
  obtain ⟨b1, h1, b2, h2, h3⟩ := h
  have e3 := unify_vals h3 q hq
  rcases e3 with e3 | e3
  · have e2 := unify_vals h2 q e3
    rcases e2 with e2 | e2
    · have e1 := unify_vals h1 q e2
      rcases e1 with e1 | e1
      · exact Or.inl e1
      · exact Or.inr (Or.inl e1)
    · exact Or.inr (Or.inr (Or.inl e2))
  · exact Or.inr (Or.inr (Or.inr e3))

theorem joinPattern_vals {ds : List Triple} {args : List (String × String)}
    {pat : Term × Term × Term} {bs : List Binding} :
    (∀ b ∈ bs, FromDs ds b) → ∀ b' ∈ joinPattern ds args pat bs, FromDs ds b' := by
  intro hbs b' hb' q hq
  simp only [joinPattern, List.mem_flatMap, List.mem_filterMap] at hb'
  obtain ⟨b, hb, t, ht, hm⟩ := hb'
  rcases matchTriple_vals hm q hq with h | h
  · exact hbs b hb q h
  · exact ⟨t, ht, h⟩

theorem joinAll_vals {ds : List Triple} {args : List (String × String)} {ms mb : Nat} :
    ∀ (pats : List (Term × Term × Term)) (n : Nat) (bs : List Binding) (m : Nat)
      (r : List Binding),
    (∀ b ∈ bs, FromDs ds b) → joinAll ds args ms mb pats n bs = (m, .ok r) →
    ∀ b ∈ r, FromDs ds b := by
  intro pats
  induction pats with
  | nil =>
    intro n bs m r hbs h
    simp only [joinAll, Prod.mk.injEq] at h
    obtain ⟨_, h⟩ := h
    cases h
    exact hbs
  | cons pat rest ih =>
    intro n bs m r hbs h
    simp only [joinAll] at h
    by_cases h1 : ms < n + bs.length * ds.length
    · simp [h1] at h
    · by_cases h2 : mb < (joinPattern ds args pat bs).length
      · simp [h1, h2] at h
      · simp only [h1, h2, if_false] at h
        exact ih _ _ m r (joinPattern_vals hbs) h

theorem lookup_mem {b : Binding} {x w : String} : b.lookup x = some w → (x, w) ∈ b := by
  induction b with
  | nil => simp [List.lookup]
  | cons hd tl ih =>
    obtain ⟨k, v⟩ := hd
    intro h
    simp only [List.lookup] at h
    by_cases hk : (x == k) = true
    · simp [hk] at h
      have : x = k := by simpa using hk
      subst this; subst h; simp
    · simp [hk] at h
      exact List.mem_cons_of_mem _ (ih h)

theorem projectRow_vals {ds : List Triple} {proj : List String} {b : Binding} :
    FromDs ds b → FromDs ds (projectRow proj b) := by
  intro hb q hq
  simp only [projectRow, List.mem_filterMap] at hq
  obtain ⟨x, _, hx⟩ := hq
  simp only [Option.map_eq_some_iff] at hx
  obtain ⟨w, hw, hq⟩ := hx
  subst hq
  exact hb (x, w) (lookup_mem hw) |>.imp fun t ⟨ht, h⟩ => ⟨ht, h⟩

/-- Every binding `evalNamed` returns draws its values from the triples of the dataset. -/
theorem evalNamed_vals {ds : List Triple} {q : NamedQuery} {args : List (String × String)}
    {rows : List Binding} :
    evalNamed ds q args = .ok rows → ∀ b ∈ rows, FromDs ds b := by
  intro h b hb
  simp only [evalNamed, run] at h
  cases hj : joinAll ds args q.budget.2.1 q.budget.2.2 q.pattern 0 [[]] with
  | mk n res =>
    rw [hj] at h
    cases res with
    | error l => simp at h
    | ok bs =>
      simp only at h
      split at h
      · simp at h
      · simp at h
        subst h
        have hbs : ∀ c ∈ bs, FromDs ds c :=
          joinAll_vals q.pattern 0 [[]] n bs (by intro c hc q hq; simp at hc; subst hc; simp at hq) hj
        have h1 := List.mem_of_mem_take hb
        have h2 := (List.mem_mergeSort.mp h1)
        simp only [List.mem_map, List.mem_filter] at h2
        obtain ⟨c, ⟨hc, _⟩, hcb⟩ := h2
        subst hcb
        exact projectRow_vals (hbs c hc)

-- @tg: verifies:: [[openspec:record-queries#Named queries see only the grantee view#Machine-checked restricted dataset]]
theorem named_dataset_restricted {s : QState} {p : Principal} {pr qid : Hash}
    {args : List (String × String)} {t : Time} {bs : List (List (String × String))} :
    respond s p (.named pr qid args) t = .bindings bs → ∀ b ∈ bs, ∀ v ∈ b.map (·.2),
    (∃ tr ∈ datasetOf (viewSet s p t t), v = tr.1 ∨ v = tr.2.1 ∨ v = tr.2.2) ∨
      v ∈ args.map (·.2) := by
  intro h b hb v hv
  rcases respond_named_cases (s := s) (p := p) (pr := pr) (qid := qid) (args := args) (t := t)
    with ⟨e, _, he⟩ | ⟨nq, hg, he⟩
  · rw [he] at h; cases h
  · rw [he] at h
    cases nq with
    | none => simp [eval] at h
    | some pa =>
      obtain ⟨q', a⟩ := pa
      simp only [eval, asAtOf] at h
      cases hev : evalNamed (datasetOf (viewSet s p t t)) q' a with
      | error l => rw [hev] at h; simp at h
      | ok rows =>
        rw [hev] at h
        simp at h
        subst h
        obtain ⟨⟨x, w⟩, hxw, hvw⟩ := List.mem_map.mp hv
        simp at hvw
        subst hvw
        exact Or.inl (evalNamed_vals hev b hb (x, w) hxw)

-- @tg: verifies:: [[openspec:record-queries#Named queries see only the grantee view#Machine-checked restricted dataset]]
theorem named_noninterference {s s' : QState} {p : Principal} {pr qid : Hash}
    {args : List (String × String)} {t : Time} :
    datasetOf (viewSet s p t t) = datasetOf (viewSet s' p t t) →
    gateNamed s p (.named pr qid args) = gateNamed s' p (.named pr qid args) →
    respond s p (.named pr qid args) t = respond s' p (.named pr qid args) t := by
  intro hd hg
  simp only [respond, validate, hg, asAtOf]
  cases gateNamed s' p (.named pr qid args) with
  | error e => rfl
  | ok nq =>
    cases nq with
    | none => simp [eval]
    | some pa => simp [eval, hd]

/-! ## Budgets (task 3.3) -/

/-- A successful join never charges more steps than the limit. -/
theorem joinAll_steps {ds : List Triple} {args : List (String × String)} {ms mb : Nat} :
    ∀ (pats : List (Term × Term × Term)) (n : Nat) (bs : List Binding) (m : Nat)
      (r : List Binding),
    n ≤ ms → joinAll ds args ms mb pats n bs = (m, .ok r) → m ≤ ms := by
  intro pats
  induction pats with
  | nil =>
    intro n bs m r hn h
    simp only [joinAll, Prod.mk.injEq] at h
    rw [← h.1]; exact hn
  | cons pat rest ih =>
    intro n bs m r hn h
    simp only [joinAll] at h
    by_cases h1 : ms < n + bs.length * ds.length
    · simp [h1] at h
    · by_cases h2 : mb < (joinPattern ds args pat bs).length
      · simp [h1, h2] at h
      · simp only [h1, h2, ite_false] at h
        exact ih _ _ m r (Nat.le_of_not_lt h1) h

-- @tg: verifies:: [[openspec:record-queries#Query budgets are deterministic#Machine-checked deterministic budgets]]
theorem budget_respected {ds : List Triple} {q : NamedQuery} {args : List (String × String)}
    {bs : List Binding} :
    evalNamed ds q args = .ok bs →
    bs.length ≤ q.budget.1 ∧ stepsUsed ds q args ≤ q.budget.2.1 := by
  intro h
  simp only [evalNamed, stepsUsed, run] at h ⊢
  generalize hj : joinAll ds args q.budget.2.1 q.budget.2.2 q.pattern 0 [[]] = jr at h ⊢
  obtain ⟨n, res⟩ := jr
  cases res with
  | error l => simp at h
  | ok r =>
    simp only at h ⊢
    have hn : n ≤ q.budget.2.1 := joinAll_steps q.pattern 0 [[]] n r (Nat.zero_le _) hj
    split at h
    · simp at h
    · rename_i hr
      simp at h
      subst h
      exact ⟨Nat.le_of_not_lt hr, by split <;> exact hn⟩

-- @tg: verifies:: [[openspec:record-queries#Query budgets are deterministic#Machine-checked deterministic budgets]]
theorem budget_deterministic {s s' : QState} {p : Principal} {pr qid : Hash}
    {args : List (String × String)} {t : Time} {l : Limit} :
    datasetOf (viewSet s p t t) = datasetOf (viewSet s' p t t) →
    gateNamed s p (.named pr qid args) = gateNamed s' p (.named pr qid args) →
    respond s p (.named pr qid args) t = .error (.budgetExceeded l) →
    respond s' p (.named pr qid args) t = .error (.budgetExceeded l) := by
  intro hd hg h
  rw [← named_noninterference hd hg]
  exact h

end Credenza.Query
