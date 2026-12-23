/-
Soundness, the owner view, uniform not-found, noninterference, transaction time, clipping,
revocation and request validation (record-queries requirements).
-/
import CredenzaProofs.Query.Basic

namespace Credenza.Query
open Credenza.Authz

/-! ## Query results are visible to the caller -/

-- @tg: verifies:: [[openspec:record-queries#Query results are visible to the caller#Machine-checked soundness]]
theorem query_sound {s : QState} {g : Grant} {q : Request} {t : Time} {pg : Page} {e : Entry} :
    respond s (.grantee g) (.query q) t = .page pg → e ∈ pg.rows →
    visible s.authz g e.record t = true := by
  intro h he
  obtain ⟨_, rfl⟩ := validate_of_respond_page h
  exact visible_of_mem_viewSet (mem_pageOf he).1

theorem read_sound {s : QState} {g : Grant} {id : Hash} {t : Time} {e : Entry} :
    respond s (.grantee g) (.read id) t = .row e → visible s.authz g e.record t = true := by
  intro h
  simp only [respond, validate, gateNamed, eval, asAtOf] at h
  split at h
  · rename_i e' he'
    simp only [Response.row.injEq] at h
    subst h
    exact visible_of_mem_viewSet (List.mem_of_find?_eq_some he')
  · simp at h

/-! ## Owner queries see every present record -/

-- @tg: verifies:: [[openspec:record-queries#Owner queries see every present record#Machine-checked owner view]]
theorem owner_view_all {s : QState} {t a : Time} :
    viewSet s .owner t a = (s.entries.filter (presentAt · a)).mergeSort (keyOf · ≤ keyOf ·) := by
  simp [viewSet, canSee]

/-! ## Read hides existence -/

-- @tg: verifies:: [[openspec:record-queries#Read hides existence#Machine-checked indistinguishable not-found]]
theorem read_notfound_indistinguishable {s : QState} {g : Grant} {id : Hash} {t : Time} :
    validate (.read id) t = .ok () →
    id ∉ (viewSet s (.grantee g) t t).map (·.record.id) →
    respond s (.grantee g) (.read id) t = .error .notFound := by
  intro _ hid
  simp only [respond, validate, gateNamed, eval, asAtOf]
  split
  · rename_i e he
    have hmem := List.mem_of_find?_eq_some he
    have heq : e.record.id = id := by simpa using List.find?_some he
    exact absurd (List.mem_map.mpr ⟨e, hmem, heq⟩) hid
  · rfl

/-! ## Responses depend only on the grantee view -/

-- @tg: verifies:: [[openspec:record-queries#Responses depend only on the grantee view#Machine-checked noninterference]]
theorem respond_factors {s : QState} {p : Principal} {r : Req} {t : Time}
    {nq : Option (NamedQuery × List (String × String))} :
    validate r t = .ok () → gateNamed s p r = .ok nq →
    respond s p r t = eval (viewSet s p t (asAtOf r t)) nq r := by
  intro hv hg
  simp [respond, hv, hg]

theorem query_noninterference {s s' : QState} {p : Principal} {r : Req} {t a : Time} :
    viewSet s p t a = viewSet s' p t a → gateNamed s p r = gateNamed s' p r →
    asAtOf r t = a → respond s p r t = respond s' p r t := by
  intro hv hg ha
  unfold respond
  rw [hg, ha, hv]

/-! ## Pagination: keys -/

theorem order_total : ∀ a b : Entry, a.record.id ≠ b.record.id → keyOf a ≠ keyOf b :=
  fun _ _ hne hk => hne (keyOf_injective_id hk)

/-! ## Transaction-time travel never revives access -/

-- @tg: verifies:: [[openspec:record-queries#Transaction-time travel never revives access#Machine-checked no revival]]
theorem asat_no_revival {s : QState} {g : Grant} {q : Request} {t t' : Time} {pg : Page}
    {e : Entry} :
    respond s (.grantee g) (.query q) t = .page pg → q.asAt = some t' → e ∈ pg.rows →
    visible s.authz g e.record t = true :=
  fun h _ he => query_sound h he

/-! ## Grant start clips query results -/

-- @tg: verifies:: [[openspec:record-queries#Grant start clips query results#Machine-checked clipping]]
theorem query_clipped {s : QState} {g : Grant} {e : Entry} {t a : Time} :
    ¬ g.scope.history → e.record.addedAt < g.scope.window.start →
    e ∉ viewSet s (.grantee g) t a := by
  intro hh hlt hmem
  have hf : g.scope.history = false := by simpa using hh
  have := visible_of_mem_viewSet hmem
  rw [view_clipped hf hlt] at this
  exact Bool.false_ne_true this

/-! ## Revocation ends query access -/

-- @tg: verifies:: [[openspec:record-queries#Revocation ends query access#Machine-checked revocation]]
theorem query_after_revoke_empty {s : QState} {g : Grant} {t a : Time} :
    (∃ l ∈ chainOfGrant s.authz g, revokedBy s.authz l.id t) →
    viewSet s (.grantee g) t a = [] := by
  intro h
  apply List.eq_nil_iff_forall_not_mem.mpr
  intro e he
  have := visible_of_mem_viewSet he
  rw [view_chain_revoked h] at this
  exact Bool.false_ne_true this

theorem visible_revoke_later {a : State} {gid : Hash} {tr : Time} {g : Grant} {r : Record}
    {t : Time} (h : t < tr) : visible (a.revoke gid tr) g r t = visible a g r t := by
  unfold visible
  have hres : resolve (a.revoke gid tr) g.id = resolve a g.id := rfl
  rw [hres]
  cases resolve a g.id with
  | none => rfl
  | some c =>
    simp only [linksOk_later (s := a) (gid := gid) h]
    rfl

theorem viewSet_revoke_later {s : QState} {gid : Hash} {tr : Time} {p : Principal} {t a : Time}
    (h : t < tr) : viewSet (s.revoke gid tr) p t a = viewSet s p t a := by
  unfold viewSet
  congr 1
  apply List.filter_congr
  intro e _
  cases p with
  | owner => rfl
  | grantee g =>
    simp only [canSee]
    rw [show (s.revoke gid tr).authz = s.authz.revoke gid tr from rfl, visible_revoke_later h]

theorem query_before_revoke_stable {s : QState} {gid : Hash} {tr : Time} {p : Principal} {r : Req}
    {t : Time} : t < tr → respond (s.revoke gid tr) p r t = respond s p r t := by
  intro h
  unfold respond
  rw [viewSet_revoke_later h]
  rfl

/-! ## Invalid requests are rejected before evaluation -/

-- @tg: verifies:: [[openspec:record-queries#Invalid requests are rejected before evaluation#Machine-checked request validation]]
theorem invalid_independent {s : QState} {p : Principal} {r : Req} {t : Time} {e : Err} :
    validate r t = .error e → respond s p r t = .error e := by
  intro h
  simp [respond, h]

end Credenza.Query
