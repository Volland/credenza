/-
Requirement theorems of the `relationships` capability (m2-relay-relationships design
"Capability model"): the closed machine, authentication, locality, acceptance, approvals,
cancels, cooldown, the block invariant, idempotence, nesting, the refinement into admission and
receipts.
-/
import CredenzaProofs.Relationship.Step
import CredenzaProofs.Authz.Envelope

namespace Credenza.Relationship
open Credenza.Authz

/-! ## Relationship state is a closed machine per peer -/

-- @tg: verifies:: [[openspec:relationships#Relationship state is a closed machine per peer#Machine-checked transitions are closed]]
/-- Every state change is a row of the transition table for the event. -/
theorem transition_allowed {b : Book} {h : Actor} {t : Time} {e : Event} {v : Vid}
    (hne : stateOf (step b h t e).1 v ≠ stateOf b v) :
    Allowed (stateOf b v) (stateOf (step b h t e).1 v) e := by
  rcases step_cases (b := b) (h := h) (t := t) (e := e) with heq | ⟨hp, ha, hw⟩
  · rw [heq] at hne; exact absurd rfl hne
  · generalize (step b h t e).1 = b' at hne hw ⊢
    rcases apply_cases hp ha hw with ⟨en, rfl, hok⟩ | ⟨hc, rfl⟩ | ⟨hbk, l, rfl, -⟩ | ⟨-, l, rfl, -⟩
    · by_cases hv : v = peerOf e
      · subst hv; simpa using hok.allowed
      · simp [stateOf_put, hv] at hne
    · rw [stateOf_cancelAll] at hne ⊢
      by_cases hcv : cancels b (peerOf e) v
      · simp only [hcv, ite_true]
        have hl : live (stateOf b v) = true := by
          simp only [cancels, Bool.and_eq_true] at hcv; exact hcv.2
        rcases hc with ⟨a, he⟩ | he
        · rw [he] at ha ⊢
          cases a
          · simp [authOf] at ha
          · exact ⟨rfl, hl, rfl⟩
        · rw [he]; exact ⟨hl, rfl⟩
      · simp [hcv] at hne
    · rw [stateOf_withBlocked, stateOf_cancelAll] at hne ⊢
      by_cases hcv : cancels b (peerOf e) v
      · simp only [hcv, ite_true]
        have hl : live (stateOf b v) = true := by
          simp only [cancels, Bool.and_eq_true] at hcv; exact hcv.2
        rw [hbk]; exact ⟨hl, rfl⟩
      · simp [hcv] at hne
    · simp at hne

-- @tg: verifies:: [[openspec:relationships#Relationship state is a closed machine per peer#Machine-checked transitions are closed]]
/-- An event naming the owner leaves the book unchanged; the owner never gets an entry. -/
theorem self_ignored {b : Book} {h : Actor} {t : Time} {e : Event} (he : peerOf e = b.owner) :
    step b h t e = (b, ⟨b.owner, t, .ignored "relationship-self"⟩) := by
  simp [step, he]

/-! ## Control messages must be authenticated -/

-- @tg: verifies:: [[openspec:relationships#Control messages must be authenticated#Machine-checked unauthenticated messages are inert]]
theorem unauthenticated_ignored {b : Book} {h : Actor} {t : Time} {e : Event}
    (he : authOf e = some false) : (step b h t e).1 = b := by
  simp [step_fst, he]

/-! ## An event moves only its own peer -/

-- @tg: verifies:: [[openspec:relationships#An event moves only its own peer#Machine-checked locality]]
theorem step_local {b : Book} {h : Actor} {t : Time} {e : Event} {v : Vid}
    (h1 : v ≠ peerOf e) (h2 : v ∉ nestedUnder b (peerOf e)) :
    stateOf (step b h t e).1 v = stateOf b v := by
  have hnc : cancels b (peerOf e) v = false := by
    simp [cancels, h1, outer_of_not_nested h2]
  rcases step_cases (b := b) (h := h) (t := t) (e := e) with heq | ⟨hp, ha, hw⟩
  · rw [heq]
  · generalize (step b h t e).1 = b' at hw ⊢
    rcases apply_cases hp ha hw with ⟨en, rfl, -⟩ | ⟨-, rfl⟩ | ⟨-, l, rfl, -⟩ | ⟨-, l, rfl, -⟩
    · simp [stateOf_put, h1]
    · simp [stateOf_cancelAll, hnc]
    · simp [stateOf_cancelAll, hnc]
    · rfl

/-! ## Outbound requests complete only on the peer's accept -/

-- @tg: verifies:: [[openspec:relationships#Outbound requests complete only on the peer's accept#Machine-checked acceptance has a cause]]
theorem accept_justified {b : Book} {h : Actor} {t : Time} {e : Event} {v : Vid}
    (h0 : stateOf b v ≠ .accepted) (h1 : stateOf (step b h t e).1 v = .accepted) :
    AcceptCause b h e v := by
  rcases step_cases (b := b) (h := h) (t := t) (e := e) with heq | ⟨hp, ha, hw⟩
  · rw [heq] at h1; exact absurd h1 h0
  · generalize (step b h t e).1 = b' at h1 hw
    rcases apply_cases hp ha hw with ⟨en, rfl, hok⟩ | ⟨-, rfl⟩ | ⟨-, l, rfl, -⟩ | ⟨-, l, rfl, -⟩
    · by_cases hv : v = peerOf e
      · subst hv; exact hok.cause (by simpa using h1)
      · simp [stateOf_put, hv] at h1; exact absurd h1 h0
    · rw [stateOf_cancelAll] at h1
      split at h1
      · simp at h1
      · exact absurd h1 h0
    · rw [stateOf_withBlocked, stateOf_cancelAll] at h1
      split at h1
      · simp at h1
      · exact absurd h1 h0
    · simp at h1; exact absurd h1 h0

/-! ## Inbound requests follow the acceptance mode -/

-- @tg: verifies:: [[openspec:relationships#Inbound requests follow the acceptance mode#Machine-checked acceptance modes]]
theorem auto_accepts {b : Book} {h : Actor} {t : Time} {v : Vid} {vp : Option Bool}
    (hm : b.mode = .auto) (hh : h = .owner ∨ b.nodeMayAccept = true) (ho : v ≠ b.owner)
    (hb : v ∉ b.blocked) (hs : stateOf b v ∈ [.none, .cancelled]) :
    stateOf (step b h t (.recvRequest v true vp none)).1 v = .accepted := by
  have hadm : ModeAdmits b h vp = true := by
    cases hh with
    | inl hh => simp [ModeAdmits, hm, hh]
    | inr hh => simp [ModeAdmits, hm, hh]
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hs
  rcases hs with hs | hs <;>
    simp [step_fst, peerOf, authOf, apply, ho, hb, hs, fresh, hm, hadm, entry]

-- @tg: verifies:: [[openspec:relationships#Inbound requests follow the acceptance mode#Machine-checked acceptance modes]]
theorem owner_approved_waits {b : Book} {h : Actor} {t : Time} {v : Vid} {vp : Option Bool}
    (hm : b.mode = .ownerApproved) (ho : v ≠ b.owner) (hb : v ∉ b.blocked)
    (hs : stateOf b v ∈ [.none, .cancelled]) :
    stateOf (step b h t (.recvRequest v true vp none)).1 v = .pending := by
  have hadm : ModeAdmits b h vp = false := by simp [ModeAdmits, hm]
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hs
  rcases hs with hs | hs <;>
    simp [step_fst, peerOf, authOf, apply, ho, hb, hs, fresh, hm, hadm, entry]

/-! ## VP-gated acceptance requires a verified presentation -/

-- @tg: verifies:: [[openspec:relationships#VP-gated acceptance requires a verified presentation#Machine-checked VP gate]]
theorem vp_gated_needs_vp {b : Book} {h : Actor} {t : Time} {v : Vid} {vp : Option Bool}
    {p : String} (hm : b.mode = .vpGated p) (h1 : stateOf b v ≠ .requested)
    (h2 : stateOf b v ≠ .accepted)
    (h3 : stateOf (step b h t (.recvRequest v true vp none)).1 v = .accepted) : vp = some true := by
  have hc := accept_justified h2 h3
  obtain ⟨-, -, -, -, hc⟩ := hc
  rcases hc with hc | hc
  · exact absurd hc h1
  · simp only [ModeAdmits, hm, Bool.and_eq_true, decide_eq_true_eq] at hc
    exact hc.1

/-! ## Pending requests are approved or declined -/

-- @tg: verifies:: [[openspec:relationships#Pending requests are approved or declined#Machine-checked approval authority]]
theorem node_approve_needs_delegation {b : Book} {h : Actor} {t : Time} {v : Vid}
    (h0 : stateOf b v ≠ .accepted) (h1 : stateOf (step b h t (.approve v .node)).1 v = .accepted) :
    b.nodeMayAccept = true ∧ b.mode ≠ .ownerApproved := by
  obtain ⟨-, -, -, -, hc⟩ := accept_justified h0 h1
  simpa using hc

-- @tg: verifies:: [[openspec:relationships#Pending requests are approved or declined#Machine-checked approval authority]]
theorem decline_only_pending {b : Book} {h : Actor} {t : Time} {v : Vid}
    (hv : stateOf b v ≠ .pending) : (step b h t (.decline v)).1 = b := by
  simp [step_fst, apply, hv]

/-! ## Cancel ends a relationship immediately -/

-- @tg: verifies:: [[openspec:relationships#Cancel ends a relationship immediately#Machine-checked cancel]]
theorem cancel_removes {b : Book} {h : Actor} {t : Time} {e : Event} {v : Vid}
    (he : e = .recvCancel v true ∨ e = .cancel v) (ho : v ≠ b.owner) :
    v ∉ accepted (step b h t e).1 := by
  rw [mem_accepted]
  have hne := stateOf_cancelAll_ne_accepted (b := b) (t := t) (Or.inl (rfl : v = v))
  rcases he with rfl | rfl
  all_goals
    simp only [step_fst, peerOf, authOf, apply, ho, false_or]
    split
    · simp at *
    · split
      · rename_i heq; rw [← heq]; exact hne
      · exact hne

-- @tg: verifies:: [[openspec:relationships#Cancel ends a relationship immediately#Machine-checked cancel]]
theorem outer_cancel_cascades {b : Book} {h : Actor} {t : Time} {e : Event} {v w : Vid}
    (he : e = .recvCancel v true ∨ e = .cancel v ∨ e = .block v) (ho : v ≠ b.owner)
    (hw : w ∈ nestedUnder b v) : w ∉ accepted (step b h t e).1 := by
  rw [mem_accepted]
  have hne := stateOf_cancelAll_ne_accepted (b := b) (t := t) (Or.inr (mem_nestedUnder hw))
  rcases he with rfl | rfl | rfl
  · simp only [step_fst, peerOf, authOf, apply, ho, false_or]
    split
    · simp at *
    · split
      · rename_i heq; rw [← heq]; exact hne
      · exact hne
  · simp only [step_fst, peerOf, authOf, apply, ho, false_or]
    split
    · simp at *
    · split
      · rename_i heq; rw [← heq]; exact hne
      · exact hne
  · simp only [step_fst, peerOf, authOf, ho, false_or, apply_block]
    split
    · simp at *
    · simpa using hne

/-! ## Declined peers wait out a cooldown -/

-- @tg: verifies:: [[openspec:relationships#Declined peers wait out a cooldown#Machine-checked cooldown]]
theorem decline_cooldown {b : Book} {h : Actor} {t d : Time} {v : Vid} {a : Bool}
    {vp : Option Bool} {o : Option Vid} (hs : stateOf b v = .declined)
    (hd : (entryOf b v).declinedAt = some d) (ht : t < d + b.cooldown) :
    (step b h t (.recvRequest v a vp o)).1 = b := by
  have hp : pastCooldown b (entryOf b v) t = false := by
    simp [pastCooldown, hd]; omega
  cases o <;> by_cases hb : v ∈ b.blocked <;> simp [step_fst, apply, hs, hp, hb]

/-! ## Blocked VIDs never reach accepted -/

theorem inv_put {b : Book} {h : Actor} {e : Event} {en : Entry} (hi : Inv b)
    (hp : peerOf e ≠ b.owner) (hok : PutOk b h e en) : Inv (put b (peerOf e) en) := by
  obtain ⟨hi1, hi2, hi3⟩ := hi
  have hnp : ∀ o, stateOf b o = .accepted → o ≠ peerOf e := fun o ho heq =>
    hok.notAccepted (heq ▸ ho)
  refine ⟨?_, ?_, ?_⟩
  · intro w hw
    by_cases hv : w = peerOf e
    · subst hv
      simp only [stateOf_put_self]
      intro ha
      exact (hok.cause ha).2.1 (by simpa using hw)
    · simp only [stateOf_put, hv, ite_false]; exact hi1 w (by simpa using hw)
  · intro w o hw ho
    by_cases hv : w = peerOf e
    · subst hv
      simp only [stateOf_put_self, entryOf_put_self] at hw ho
      rcases hok.outer with hn | ⟨o', ho', ha, hn⟩
      · rw [hn] at ho; simp at ho
      · rw [ho'] at ho; cases ho
        have := hnp o ha
        simp [stateOf_put, entryOf_put, this, ha, hn]
    · simp only [stateOf_put, entryOf_put, hv, ite_false] at hw ho
      obtain ⟨ha, hn⟩ := hi2 w o hw ho
      have := hnp o ha
      simp [stateOf_put, entryOf_put, this, ha, hn]
  · simp only [put_owner]; rw [lookup_put (Ne.symm hp)]; exact hi3

theorem inv_cancelAll {b : Book} {p : Vid} {t : Time} (hi : Inv b) : Inv (cancelAll b p t) := by
  obtain ⟨hi1, hi2, hi3⟩ := hi
  refine ⟨?_, ?_, ?_⟩
  · intro w hw
    rw [stateOf_cancelAll]
    split
    · simp
    · exact hi1 w (by simpa using hw)
  · intro w o hw ho
    rw [stateOf_cancelAll] at hw
    split at hw
    · simp at hw
    · rename_i hcw
      simp only [entryOf_cancelAll, hcw, Bool.false_eq_true, ite_false] at ho
      obtain ⟨ha, hn⟩ := hi2 w o hw ho
      have hco : cancels b p o = false := by
        simp only [cancels, hn, Bool.and_eq_false_iff, Bool.or_eq_false_iff, decide_eq_false_iff_not]
        left
        refine ⟨?_, by simp⟩
        rintro rfl
        apply hcw
        simp [cancels, ho, accepted_live hw]
      rw [stateOf_cancelAll, entryOf_cancelAll, hco]
      exact ⟨ha, hn⟩
  · exact lookup_cancelAll_none hi3

-- @tg: verifies:: [[openspec:relationships#Blocked VIDs never reach accepted#Machine-checked block invariant]]
theorem inv_preserved {b : Book} {h : Actor} {t : Time} {e : Event} (hi : Inv b) :
    Inv (step b h t e).1 := by
  rcases step_cases (b := b) (h := h) (t := t) (e := e) with heq | ⟨hp, ha, hw⟩
  · rw [heq]; exact hi
  · generalize (step b h t e).1 = b' at hw ⊢
    rcases apply_cases hp ha hw with ⟨en, rfl, hok⟩ | ⟨-, rfl⟩ | ⟨-, l, rfl, hl⟩ | ⟨-, l, rfl, -, hl⟩
    · exact inv_put hi hp hok
    · exact inv_cancelAll hi
    · obtain ⟨hc1, hc2, hc3⟩ := inv_cancelAll (p := peerOf e) (t := t) hi
      refine ⟨?_, hc2, hc3⟩
      intro w hw
      rcases (hl w).mp hw with rfl | hw
      · exact stateOf_cancelAll_ne_accepted (Or.inl rfl)
      · exact hc1 w hw
    · obtain ⟨hi1, hi2, hi3⟩ := hi
      exact ⟨fun w hw => hi1 w (hl w hw), hi2, hi3⟩

-- @tg: verifies:: [[openspec:relationships#Blocked VIDs never reach accepted#Machine-checked block invariant]]
theorem inv_blocked {b : Book} {v : Vid} (hi : Inv b) (hv : v ∈ b.blocked) :
    stateOf b v ≠ .accepted :=
  hi.1 v hv

/-! ## Duplicate control messages are idempotent -/

/-- After a `put` write, the same event is ignored. -/
theorem apply_ignored_after_put {b : Book} {h : Actor} {t : Time} {e : Event} {a : RState}
    (hk : e.isPut = true) (hA : Allowed a (stateOf b (peerOf e)) e) :
    ∃ r, apply b h t e = .ignore r := by
  cases e with
  | request p =>
    obtain ⟨-, hs⟩ := hA
    by_cases hb : p ∈ b.blocked <;> simp_all [apply, peerOf]
  | recvRequest p au vp o =>
    cases o with
    | none =>
      have hs : stateOf b p = .accepted ∨ stateOf b p = .pending := by
        simp only [Allowed, peerOf] at hA
        rcases hA with ⟨-, ⟨-, hc⟩ | ⟨-, hc⟩⟩
        · simpa [or_comm] using hc
        · exact Or.inl hc
      by_cases hb : p ∈ b.blocked
      · simp [apply, hb]
      · rcases hs with hs | hs <;> simp [apply, hb, hs]
    | some o =>
      obtain ⟨-, -, hs⟩ := hA
      by_cases hb : p ∈ b.blocked <;> simp_all [apply, peerOf]
  | recvAccept p au =>
    obtain ⟨-, -, hs⟩ := hA
    by_cases hb : p ∈ b.blocked <;> simp_all [apply, peerOf]
  | approve p au =>
    obtain ⟨-, hs⟩ := hA
    by_cases hb : p ∈ b.blocked <;> simp_all [apply, peerOf]
  | decline p =>
    obtain ⟨-, hs⟩ := hA
    simp_all [apply, peerOf]
  | recvCancel p au => simp [Event.isPut] at hk
  | cancel p => simp [Event.isPut] at hk
  | block p => simp [Event.isPut] at hk
  | unblock p => simp [Event.isPut] at hk

-- @tg: verifies:: [[openspec:relationships#Duplicate control messages are idempotent#Machine-checked idempotence]]
theorem step_idempotent {b : Book} {h : Actor} {t : Time} {e : Event} :
    (step (step b h t e).1 h t e).1 = (step b h t e).1 := by
  rcases step_cases (b := b) (h := h) (t := t) (e := e) with heq | ⟨hp, ha, hw⟩
  · rw [heq]; exact heq
  · generalize (step b h t e).1 = b' at hw ⊢
    rcases apply_cases hp ha hw with ⟨en, rfl, hok⟩ | ⟨hc, rfl⟩ | ⟨hbk, l, rfl, hl⟩ |
        ⟨hub, l, rfl, hnl, hl⟩
    · obtain ⟨r, hr⟩ := apply_ignored_after_put (b := put b (peerOf e) en) (h := h) (t := t)
        hok.kind (by simpa using hok.allowed)
      simp [step_fst, hp, ha, hr]
    · have hcancel : apply (cancelAll b (peerOf e) t) h t e = .ignore "relationship-duplicate" := by
        generalize peerOf e = p at hc ⊢
        rcases hc with ⟨a, rfl⟩ | rfl
        · rw [apply_recvCancel, cancelAll_idem]; simp
        · rw [apply_cancel, cancelAll_idem]; simp
      simp [step_fst, hp, ha, hcancel]
    · have hpl : peerOf e ∈ l := (hl _).mpr (Or.inl rfl)
      have hblock : apply ((cancelAll b (peerOf e) t).withBlocked l) h t e =
          .write ((cancelAll b (peerOf e) t).withBlocked l) := by
        generalize peerOf e = p at hbk hpl ⊢
        subst hbk
        rw [apply_block, cancelAll_withBlocked, cancelAll_idem]
        simp [hpl]
      simp [step_fst, hp, ha, hblock]
    · have hf : l.filter (fun w => !decide (w = peerOf e)) = l := by
        rw [List.filter_eq_self]
        intro w hw
        have : w ≠ peerOf e := fun heq => hnl (heq ▸ hw)
        simp [this]
      have hunblock : apply (b.withBlocked l) h t e = .write (b.withBlocked l) := by
        rw [hub, apply_unblock]
        simp only [withBlocked_blocked, withBlocked_withBlocked]
        rw [hf]
      simp [step_fst, hp, ha, hunblock]

/-! ## Nested relationships require an accepted outer relationship -/

-- @tg: verifies:: [[openspec:relationships#Nested relationships require an accepted outer relationship#Machine-checked nesting]]
theorem nested_requires_outer {b : Book} {v o : Vid} (hi : Inv b) (hv : v ∈ accepted b)
    (ho : (entryOf b v).outer = some o) : o ∈ accepted b :=
  mem_accepted.mpr (hi.2.1 v o (mem_accepted.mp hv) ho).1

/-! ## Accepted peers are exactly the admission relationships -/

-- @tg: verifies:: [[openspec:relationships#Accepted peers are exactly the admission relationships#Machine-checked refinement into admission]]
theorem accepted_is_authz_relationships {s : Authz.State} {b : Book} :
    (withRelationships s b).relationships = accepted b := rfl

-- @tg: verifies:: [[openspec:relationships#Accepted peers are exactly the admission relationships#Machine-checked refinement into admission]]
/-- A corollary of M0's `stranger_refused`, stated so the theorem index records the refinement. -/
theorem no_write_before_accept {s : Authz.State} {b : Book} {p : Policy} {m : Message} {v : Vid}
    (h1 : v ∉ accepted b) (h2 : v ≠ s.owner) (h3 : m.sender = v) :
    Authz.decide (withRelationships s b) p m = .refuse .envelope "relationship-required" :=
  stranger_refused (by simpa [withRelationships, h3] using h2)
    (by simpa [withRelationships, h3] using h1)

/-! ## Every relationship event is recorded at node time -/

-- @tg: verifies:: [[openspec:relationships#Every relationship event is recorded at node time#Machine-checked receipts]]
theorem step_receipt_at {b : Book} {h : Actor} {t : Time} {e : Event} :
    (step b h t e).2.«at» = t ∧ (step b h t e).2.peer = peerOf e := by
  unfold step
  split
  · simp
  · split
    · simp
    · split <;> simp

-- @tg: verifies:: [[openspec:relationships#Every relationship event is recorded at node time#Machine-checked receipts]]
theorem run_receipts_length {b : Book} {h : Actor} {es : List (Time × Event)} :
    (run b h es).2.length = es.length := by
  induction es generalizing b with
  | nil => rfl
  | cons x es ih => obtain ⟨t, e⟩ := x; simp [run, ih]

end Credenza.Relationship
