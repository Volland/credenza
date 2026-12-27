/-
Pull, paging, subscriptions and opacity (m2-mailbox).
-/
import CredenzaProofs.Mailbox.Basic

namespace Credenza.Mailbox
open Credenza.Authz

-- @tg: verifies:: [[openspec:mailbox#Pull returns visible entries after the cursor#Machine-checked pull]]
theorem pull_spec {s : State} {b : Box} {who : Vid} {g : Option Grant} {c n : Nat} {f : PullFilter}
    {t : Time} : (apply s b (.pull who g c f n t)).2 =
      .entries ((b.entries.filter fun e => e.seq > c ∧ mayPull s b who g e t ∧ filterMatches f e).take n) :=
  rfl

-- @tg: verifies:: [[openspec:mailbox#Pull returns visible entries after the cursor#Machine-checked pull]]
theorem pull_no_mutation {s : State} {b : Box} {who : Vid} {g : Option Grant} {c n : Nat}
    {f : PullFilter} {t : Time} : (apply s b (.pull who g c f n t)).1 = b :=
  rfl

/-- In a list sorted by strictly increasing sequence, everything kept by `take n` comes before
everything dropped. -/
theorem take_lt_of_not_mem {l : List Entry} (hp : l.Pairwise fun x y => x.seq < y.seq) {n : Nat}
    {e x : Entry} (he : e ∈ l) (hne : e ∉ l.take n) (hx : x ∈ l.take n) : x.seq < e.seq := by
  rw [← List.take_append_drop n l] at hp he
  rw [List.pairwise_append] at hp
  rcases List.mem_append.mp he with h | h
  · exact absurd h hne
  · exact hp.2.2 x hx e h

-- @tg: verifies:: [[openspec:mailbox#Paging from the last sequence loses nothing#Machine-checked no gap]]
theorem pull_no_gap {s : State} {b : Box} {who : Vid} {g : Option Grant} {c n : Nat} {f : PullFilter}
    {t : Time} {es : List Entry} {e : Entry} (hw : Wf b)
    (hr : (apply s b (.pull who g c f n t)).2 = .entries es) (hne : es ≠ []) (he : e ∈ b.entries)
    (hm : mayPull s b who g e t = true) (hf : filterMatches f e = true) (hc : c < e.seq)
    (hl : e.seq ≤ (es.getLast hne).seq) : e ∈ es := by
  rw [pull_spec] at hr
  simp only [Reply.entries.injEq] at hr
  subst hr
  let P := fun x : Entry => decide (x.seq > c ∧ mayPull s b who g x t = true ∧ filterMatches f x = true)
  have hsorted : (b.entries.filter P).Pairwise fun x y => x.seq < y.seq :=
    (hw.1.imp fun h => h.1).sublist List.filter_sublist
  have hin : e ∈ b.entries.filter P := List.mem_filter.mpr ⟨he, by simp [P, hc, hm, hf]⟩
  by_cases hmem : e ∈ (b.entries.filter P).take n
  · exact hmem
  · have hlast := List.getLast_mem hne
    have := take_lt_of_not_mem hsorted hin hmem hlast
    omega

theorem visible_false_of_revoked {s : State} {g : Grant} {r : Record} {t : Time}
    (h : revokedBy s g.id t) : visible s g r t = false := by
  cases hres : resolve s g.id with
  | none => unfold visible; simp [hres]
  | some c =>
    obtain ⟨_, _, _, ⟨x, hx, hxid⟩⟩ := resolve_spec hres
    apply view_chain_revoked
    refine ⟨x, ?_, ?_⟩
    · simp only [chainOfGrant, hres, Option.getD_some]
      exact List.mem_of_mem_head? hx
    · rw [hxid]; exact h

-- @tg: verifies:: [[openspec:mailbox#Subscriptions end when their grant is revoked#Machine-checked revocation]]
theorem revoked_pull_empty {s : State} {b : Box} {who : Vid} {g : Option Grant} {g' : Grant}
    {c n : Nat} {f : PullFilter} {t : Time} (hwho : who ≠ b.owner) (hg : g = some g')
    (hrev : revokedBy s g'.id t) : (apply s b (.pull who g c f n t)).2 = .entries [] := by
  rw [pull_spec]
  have : (b.entries.filter fun e => e.seq > c ∧ mayPull s b who g e t ∧ filterMatches f e) = [] := by
    simp only [List.filter_eq_nil_iff, decide_eq_true_eq]
    intro e _ ⟨_, hm, _⟩
    simp [mayPull, hg, hwho, visible_false_of_revoked (r := e.record) hrev] at hm
  rw [this, List.take_nil]

-- @tg: verifies:: [[openspec:mailbox#Subscriptions end when their grant is revoked#Machine-checked revocation]]
theorem subscription_sound {s : State} {b : Box} {who : Vid} {g : Option Grant} {c : Nat}
    {f : PullFilter} {e : Entry} (he : e ∈ subscriptionDeliveries s b who g c f) :
    mayPull s b who g e e.record.addedAt = true := by
  unfold subscriptionDeliveries at he
  exact (List.mem_filter.mp he).2

-- @tg: verifies:: [[openspec:mailbox#Owner-custody entries stay opaque on the relay#Machine-checked opacity]]
theorem opaque_only_owner {s : State} {b : Box} {who : Vid} {g : Option Grant} {e : Entry} {t : Time}
    (ho : e.isOpaque = true) (hm : mayPull s b who g e t = true) : who = b.owner := by
  unfold mayPull at hm
  cases g <;> simp_all

end Credenza.Mailbox
