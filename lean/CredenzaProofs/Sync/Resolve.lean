/-
`resolve` depends only on the set of statements (m3-sync): two lists holding the same statements
resolve to the same sorted list, given that a statement id determines the statement.
-/
import CredenzaProofs.Sync.Keys

namespace Credenza.Sync
open Credenza.Authz (Vid Hash Time State)

/-- The two lists hold the same statements, whatever their local times and bundles. -/
def SameStmts (l₁ l₂ : List Merged) : Prop :=
  ∀ st, (∃ m ∈ l₁, m.stmt = st) ↔ (∃ m ∈ l₂, m.stmt = st)

/-- A statement id determines the statement (design D7: ids are content hashes). -/
def SidFun (l : List Merged) : Prop :=
  ∀ a ∈ l, ∀ b ∈ l, a.stmt.sid = b.stmt.sid → a.stmt = b.stmt

theorem SameStmts.filter {l₁ l₂ : List Merged} (q : Stmt → Bool) (h : SameStmts l₁ l₂) :
    SameStmts (l₁.filter fun m => q m.stmt) (l₂.filter fun m => q m.stmt) := by
  intro st
  simp only [List.mem_filter]
  constructor
  · rintro ⟨m, ⟨hm, hq⟩, rfl⟩
    obtain ⟨m', hm', he⟩ := (h m.stmt).mp ⟨m, hm, rfl⟩
    exact ⟨m', ⟨hm', he ▸ hq⟩, he⟩
  · rintro ⟨m, ⟨hm, hq⟩, rfl⟩
    obtain ⟨m', hm', he⟩ := (h m.stmt).mpr ⟨m, hm, rfl⟩
    exact ⟨m', ⟨hm', he ▸ hq⟩, he⟩

theorem SidFun.filter {l : List Merged} (p : Merged → Bool) (h : SidFun l) : SidFun (l.filter p) := by
  intro a ha b hb
  exact h a (List.mem_filter.mp ha).1 b (List.mem_filter.mp hb).1

theorem kOf_eq_of_stmt {a b : Merged} (h : a.stmt = b.stmt) : kOf a = kOf b := by
  simp [kOf, h]

theorem newest_ext {l₁ l₂ : List Merged} (hs : SameStmts l₁ l₂) (hf : SidFun l₁) :
    (newest l₁).map (·.stmt) = (newest l₂).map (·.stmt) := by
  cases h1 : newest l₁ with
  | none =>
    cases h2 : newest l₂ with
    | none => rfl
    | some m2 =>
      obtain ⟨hm2, _⟩ := newest_spec h2
      obtain ⟨m, hm, _⟩ := (hs m2.stmt).mpr ⟨m2, hm2, rfl⟩
      simp [newest_none h1] at hm
  | some m1 =>
    obtain ⟨hm1, hmax1⟩ := newest_spec h1
    cases h2 : newest l₂ with
    | none =>
      have := newest_none h2
      obtain ⟨m, hm, _⟩ := (hs m1.stmt).mp ⟨m1, hm1, rfl⟩
      simp [this] at hm
    | some m2 =>
      obtain ⟨hm2, hmax2⟩ := newest_spec h2
      obtain ⟨x, hx, hxe⟩ := (hs m2.stmt).mpr ⟨m2, hm2, rfl⟩
      obtain ⟨y, hy, hye⟩ := (hs m1.stmt).mp ⟨m1, hm1, rfl⟩
      have n1 : ¬ newer m2 m1 = true := by
        have := hmax1 x hx
        rwa [newer_iff, ← kOf_eq_of_stmt hxe, ← newer_iff]
      have n2 : ¬ newer m1 m2 = true := by
        have := hmax2 y hy
        rwa [newer_iff, ← kOf_eq_of_stmt hye, ← newer_iff]
      rw [newer_iff] at n1 n2
      have hk : kOf m1 = kOf m2 := LexLt.tricho n1 n2
      have hsid : x.stmt.sid = m1.stmt.sid := by
        have : m2.stmt.sid = m1.stmt.sid := (congrArg Prod.snd hk).symm
        rw [hxe, this]
      have := hf x hx m1 hm1 hsid
      simp [hxe] at this
      simp [this]

theorem shreddedIn_ext {l₁ l₂ : List Merged} (hs : SameStmts l₁ l₂) (g : Hash) :
    shreddedIn l₁ g = shreddedIn l₂ g := by
  have key : ∀ {a b : List Merged}, SameStmts a b → shreddedIn a g = true → shreddedIn b g = true := by
    intro a b h ha
    simp only [shreddedIn, List.any_eq_true, Bool.and_eq_true, beq_iff_eq] at ha ⊢
    obtain ⟨m, hm, h1, h2⟩ := ha
    obtain ⟨m', hm', he⟩ := (h m.stmt).mp ⟨m, hm, rfl⟩
    exact ⟨m', hm', by rw [he]; exact h1, by rw [he]; exact h2⟩
  have back : SameStmts l₂ l₁ := fun st => (hs st).symm
  cases h1 : shreddedIn l₁ g <;> cases h2 : shreddedIn l₂ g
  · rfl
  · have := key back h2; simp [h1] at this
  · have := key hs h1; simp [h2] at this
  · rfl

theorem entryOf_ext {ms₁ ms₂ : List Merged} (hs : SameStmts ms₁ ms₂) (hf : SidFun ms₁)
    (gk : Hash × String) : entryOf ms₁ gk = entryOf ms₂ gk := by
  have hsh := shreddedIn_ext hs gk.1
  have hw : SameStmts (writesOf ms₁ gk.1 gk.2) (writesOf ms₂ gk.1 gk.2) :=
    hs.filter (fun st => st.graph == gk.1 && st.op.key == some gk.2)
  have hwf : SidFun (writesOf ms₁ gk.1 gk.2) := hf.filter _
  have ho : SameStmts ((writesOf ms₁ gk.1 gk.2).filter (·.stmt.origin == .owner))
      ((writesOf ms₂ gk.1 gk.2).filter (·.stmt.origin == .owner)) :=
    hw.filter (fun st => st.origin == .owner)
  have hof : SidFun ((writesOf ms₁ gk.1 gk.2).filter (·.stmt.origin == .owner)) := hwf.filter _
  have e1 := newest_ext ho hof
  have e2 := newest_ext hw hwf
  unfold entryOf
  rw [hsh]
  split
  · rfl
  · dsimp only
    cases h1 : newest ((writesOf ms₁ gk.1 gk.2).filter (·.stmt.origin == .owner)) <;>
    cases h2 : newest ((writesOf ms₂ gk.1 gk.2).filter (·.stmt.origin == .owner))
    · simp only [h1, h2] at e1 ⊢
      cases h3 : newest (writesOf ms₁ gk.1 gk.2) <;> cases h4 : newest (writesOf ms₂ gk.1 gk.2) <;>
        simp_all
    · simp [h1, h2] at e1
    · simp [h1, h2] at e1
    · simp only [h1, h2, Option.map_some, Option.some.injEq] at e1 ⊢
      rw [e1]

theorem mem_keysOf {ms : List Merged} {gk : Hash × String} :
    gk ∈ keysOf ms ↔ ∃ m ∈ ms, m.stmt.graph = gk.1 ∧ m.stmt.op.key = some gk.2 := by
  unfold keysOf
  rw [mem_dedupKeys, List.mem_filterMap]
  constructor
  · rintro ⟨m, hm, h⟩
    obtain ⟨k, hk, rfl⟩ := Option.map_eq_some_iff.mp h
    exact ⟨m, hm, rfl, hk⟩
  · rintro ⟨m, hm, h1, h2⟩
    refine ⟨m, hm, ?_⟩
    rw [h2, Option.map_some, h1]

theorem keysOf_ext {ms₁ ms₂ : List Merged} (hs : SameStmts ms₁ ms₂) (gk : Hash × String) :
    gk ∈ keysOf ms₁ ↔ gk ∈ keysOf ms₂ := by
  rw [mem_keysOf, mem_keysOf]
  constructor
  · rintro ⟨m, hm, h⟩
    obtain ⟨m', hm', he⟩ := (hs m.stmt).mp ⟨m, hm, rfl⟩
    exact ⟨m', hm', by rw [he]; exact h⟩
  · rintro ⟨m, hm, h⟩
    obtain ⟨m', hm', he⟩ := (hs m.stmt).mpr ⟨m, hm, rfl⟩
    exact ⟨m', hm', by rw [he]; exact h⟩

theorem resolve_ext {ms₁ ms₂ : List Merged} (hs : SameStmts ms₁ ms₂) (hf : SidFun ms₁) :
    resolve ms₁ = resolve ms₂ := by
  unfold resolve
  rw [sortedKeys_ext (keysOf_ext hs), show entryOf ms₁ = entryOf ms₂ from funext (entryOf_ext hs hf)]

end Credenza.Sync
