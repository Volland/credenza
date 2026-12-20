/- Seeded violation `axiom-set`: a theorem depending on `Lean.ofReduceBool`. -/
def Fixture.OfReduceBool.yes : Bool := true
theorem Fixture.OfReduceBool.thm : Fixture.OfReduceBool.yes = true :=
  Lean.ofReduceBool Fixture.OfReduceBool.yes true rfl
