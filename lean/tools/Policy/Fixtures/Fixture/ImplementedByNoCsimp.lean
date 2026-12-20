/- Seeded violation `override-csimp`: `implemented_by` with no `@[csimp]` theorem. -/
def Fixture.ImplementedByNoCsimp.fast (n : Nat) : Nat := n
@[implemented_by Fixture.ImplementedByNoCsimp.fast]
def Fixture.ImplementedByNoCsimp.slow (n : Nat) : Nat := n + 0
