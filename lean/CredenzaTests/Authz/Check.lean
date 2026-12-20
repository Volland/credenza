/- Shared helper for the model unit tests. -/
import Oracle.Scenarios

namespace Oracle.Scenarios

/-- The scenario's case gives the result the spec requires. -/
def check (id : String) : Bool :=
  match find id with
  | some sc => sc.case.run == sc.want
  | none => false

end Oracle.Scenarios
