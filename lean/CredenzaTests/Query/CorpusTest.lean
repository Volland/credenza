/- Every record-queries corpus case gives its required result, ids are unique, and the codec
round-trips every case and result. -/
import Oracle.QueryScenarios
import Oracle.Json

open Lean (Json toJson fromJson?)
open Credenza.Query Oracle Oracle.QueryScenarios

#guard scenarios.all fun sc => sc.case.run == sc.want
#guard (scenarios.map (·.id)).eraseDups.length == scenarios.length

def roundTrip (sc : Scenarios.Scenario) : Bool :=
  match Json.parse (caseJson sc.id sc.case).compress with
  | .error _ => false
  | .ok j => match Case.fromJson? j with
    | .ok c => c == sc.case
    | .error _ => false

def rt {α : Type} [Lean.ToJson α] [Lean.FromJson α] [BEq α] (x : α) : Bool :=
  match Json.parse (toJson x).compress with
  | .ok j => match (fromJson? j : Except String α) with
    | .ok y => y == x
    | .error _ => false
  | .error _ => false

#guard scenarios.all roundTrip
#guard rt (QFilter.or (.and (.attrEq "k" "v") (.recipientIn ["a"])) (.not (.protocolIs "P")))
#guard rt [Response.bindings [[("x", "1")]], .error (.budgetExceeded .steps), .error .noAuthority,
  .row eAlbum, page [eCred] 1 (some ⟨15, "rCred"⟩)]
#guard rt [Req.named "P" "q" [("a", "b")], .read "r", .query (qr (cursor := some ⟨1, "x"⟩))]
#guard rt [Ev.admit eGone, .revoke "g" 3]
#guard rt [Out.deliver "r", .ended "grant-revoked"]
def nq : NamedQuery :=
  { hash := "h", protocol := "P", params := ["p"], pattern := [(.var "s", .iri "p", .param "p")],
    filters := [(.var "s", .lit "x")], project := ["s"], orderBy := ["s"], limit := 5,
    budget := ⟨1, 2, 3⟩ }

#guard rt nq
