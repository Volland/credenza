/- The oracle codec round-trips every case of the corpus, through text, and every constructor. -/
import CredenzaTests.Authz.Check
import Oracle.Json

open Lean (Json toJson fromJson?)
open Credenza.Authz Oracle Oracle.Scenarios

def roundTrip (sc : Scenario) : Bool :=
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

#guard corpus.all roundTrip
#guard rt (msg bob bob ["post"] (sealedTo := .owner) (recipient := some alice) (parent := some "t1"))
#guard rt (Cond.and (.or (.actionIs .query) (.not (.senderIn ["a"]))) (.fact "kyc" .author))
#guard rt (Filter.or (.and (.authorIn ["a"]) (.pathUnder ["x"])) (.not (.recipientIn [])))
#guard rt [Who.anyone, .author ["a"], .recipient ["b"], .role ["c"]]
#guard rt [Action.create, .read, .update, .delete, .query, .subscribe, .process]
#guard rt [Decision.admit (.grantChain ["g"]), .admit .owner, .refuse .post "r"]
#guard rt [Outcome.receiptOnly, .projected (.protocolAction ["p"] 3), .refused .envelope "x"]
#guard rt { world with revoked := [("g", 4)], facts := [("kyc", "bob")] }
#guard rt (rg "r1" bob agent (scope [] [.process] 0) (parent := some "g1"))
-- a decode error names the field
#guard match (fromJson? (Json.mkObj [("start", toJson (1 : Nat)), ("stop", toJson "x")]) : Except String Window) with
  | .error e => e.startsWith "stop"
  | .ok _ => false
