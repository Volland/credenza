/- Model unit tests (Chain): `#guard` checks of the authorization model. Not a verified module. -/
import CredenzaTests.Authz.Check

open Credenza.Authz Oracle Oracle.Scenarios

-- scenario: Grant chains attenuate / Widened child scope
#guard check "authorization-model/Grant chains attenuate/Widened child scope"

-- scenario: Grant chains attenuate / Dropped condition
#guard check "authorization-model/Grant chains attenuate/Dropped condition"

-- scenario: Grant chains attenuate / Root not issued by owner
#guard check "authorization-model/Grant chains attenuate/Root not issued by owner"

-- scenario: Grant chains attenuate / Broken issuer link
#guard check "authorization-model/Grant chains attenuate/Broken issuer link"

-- scenario: Grant chains attenuate / History widened by a child
#guard check "authorization-model/Grant chains attenuate/History widened by a child"
#guard Scope.withinB v2h.scope v1.scope = false
#guard Scope.withinB v2h.scope v1h.scope = true

-- scenario: Grant conditions and filters restrict / Condition not met
#guard check "authorization-model/Grant conditions and filters restrict/Condition not met"

-- scenario: Grant conditions and filters restrict / Filter excludes the recipient
#guard check "authorization-model/Grant conditions and filters restrict/Filter excludes the recipient"

-- scenario: Delegation depth is bounded / Cyclic parent links
#guard check "authorization-model/Delegation depth is bounded/Cyclic parent links"

-- scenario: Grant validity is judged at node time / Expired grant
#guard check "authorization-model/Grant validity is judged at node time/Expired grant"

-- scenario: Grant validity is judged at node time / Grant not yet valid
#guard check "authorization-model/Grant validity is judged at node time/Grant not yet valid"

-- scenario: Revocation cascades / Revoked middle link
#guard check "authorization-model/Revocation cascades/Revoked middle link"

-- scenario: Revocation cascades / Write before revocation
#guard check "authorization-model/Revocation cascades/Write before revocation"

#guard resolve (withGrants [dg "gA" alice bob (scope [] [.create] 2) (parent := some "gB"),
  dg "gB" alice bob (scope [] [.create] 3) (parent := some "gA")]) "gA" = none
#guard chainValidB { chain3 with revoked := [("g2", 50)] } (msg dave dave ["doc"] (grant := "g3") (time := 60))
  [g3, g2, g1] = false
#guard chainValidB chain3 (msg dave dave ["doc"] (grant := "g3") (time := 60)) [g3, g2, g1] = true
-- "Write before revocation": the same message gets the same decision before and after the revocation
#guard decide chain3 [] (msg dave dave ["doc"] (grant := "g3") (time := 40)) ==
  decide { chain3 with revoked := [("g2", 50)] } [] (msg dave dave ["doc"] (grant := "g3") (time := 40))
