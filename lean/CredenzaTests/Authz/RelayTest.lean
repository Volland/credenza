/- Model unit tests (Relay): `#guard` checks of the authorization model. Not a verified module. -/
import CredenzaTests.Authz.Check

open Credenza.Authz Oracle Oracle.Scenarios

-- scenario: Author bound to sender / Forwarded message without a relay grant
#guard check "authorization-model/Author bound to sender/Forwarded message without a relay grant"

-- scenario: Author bound to sender / Node forwards under the owner delegation
#guard check "authorization-model/Author bound to sender/Node forwards under the owner delegation"

-- scenario: Author bound to sender / Agent forwards under the author's relay grant
#guard check "authorization-model/Author bound to sender/Agent forwards under the author's relay grant"

-- scenario: Author bound to sender / Relay grant issued by someone else
#guard check "authorization-model/Author bound to sender/Relay grant issued by someone else"

-- scenario: Relay grants are single-link / Relay grant with a parent
#guard check "authorization-model/Relay grants are single-link/Relay grant with a parent"

-- scenario: Relay grants are single-link / Revoked relay grant
#guard check "authorization-model/Relay grants are single-link/Revoked relay grant"

#guard relayOkB (withGrants [rg "r1" carol agent (scope [] [.process] 0)]) (msg bob agent ["post"]) = false
#guard relayOkB (withGrants [rg "r1" bob agent (scope [] [.process] 0)]) (msg bob agent ["post"]) = true
