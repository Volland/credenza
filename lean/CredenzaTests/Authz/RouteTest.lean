/- Model unit tests (Route): `#guard` checks of the authorization model. Not a verified module. -/
import CredenzaTests.Authz.Check

open Credenza.Authz Oracle Oracle.Scenarios

-- scenario: Relay never projects owner-custody messages / Message sealed to the owner
#guard check "authorization-model/Relay never projects owner-custody messages/Message sealed to the owner"

-- scenario: Relay never projects owner-custody messages / Owner-custody path sealed to the node
#guard check "authorization-model/Relay never projects owner-custody messages/Owner-custody path sealed to the node"

-- scenario: Relay never projects owner-custody messages / Node-custody message at the relay
#guard check "authorization-model/Relay never projects owner-custody messages/Node-custody message at the relay"
