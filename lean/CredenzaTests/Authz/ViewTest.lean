/- Model unit tests (View): `#guard` checks of the authorization model. Not a verified module. -/
import CredenzaTests.Authz.Check

open Credenza.Authz Oracle Oracle.Scenarios

-- scenario: Grantee view is clipped to grant start / Record older than the grant
#guard check "authorization-model/Grantee view is clipped to grant start/Record older than the grant"

-- scenario: Grantee view is clipped to grant start / History grant
#guard check "authorization-model/Grantee view is clipped to grant start/History grant"

-- scenario: Grantee view is clipped to grant start / Revoked parent
#guard check "authorization-model/Grantee view is clipped to grant start/Revoked parent"

-- scenario: Grantee view is clipped to grant start / Expired grant
#guard check "authorization-model/Grantee view is clipped to grant start/Expired grant"

-- scenario: Grantee view is clipped to grant start / Grant without read
#guard check "authorization-model/Grantee view is clipped to grant start/Grant without read"
