/- Model unit tests (Decide): `#guard` checks of the authorization model. Not a verified module. -/
import CredenzaTests.Authz.Check

open Credenza.Authz Oracle Oracle.Scenarios

-- scenario: Relationship required before admission / Stranger writes to a path anyone may create
#guard check "authorization-model/Relationship required before admission/Stranger writes to a path anyone may create"

-- scenario: Relationship required before admission / Owner needs no relationship
#guard check "authorization-model/Relationship required before admission/Owner needs no relationship"

-- scenario: Envelope policy is evaluated first / Blocked sender with a valid grant
#guard check "authorization-model/Envelope policy is evaluated first/Blocked sender with a valid grant"

-- scenario: Envelope policy is evaluated first / Two denying rules
#guard check "authorization-model/Envelope policy is evaluated first/Two denying rules"

-- scenario: Author signature verified / Forged author
#guard check "authorization-model/Author signature verified/Forged author"

-- scenario: Author signature verified / Unverified grant in the chain
#guard check "authorization-model/Author signature verified/Unverified grant in the chain"

-- scenario: Unknown protocol or path is refused / Protocol hash of an older version
#guard check "authorization-model/Unknown protocol or path is refused/Protocol hash of an older version"

-- scenario: Unknown protocol or path is refused / Undeclared path
#guard check "authorization-model/Unknown protocol or path is refused/Undeclared path"

-- scenario: Admission carries a sound witness / Protocol rule before grant
#guard check "authorization-model/Admission carries a sound witness/Protocol rule before grant"

-- scenario: Admission carries a sound witness / No authority
#guard check "authorization-model/Admission carries a sound witness/No authority"

-- scenario: Admission carries a sound witness / Relay grant used as authority
#guard check "authorization-model/Admission carries a sound witness/Relay grant used as authority"

-- scenario: Policy only restricts / Rule whose condition always holds
#guard check "authorization-model/Policy only restricts/Rule whose condition always holds"

-- scenario: Policy only restricts / Added rule refuses an admission
#guard check "authorization-model/Policy only restricts/Added rule refuses an admission"

-- scenario: Refusals name stage and rule / Admission policy refusal
#guard check "authorization-model/Refusals name stage and rule/Admission policy refusal"

-- scenario: Refusals name stage and rule / Post-stage rule never refuses
#guard check "authorization-model/Refusals name stage and rule/Post-stage rule never refuses"
