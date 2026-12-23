/- Model unit tests (record-queries): one `#guard` per scenario that is neither `Machine-checked`
nor `Differential` (m1-records-api task 2.5). Not a verified module. -/
import Oracle.QueryScenarios

open Credenza.Authz Credenza.Query Oracle Oracle.QueryScenarios

-- scenario: Query results are visible to the caller / Record outside the grant's path
#guard check "record-queries/Query results are visible to the caller/Record outside the grant's path"
  && check "record-queries/Query results are visible to the caller/Record outside the grant's path#2"

-- scenario: Every visible match is returned / Empty view
#guard check "record-queries/Every visible match is returned/Empty view"

-- scenario: Read hides existence / Invisible versus nonexistent
#guard check "record-queries/Read hides existence/Invisible versus nonexistent"
  && check "record-queries/Read hides existence/Invisible versus nonexistent#2"
  && respond s1 bobP (.read "rDiary") 20 == respond s1 bobP (.read "rZ") 20

-- scenario: Responses depend only on the grantee view / Count does not leak
#guard check "record-queries/Responses depend only on the grantee view/Count does not leak"

-- scenario: Pagination is stable under appends / Tampered cursor
#guard check "record-queries/Pagination is stable under appends/Tampered cursor"

-- scenario: Valid time selects with asOf / Credential valid on a date
#guard check "record-queries/Valid time selects with asOf/Credential valid on a date"
  && check "record-queries/Valid time selects with asOf/Credential valid on a date#2"

-- scenario: Transaction-time travel never revives access / Revoked grantee looks into the past
#guard check "record-queries/Transaction-time travel never revives access/Revoked grantee looks into the past"

-- scenario: Revocation ends query access / Parent revoked
#guard check "record-queries/Revocation ends query access/Parent revoked"
  && check "record-queries/Revocation ends query access/Parent revoked#2"

-- scenario: Subscriptions deliver exactly the visible admissions / Revocation closes the stream
#guard check "record-queries/Subscriptions deliver exactly the visible admissions/Revocation closes the stream"

-- scenario: Subscriptions deliver exactly the visible admissions / Remote subscribers
-- (the model has one event list for local and remote subscribers; remote delivery is m2-mailbox)
#guard check "record-queries/Subscriptions deliver exactly the visible admissions/Remote subscribers"

-- scenario: Invalid requests are rejected before evaluation / Limit out of range
#guard check "record-queries/Invalid requests are rejected before evaluation/Limit out of range"
  && check "record-queries/Invalid requests are rejected before evaluation/Limit out of range#2"
