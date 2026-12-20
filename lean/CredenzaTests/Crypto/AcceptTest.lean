/- Acceptance scenarios of hybrid-signatures, on the cases of `Oracle.Scenarios.cryptoScenarios`. -/
import CredenzaTests.Authz.Check

open Oracle.Scenarios

-- scenario: Both halves must verify / Corrupted classical half
#guard check (hs "Both halves must verify" "Corrupted classical half")
-- scenario: Both halves must verify / Corrupted post-quantum half
#guard check (hs "Both halves must verify" "Corrupted post-quantum half")
-- scenario: Failing proofs reject the set / Broken post-quantum proof next to a valid classical one
#guard ["", "#2", "#3"].all fun n =>
  check (hs "Failing proofs reject the set" ("Broken post-quantum proof next to a valid classical one" ++ n))
-- scenario: Failing proofs reject the set / Unsupported suite ignored
#guard check (hs "Failing proofs reject the set" "Unsupported suite ignored") &&
  check (hs "Failing proofs reject the set" "Unsupported suite ignored#2")
-- scenario: Failing proofs reject the set / Only unsupported proofs
#guard check (hs "Failing proofs reject the set" "Only unsupported proofs")
-- scenario: Proof strength of inbound proofs / Classical credential under a hybrid requirement
#guard check (hs "Proof strength of inbound proofs" "Classical credential under a hybrid requirement") &&
  check (hs "Proof strength of inbound proofs" "Classical credential under a hybrid requirement#2")
-- scenario: Proof strength of inbound proofs / Post-quantum only under a hybrid requirement
#guard check (hs "Proof strength of inbound proofs" "Post-quantum only under a hybrid requirement")
-- scenario: Acceptance cases in the oracle / Missing acceptance bucket
#guard check (hs "Acceptance cases in the oracle" "Missing acceptance bucket")
#guard cryptoScenarios.length == 12
