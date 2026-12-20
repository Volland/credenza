/- Model unit tests (Types): decidable equality. -/
import CredenzaTests.Authz.Check

open Credenza.Authz Oracle.Scenarios

-- two messages that differ only in `sealedTo` are different
#guard msg bob bob ["post"] != msg bob bob ["post"] (sealedTo := .owner)
#guard msg bob bob ["post"] == msg bob bob ["post"]
