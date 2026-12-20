/- Model unit tests (Actions): `#guard` checks of the authorization model. Not a verified module. -/
import CredenzaTests.Authz.Check

open Credenza.Authz Oracle Oracle.Scenarios

-- scenario: Protocol action rules match / Reply by the thread's recipient
#guard check "authorization-model/Protocol action rules match/Reply by the thread's recipient"

-- scenario: Protocol action rules match / Reply by someone else
#guard check "authorization-model/Protocol action rules match/Reply by someone else"

#guard (proto.rules[2]?).bind (firstActionMatch world · (msg bob bob ["thread", "reply"] (parent := some "t1"))) = some 0
#guard (proto.rules[2]?).bind (firstActionMatch world · (msg carol carol ["thread", "reply"] (parent := some "t1"))) = none
