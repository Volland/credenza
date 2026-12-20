/- Model unit tests (Cond): `#guard` checks of the authorization model. Not a verified module. -/
import CredenzaTests.Authz.Check

open Credenza.Authz Oracle Oracle.Scenarios

-- scenario: Envelope rules see only the envelope / Plaintext condition at the envelope
#guard check "authorization-model/Envelope rules see only the envelope/Plaintext condition at the envelope"

-- scenario: Envelope rules see only the envelope / Same sender, different plaintext
#guard check "authorization-model/Envelope rules see only the envelope/Same sender, different plaintext"

#guard Policy.wf [⟨"r", .envelope, .protocolIs "h"⟩] = false
#guard condWithin (.and (.fact "kyc" .author) .always) (.fact "kyc" .author) = true
#guard condWithin .always (.fact "kyc" .author) = false
-- the two messages of "Same sender, different plaintext" get the same envelope outcome
#guard envelopeOutcome { world with facts := [("flagged", bob)] } [⟨"blk", .envelope, .fact "flagged" .sender⟩]
    (msg bob bob ["post"]) ==
  envelopeOutcome { world with facts := [("flagged", bob)] } [⟨"blk", .envelope, .fact "flagged" .sender⟩]
    (msg carol bob ["diary"] (action := .read) (protocol := "P0"))
