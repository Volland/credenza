/-
One recorded case per authorization-model scenario (differential-oracle "Scenario corpus").
The case id is `authorization-model/<Requirement>/<Scenario>`; a scenario with several cases adds
`#2`, `#3`. `lake exe cz-oracle --emit-corpus` writes them as `lean/oracle/cases/authorization-model.jsonl`
and `CredenzaTests` checks each expected result with `#guard`.
-/
import Oracle.Case

namespace Oracle.Scenarios
open Credenza.Authz

/-! ## The world -/

def alice : Vid := "alice"   -- the owner
def bob : Vid := "bob"
def carol : Vid := "carol"
def dave : Vid := "dave"
def mallory : Vid := "mallory"
def agent : Vid := "bob-agent"
def node : Vid := "node"
def P : Hash := "P1"

def win (start : Time) (stop : Option Time := none) : Window := ⟨start, stop⟩

def scope (path : List String) (actions : List Action) (depth : Nat) (window : Window := win 0)
    (condition : Cond := .always) (filter : Filter := .any) (history : Bool := false)
    (protocol : Hash := P) : Scope :=
  { protocol, path, actions, window, depth, history, condition, filter }

def dg (id issuer grantee : String) (sc : Scope) (parent : Option Hash := none)
    (proofOk : Bool := true) : Grant :=
  { id, kind := .delegation, issuer, grantee, scope := sc, parent, proofOk }

def rg (id issuer grantee : String) (sc : Scope) (parent : Option Hash := none) : Grant :=
  { id, kind := .relay, issuer, grantee, scope := sc, parent, proofOk := true }

def anyoneCan (as : List Action) : ActionRule := ⟨.anyone, as⟩

def proto : Protocol :=
  { hash := P, rules := [
    ⟨["post"], .node, [anyoneCan [.create]]⟩,
    ⟨["thread"], .node, [anyoneCan [.create]]⟩,
    ⟨["thread", "reply"], .node, [⟨.recipient ["thread"], [.create]⟩]⟩,
    ⟨["diary"], .owner, []⟩,
    ⟨["doc"], .node, []⟩,
    ⟨["multi"], .node, [⟨.role ["nobody"], [.create]⟩, anyoneCan [.read], anyoneCan [.create],
      ⟨.author ["x"], [.create]⟩, anyoneCan [.create]]⟩] }

def threadRec : Record :=
  { id := "t1", protocol := P, path := ["thread"], author := alice, recipient := some bob,
    parent := none, addedAt := 5 }

def world : State :=
  { owner := alice, protocols := [proto], grants := [], revoked := [], records := [threadRec],
    relationships := [bob, carol, dave, agent, node], facts := [], maxDepth := 3 }

def msg (author sender : Vid) (path : List String) (action : Action := .create)
    (grant : Option Hash := none) (time : Time := 10) (sigOk : Bool := true)
    (sealedTo : Custody := .node) (protocol : Hash := P) (recipient : Option Vid := none)
    (parent : Option Hash := none) : Message :=
  { author, sender, sealedTo, protocol, path, action, recipient, parent, grant, «at» := time,
    authorSigOk := sigOk }

/-- A three-link chain alice → bob → carol → dave on `doc`. -/
def g1 : Grant := dg "g1" alice bob (scope [] [.create, .read] 3)
def g2 : Grant := dg "g2" bob carol (scope ["doc"] [.create] 2) (parent := some "g1")
def g3 : Grant := dg "g3" carol dave (scope ["doc"] [.create] 1) (parent := some "g2")
def chain3 : State := { world with grants := [g1, g2, g3] }

def withGrants (gs : List Grant) : State := { world with grants := gs }

/-! ## The grantee view world -/

def v1 : Grant := dg "v1" alice bob (scope [] [.read] 2 (win 0 (some 100)))
def v2 : Grant := dg "v2" bob carol (scope [] [.read] 1 (win 20 (some 90))) (parent := some "v1")
def v1h : Grant := { v1 with scope := { v1.scope with history := true } }
def v2h : Grant := { v2 with scope := { v2.scope with history := true } }
def v2w : Grant := { v2 with scope := { v2.scope with actions := [.create] } }
def rec9 : Record :=
  { id := "r9", protocol := P, path := ["post"], author := alice, recipient := none, parent := none,
    addedAt := 10 }

/-! ## Scenarios -/

/-- A scenario case and the result the spec requires. -/
structure Scenario where
  id : String
  case : Case
  want : Result

def am (req sc : String) : String := s!"authorization-model/{req}/{sc}"

def dec (req sc : String) (s : State) (p : Policy) (m : Message) (d : Decision) (wf := true) :
    Scenario := ⟨am req sc, .decide s p m, .decision d wf⟩

def refuseA (rule : String) : Decision := .refuse .admission rule

def scenarios : List Scenario := [
  -- Relationship required before admission
  dec "Relationship required before admission" "Stranger writes to a path anyone may create"
    world [] (msg mallory mallory ["post"]) (.refuse .envelope "relationship-required"),
  dec "Relationship required before admission" "Owner needs no relationship"
    world [] (msg alice alice ["post"]) (.admit .owner),
  -- Envelope rules see only the envelope
  dec "Envelope rules see only the envelope" "Plaintext condition at the envelope"
    world [⟨"r", .envelope, .protocolIs P⟩] (msg bob bob ["post"]) (.refuse .envelope "r") (wf := false),
  dec "Envelope rules see only the envelope" "Same sender, different plaintext"
    { world with facts := [("flagged", bob)] } [⟨"blk", .envelope, .fact "flagged" .sender⟩]
    (msg bob bob ["post"]) (.refuse .envelope "blk"),
  ⟨am "Envelope rules see only the envelope" "Same sender, different plaintext#2",
    .decide { world with facts := [("flagged", bob)] } [⟨"blk", .envelope, .fact "flagged" .sender⟩]
      (msg carol bob ["diary"] (action := .read) (protocol := "P0")),
    .decision (.refuse .envelope "blk") true⟩,
  -- Envelope policy is evaluated first
  dec "Envelope policy is evaluated first" "Blocked sender with a valid grant"
    (withGrants [g1]) [⟨"block-1", .envelope, .senderIn [bob]⟩] (msg bob bob ["doc"] (grant := "g1"))
    (.refuse .envelope "block-1"),
  dec "Envelope policy is evaluated first" "Two denying rules"
    world [⟨"quota", .envelope, .senderIn [bob]⟩, ⟨"block-1", .envelope, .senderIn [bob]⟩]
    (msg bob bob ["post"]) (.refuse .envelope "quota"),
  -- Author signature verified
  dec "Author signature verified" "Forged author"
    world [] (msg bob carol ["post"] (sigOk := false)) (refuseA "author-signature"),
  dec "Author signature verified" "Unverified grant in the chain"
    (withGrants [g1, { g2 with proofOk := false }, g3]) [] (msg dave dave ["doc"] (grant := "g3"))
    (refuseA "no-authority"),
  -- Author bound to sender
  dec "Author bound to sender" "Forwarded message without a relay grant"
    world [] (msg bob carol ["post"]) (refuseA "author-binding"),
  dec "Author bound to sender" "Node forwards under the owner delegation"
    (withGrants [dg "gn" alice node (scope [] [.process] 1)]) [] (msg bob node ["post"])
    (.admit (.protocolAction ["post"] 0)),
  dec "Author bound to sender" "Agent forwards under the author's relay grant"
    (withGrants [rg "r1" bob agent (scope [] [.process] 0)]) [] (msg bob agent ["post"])
    (.admit (.protocolAction ["post"] 0)),
  dec "Author bound to sender" "Relay grant issued by someone else"
    (withGrants [rg "r1" carol agent (scope [] [.process] 0)]) [] (msg bob agent ["post"])
    (refuseA "author-binding"),
  -- Relay grants are single-link
  dec "Relay grants are single-link" "Relay grant with a parent"
    (withGrants [g1, rg "r1" bob agent (scope [] [.process] 0) (parent := some "g1")]) []
    (msg bob agent ["post"]) (refuseA "author-binding"),
  dec "Relay grants are single-link" "Revoked relay grant"
    { withGrants [rg "r1" bob agent (scope [] [.process] 0)] with revoked := [("r1", 50)] } []
    (msg bob agent ["post"] (time := 60)) (refuseA "author-binding"),
  -- Unknown protocol or path is refused
  dec "Unknown protocol or path is refused" "Protocol hash of an older version"
    world [] (msg bob bob ["post"] (protocol := "P0")) (refuseA "unknown-protocol"),
  dec "Unknown protocol or path is refused" "Undeclared path"
    world [] (msg bob bob ["nope"]) (refuseA "unknown-path"),
  -- Protocol action rules match
  dec "Protocol action rules match" "Reply by the thread's recipient"
    world [] (msg bob bob ["thread", "reply"] (parent := some "t1"))
    (.admit (.protocolAction ["thread", "reply"] 0)),
  dec "Protocol action rules match" "Reply by someone else"
    world [] (msg carol carol ["thread", "reply"] (parent := some "t1")) (refuseA "no-authority"),
  -- Admission carries a sound witness
  dec "Admission carries a sound witness" "Protocol rule before grant"
    (withGrants [dg "gm" alice bob (scope ["multi"] [.create] 1)]) [] (msg bob bob ["multi"] (grant := "gm"))
    (.admit (.protocolAction ["multi"] 2)),
  dec "Admission carries a sound witness" "No authority"
    world [] (msg bob bob ["doc"]) (refuseA "no-authority"),
  dec "Admission carries a sound witness" "Relay grant used as authority"
    (withGrants [rg "r1" bob agent (scope [] [.process, .create] 0)]) []
    (msg bob agent ["doc"] (grant := "r1")) (refuseA "no-authority"),
  -- Grant chains attenuate
  dec "Grant chains attenuate" "Widened child scope"
    (withGrants [g1, { g2 with scope := { g2.scope with actions := [.create, .delete] } }]) []
    (msg carol carol ["doc"] (grant := "g2")) (refuseA "no-authority"),
  dec "Grant chains attenuate" "Dropped condition"
    { withGrants [{ g1 with scope := { g1.scope with condition := .fact "kyc" .author } }, g2] with
      facts := [("kyc", carol)] } []
    (msg carol carol ["doc"] (grant := "g2")) (refuseA "no-authority"),
  dec "Grant chains attenuate" "Root not issued by owner"
    (withGrants [{ g1 with issuer := carol }, g2]) [] (msg carol carol ["doc"] (grant := "g2"))
    (refuseA "no-authority"),
  dec "Grant chains attenuate" "Broken issuer link"
    (withGrants [g1, { g2 with issuer := dave }]) [] (msg carol carol ["doc"] (grant := "g2"))
    (refuseA "no-authority"),
  ⟨am "Grant chains attenuate" "History widened by a child",
    .visible (withGrants [v1, v2h]) v2h rec9 50, .visible false⟩,
  -- Grant conditions and filters restrict
  dec "Grant conditions and filters restrict" "Condition not met"
    (withGrants [g1, { g2 with scope := { g2.scope with condition := .fact "kyc" .author } }]) []
    (msg carol carol ["doc"] (grant := "g2")) (refuseA "no-authority"),
  dec "Grant conditions and filters restrict" "Filter excludes the recipient"
    (withGrants [g1, { g2 with scope := { g2.scope with filter := .recipientIn [alice] } }]) []
    (msg carol carol ["doc"] (grant := "g2") (recipient := some bob)) (refuseA "no-authority"),
  -- Delegation depth is bounded
  dec "Delegation depth is bounded" "Cyclic parent links"
    (withGrants [dg "gA" alice bob (scope [] [.create] 2) (parent := some "gB"),
      dg "gB" alice bob (scope [] [.create] 3) (parent := some "gA")]) []
    (msg bob bob ["doc"] (grant := "gA")) (refuseA "no-authority"),
  -- Grant validity is judged at node time
  dec "Grant validity is judged at node time" "Expired grant"
    (withGrants [g1, { g2 with scope := { g2.scope with window := win 0 (some 30) } }]) []
    (msg carol carol ["doc"] (grant := "g2") (time := 30)) (refuseA "no-authority"),
  dec "Grant validity is judged at node time" "Grant not yet valid"
    (withGrants [g1, { g2 with scope := { g2.scope with window := win 20 } }]) []
    (msg carol carol ["doc"] (grant := "g2") (time := 10)) (refuseA "no-authority"),
  -- Revocation cascades
  dec "Revocation cascades" "Revoked middle link"
    { chain3 with revoked := [("g2", 50)] } [] (msg dave dave ["doc"] (grant := "g3") (time := 60))
    (refuseA "no-authority"),
  dec "Revocation cascades" "Write before revocation"
    { chain3 with revoked := [("g2", 50)] } [] (msg dave dave ["doc"] (grant := "g3") (time := 40))
    (.admit (.grantChain ["g3", "g2", "g1"])),
  -- Policy only restricts
  dec "Policy only restricts" "Rule whose condition always holds"
    world [⟨"all", .admission, .not (.senderIn [])⟩] (msg bob bob ["doc"]) (refuseA "no-authority"),
  dec "Policy only restricts" "Added rule refuses an admission"
    world [⟨"r1", .admission, .always⟩] (msg bob bob ["post"]) (refuseA "r1"),
  -- Refusals name stage and rule
  dec "Refusals name stage and rule" "Admission policy refusal"
    (withGrants [g1]) [⟨"kyc-required", .admission, .not (.fact "kyc" .author)⟩]
    (msg bob bob ["doc"] (grant := "g1")) (refuseA "kyc-required"),
  dec "Refusals name stage and rule" "Post-stage rule never refuses"
    world [⟨"audit", .post, .always⟩] (msg bob bob ["post"]) (.admit (.protocolAction ["post"] 0)),
  -- Relay never projects owner-custody messages
  ⟨am "Relay never projects owner-custody messages" "Message sealed to the owner",
    .route .relay world [] (msg bob bob ["anything"] (protocol := "PX") (sealedTo := .owner)),
    .outcome .receiptOnly⟩,
  ⟨am "Relay never projects owner-custody messages" "Owner-custody path sealed to the node",
    .route .relay world [] (msg bob bob ["diary"]), .outcome .receiptOnly⟩,
  ⟨am "Relay never projects owner-custody messages" "Node-custody message at the relay",
    .route .relay world [] (msg bob bob ["post"]), .outcome (.projected (.protocolAction ["post"] 0))⟩,
  -- Grantee view is clipped to grant start
  ⟨am "Grantee view is clipped to grant start" "Record older than the grant",
    .visible (withGrants [v1, v2]) v2 rec9 50, .visible false⟩,
  ⟨am "Grantee view is clipped to grant start" "History grant",
    .visible (withGrants [v1h, v2h]) v2h rec9 50, .visible true⟩,
  ⟨am "Grantee view is clipped to grant start" "Revoked parent",
    .visible { withGrants [v1h, v2h] with revoked := [("v1", 30)] } v2h rec9 35, .visible false⟩,
  ⟨am "Grantee view is clipped to grant start" "Expired grant",
    .visible (withGrants [v1h, v2h]) v2h rec9 90, .visible false⟩,
  ⟨am "Grantee view is clipped to grant start" "Grant without read",
    .visible (withGrants [v1, v2w]) v2w rec9 50, .visible false⟩
]

/-- The `Machine-checked` and `Differential` scenarios of each requirement reuse the case of the
requirement's first scenario, so every scenario of the spec has a case named after it. -/
def theoremScenarios : List (String × String × String) := [
  ("Relationship required before admission", "Machine-checked stranger refusal", "Differential stranger refusal"),
  ("Envelope rules see only the envelope", "Machine-checked envelope observability", "Differential envelope observability"),
  ("Envelope policy is evaluated first", "Machine-checked envelope precedence", "Differential envelope precedence"),
  ("Author signature verified", "Machine-checked authenticated admission", "Differential authenticated admission"),
  ("Author bound to sender", "Machine-checked author binding", "Differential author binding"),
  ("Relay grants are single-link", "Machine-checked relay grant validity", "Differential relay grant validity"),
  ("Unknown protocol or path is refused", "Machine-checked unknown protocol and path", "Differential unknown protocol and path"),
  ("Protocol action rules match", "Machine-checked action rule semantics", "Differential action rules"),
  ("Admission carries a sound witness", "Machine-checked witness soundness", "Differential witness choice"),
  ("Grant chains attenuate", "Machine-checked attenuation", "Differential chain validity"),
  ("Grant conditions and filters restrict", "Machine-checked grant restrictions", "Differential grant restrictions"),
  ("Delegation depth is bounded", "Machine-checked depth bound", "Differential depth bound"),
  ("Grant validity is judged at node time", "Machine-checked window", "Differential window"),
  ("Revocation cascades", "Machine-checked revocation", "Differential revocation"),
  ("Policy only restricts", "Machine-checked restrict-only", "Differential restrict-only"),
  ("Refusals name stage and rule", "Machine-checked closed refusal reasons", "Differential refusal reasons"),
  ("Relay never projects owner-custody messages", "Machine-checked custody", "Differential custody routing"),
  ("Grantee view is clipped to grant start", "Machine-checked view clipping", "Differential view")]

/-! ## hybrid-signatures: acceptance (m0-hybrid-crypto) -/

section
open Credenza.Crypto (CompositeCheck PqClass Check Proof Strength Failure)

def hs (req sc : String) : String := s!"hybrid-signatures/{req}/{sc}"

def eddsa (c : Check := .verified) : Proof := ⟨"eddsa-rdfc-2022", .classical, c⟩
def mldsa (c : Check := .verified) : Proof := ⟨"ml-dsa-65", .postQuantum, c⟩
def unknownSuite : Proof := ⟨"x-unknown-suite", .postQuantum, .unsupported⟩

def comp (req sc : String) (ed ml : Bool) (want : Bool) : Scenario :=
  ⟨hs req sc, .acceptComposite ⟨ed, ml⟩, .accepted want⟩

def inb (req sc : String) (r : Strength) (ps : List Proof) (want : Except Failure Strength) : Scenario :=
  ⟨hs req sc, .acceptInbound r ps, .inbound want⟩

def cryptoScenarios : List Scenario := [
  -- Both halves must verify (model level: the half checks of a decoded signature)
  comp "Both halves must verify" "Corrupted classical half" false true false,
  comp "Both halves must verify" "Corrupted post-quantum half" true false false,
  -- Failing proofs reject the set
  inb "Failing proofs reject the set" "Broken post-quantum proof next to a valid classical one"
    .classical [eddsa, mldsa .failed] (.error .signatureInvalid),
  inb "Failing proofs reject the set" "Broken post-quantum proof next to a valid classical one#2"
    .postQuantum [eddsa, mldsa .failed] (.error .signatureInvalid),
  inb "Failing proofs reject the set" "Broken post-quantum proof next to a valid classical one#3"
    .hybrid [eddsa, mldsa .failed] (.error .signatureInvalid),
  inb "Failing proofs reject the set" "Unsupported suite ignored"
    .classical [eddsa, unknownSuite] (.ok .classical),
  inb "Failing proofs reject the set" "Unsupported suite ignored#2" .classical [eddsa] (.ok .classical),
  inb "Failing proofs reject the set" "Only unsupported proofs"
    .classical [unknownSuite, { unknownSuite with cls := .classical }] (.error .noVerifiedProof),
  -- Proof strength of inbound proofs
  inb "Proof strength of inbound proofs" "Classical credential under a hybrid requirement"
    .hybrid [eddsa] (.error .proofTooWeak),
  inb "Proof strength of inbound proofs" "Classical credential under a hybrid requirement#2"
    .classical [eddsa] (.ok .classical),
  inb "Proof strength of inbound proofs" "Post-quantum only under a hybrid requirement"
    .hybrid [mldsa] (.error .proofTooWeak),
  -- Acceptance cases in the oracle
  inb "Acceptance cases in the oracle" "Missing acceptance bucket" .classical [] (.error .noVerifiedProof)]

def cryptoTheoremScenarios : List (String × String × String) := [
  ("Both halves must verify", "Machine-checked composite acceptance", "Differential composite acceptance"),
  ("Failing proofs reject the set", "Machine-checked failing proofs", "Differential failing proofs"),
  ("Proof strength of inbound proofs", "Machine-checked strength order", "Differential strength classification")]

end

/-- Copies of a requirement's first case under the ids of its theorem scenarios. -/
def theoremCopies (base : List Scenario) (idOf : String → String → String)
    (ts : List (String × String × String)) : List Scenario :=
  ts.flatMap fun (req, mc, diff) =>
    match base.find? (·.id.startsWith (idOf req "")) with
    | some sc => [{ sc with id := idOf req mc }, { sc with id := idOf req diff }]
    | none => []

/-- Every corpus case: each capability's scenarios, then one case for each theorem scenario. -/
def corpus : List Scenario :=
  scenarios ++ theoremCopies scenarios am theoremScenarios ++
  cryptoScenarios ++ theoremCopies cryptoScenarios hs cryptoTheoremScenarios

def find (id : String) : Option Scenario := (scenarios ++ cryptoScenarios).find? (·.id == id)

end Oracle.Scenarios
