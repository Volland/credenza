/-
Hand-written oracle cases for relationships (m2-relay-relationships task 4.1): at least one case
per scenario of `specs/relationships/spec.md`, each with the result the spec and the design's
transition table require, written by hand (never computed by the model). The case id is
`relationships/<Requirement>/<Scenario>`; a scenario with several cases adds `#2`, `#3`.

Together they cover every row of the transition table and every ignore rule at least once.

`lake exe cz-oracle --emit-corpus relationships` writes them with their expected result under
`expect`; the files `lean/oracle/cases/relationships/<kind>.jsonl` hold the lines of each kind,
and `lake exe cz-oracle --check oracle/cases/relationships` runs them through the model.
-/
import Oracle.Scenarios

namespace Oracle.RelationshipScenarios
open Credenza.Authz
open Credenza.Relationship (Book Entry Event Mode Actor Receipt RState)
open Oracle.Scenarios (Scenario)

/-! ## The world -/

def owner : Vid := "did:webvh:owner.example"
def bob : Vid := "did:web:bob.example"
def carol : Vid := "did:web:carol.example"
def dave : Vid := "did:web:dave.example"
def mallory : Vid := "did:web:mallory.example"
def eve : Vid := "did:web:eve.example"
def pairP : Vid := "did:peer:2.Bob-pairwise"
def pairQ : Vid := "did:peer:2.Carol-pairwise"
def pairDeep : Vid := "did:peer:2.Bob-pairwise-nested"

def en (s : RState) (since : Time) (declinedAt : Option Time := none) (outer : Option Vid := none) :
    Entry :=
  { state := s, since, declinedAt, outer }

def bk (entries : List (Vid × Entry)) (mode : Mode := .auto) (nodeMayAccept : Bool := false)
    (blocked : List Vid := []) (cooldown : Time := 10000) : Book :=
  { owner, entries, blocked, mode, nodeMayAccept, cooldown }

def ap (p : Vid) (t : Time) (s : RState) : Receipt := ⟨p, t, .applied s⟩
def ig (p : Vid) (t : Time) (rule : String) : Receipt := ⟨p, t, .ignored rule⟩

def over18 : Mode := .vpGated "over-18"

/-- An `inbox: open` protocol: anyone with a relationship may create. -/
def inboxProtocol : Protocol :=
  ⟨"urn:protocol:inbox", [⟨["inbox"], .node, [⟨.anyone, [.create]⟩]⟩]⟩

/-- The admission state; `relationship-admission` replaces its `relationships` by the book's. -/
def state : State :=
  { owner, protocols := [inboxProtocol], grants := [], revoked := [], records := [],
    relationships := [], facts := [], maxDepth := 4 }

def create (from_ : Vid) (t : Time) : Message :=
  { author := from_, sender := from_, sealedTo := .node, protocol := "urn:protocol:inbox",
    path := ["inbox"], action := .create, recipient := none, parent := none, grant := none,
    «at» := t, authorSigOk := true }

def refused : Decision := .refuse .envelope "relationship-required"

/-! ## Case builders -/

def rid (req sc : String) : String := s!"relationships/{req}/{sc}"

def stp (req sc : String) (b : Book) (h : Actor) (t : Time) (e : Event) (b' : Book) (r : Receipt) :
    Scenario :=
  ⟨rid req sc, .relStep b h t e, .relStep b' r⟩

def trc (req sc : String) (b : Book) (h : Actor) (es : List (Time × Event)) (b' : Book)
    (rs : List Receipt) (acc : List Vid) : Scenario :=
  ⟨rid req sc, .relTrace b h es, .relTrace b' rs acc⟩

def adm (req sc : String) (b : Book) (m : Message) (d : Decision) : Scenario :=
  ⟨rid req sc, .relAdmission b state [] m, .relDecision d⟩

/-! ## Requirement names -/

def R1 := "Relationship state is a closed machine per peer"
def R2 := "Control messages must be authenticated"
def R3 := "An event moves only its own peer"
def R4 := "Outbound requests complete only on the peer's accept"
def R5 := "Inbound requests follow the acceptance mode"
def R6 := "VP-gated acceptance requires a verified presentation"
def R7 := "Pending requests are approved or declined"
def R8 := "Cancel ends a relationship immediately"
def R9 := "Declined peers wait out a cooldown"
def R10 := "Blocked VIDs never reach accepted"
def R11 := "Duplicate control messages are idempotent"
def R12 := "Nested relationships require an accepted outer relationship"
def R13 := "Accepted peers are exactly the admission relationships"
def R14 := "Every relationship event is recorded at node time"

/-! ## Recurring books -/

def bobRequested : Book := bk [(bob, en .requested 100)]
def bobAccepted : Book := bk [(bob, en .accepted 140)]
def bobPending (m : Mode := .ownerApproved) (nodeMayAccept := false) : Book :=
  bk [(bob, en .pending 200)] m nodeMayAccept
def malloryDeclined (m : Mode := .auto) : Book := bk [(mallory, en .declined 1000 (some 1000))] m
def withNested : Book := bk [(pairP, en .accepted 200 none (some bob)), (bob, en .accepted 140)]

/-! ## Scenarios -/

def scenarios : List Scenario := [
  -- Relationship state is a closed machine per peer
  trc R1 "Unknown peer starts at none" (bk []) .owner [] (bk []) [] [],
  adm R1 "Unknown peer starts at none#2" (bk []) (create "did:peer:2.Ez6Mk-a" 10) refused,
  stp R1 "Request from the owner's own VID" (bk []) .owner 10 (.recvRequest owner true none none)
    (bk []) (ig owner 10 "relationship-self"),
  trc R1 "Only listed transitions change state" (bk [] .ownerApproved) .owner
    [(10, .request bob), (20, .recvAccept bob true), (30, .recvRequest carol true none none),
     (40, .decline carol), (50, .cancel bob)]
    (bk [(carol, en .declined 40 (some 40)), (bob, en .cancelled 50)] .ownerApproved)
    [ap bob 10 .requested, ap bob 20 .accepted, ap carol 30 .pending, ap carol 40 .declined,
     ap bob 50 .cancelled] [],
  stp R1 "Machine-checked transitions are closed" (bk []) .owner 10 (.block owner)
    (bk []) (ig owner 10 "relationship-self"),
  stp R1 "Differential single steps" (bk []) .owner 10 (.recvRequest bob true none none)
    (bk [(bob, en .accepted 10)]) (ap bob 10 .accepted),
  -- Control messages must be authenticated
  stp R2 "Forged accept" bobRequested .owner 140 (.recvAccept bob false)
    bobRequested (ig bob 140 "relationship-unauthenticated"),
  stp R2 "Forged cancel cannot end a relationship" bobAccepted .owner 300 (.recvCancel bob false)
    bobAccepted (ig bob 300 "relationship-unauthenticated"),
  stp R2 "Machine-checked unauthenticated messages are inert" (bk []) .owner 10
    (.recvRequest carol false none none) (bk []) (ig carol 10 "relationship-unauthenticated"),
  stp R2 "Differential authentication" bobAccepted .owner 200 (.recvRequest pairP false none (some bob))
    bobAccepted (ig pairP 200 "relationship-unauthenticated"),
  stp R2 "Differential authentication#2" bobAccepted .owner 200 (.recvRequest pairP true none (some bob))
    withNested (ap pairP 200 .accepted),
  -- An event moves only its own peer
  stp R3 "Accept from the wrong VID" bobRequested .owner 140 (.recvAccept carol true)
    bobRequested (ig carol 140 "relationship-no-request"),
  stp R3 "Machine-checked locality" (bk [(carol, en .pending 5), (bob, en .accepted 20)] .ownerApproved)
    .owner 30 (.approve carol .owner)
    (bk [(carol, en .accepted 30), (bob, en .accepted 20)] .ownerApproved) (ap carol 30 .accepted),
  trc R3 "Differential locality"
    (bk [(pairQ, en .accepted 13 none (some carol)), (pairP, en .accepted 12 none (some bob)),
         (carol, en .accepted 11), (bob, en .accepted 10)]) .owner
    [(20, .cancel bob), (21, .recvRequest dave true none none)]
    (bk [(dave, en .accepted 21), (pairQ, en .accepted 13 none (some carol)),
         (pairP, en .cancelled 20 none (some bob)), (carol, en .accepted 11), (bob, en .cancelled 20)])
    [ap bob 20 .cancelled, ap dave 21 .accepted] [dave, pairQ, carol],
  -- Outbound requests complete only on the peer's accept
  stp R4 "Accept completes the request" bobRequested .owner 140 (.recvAccept bob true)
    bobAccepted (ap bob 140 .accepted),
  stp R4 "Crossed requests" (bk [(bob, en .requested 100)] .ownerApproved) .owner 120
    (.recvRequest bob true none none) (bk [(bob, en .accepted 120)] .ownerApproved)
    (ap bob 120 .accepted),
  stp R4 "Unsolicited accept" (bk []) .owner 10 (.recvAccept bob true)
    (bk []) (ig bob 10 "relationship-no-request"),
  stp R4 "Machine-checked acceptance has a cause" (bobPending .ownerApproved true) .node 300
    (.approve bob .node) (bobPending .ownerApproved true)
    (ig bob 300 "relationship-node-not-delegated"),
  trc R4 "Differential outbound handshake" (bk []) .owner
    [(100, .request bob), (110, .recvAccept carol true), (140, .recvAccept bob true),
     (150, .request dave), (160, .recvRequest dave true none none)]
    (bk [(dave, en .accepted 160), (bob, en .accepted 140)])
    [ap bob 100 .requested, ig carol 110 "relationship-no-request", ap bob 140 .accepted,
     ap dave 150 .requested, ap dave 160 .accepted] [dave, bob],
  -- Inbound requests follow the acceptance mode
  stp R5 "Auto acceptance" (bk []) .owner 50 (.recvRequest bob true none none)
    (bk [(bob, en .accepted 50)]) (ap bob 50 .accepted),
  stp R5 "Owner-approved mode queues" (bk [] .ownerApproved) .owner 50 (.recvRequest bob true none none)
    (bk [(bob, en .pending 50)] .ownerApproved) (ap bob 50 .pending),
  stp R5 "Relay without delegation queues" (bk []) .node 50 (.recvRequest bob true none none)
    (bk [(bob, en .pending 50)]) (ap bob 50 .pending),
  stp R5 "Machine-checked acceptance modes" (bk [] .auto true) .node 50 (.recvRequest bob true none none)
    (bk [(bob, en .accepted 50)] .auto true) (ap bob 50 .accepted),
  stp R5 "Differential acceptance modes" (bk [] over18) .node 50 (.recvRequest bob true (some true) none)
    (bk [(bob, en .pending 50)] over18) (ap bob 50 .pending),
  stp R5 "Differential acceptance modes#2" (bk [] .ownerApproved true) .node 50
    (.recvRequest bob true none none) (bk [(bob, en .pending 50)] .ownerApproved true)
    (ap bob 50 .pending),
  -- VP-gated acceptance requires a verified presentation
  stp R6 "Request without a presentation" (bk [] over18) .owner 50 (.recvRequest bob true none none)
    (bk [] over18) (ig bob 50 "relationship-vp-required"),
  stp R6 "Presentation fails the predicate" (bk [] over18) .owner 50
    (.recvRequest bob true (some false) none) (bk [] over18) (ig bob 50 "relationship-vp-invalid"),
  stp R6 "Presentation satisfies the predicate" (bk [] over18) .owner 50
    (.recvRequest bob true (some true) none) (bk [(bob, en .accepted 50)] over18) (ap bob 50 .accepted),
  stp R6 "Machine-checked VP gate" (bk [(bob, en .cancelled 30)] over18) .owner 50
    (.recvRequest bob true none none) (bk [(bob, en .cancelled 30)] over18)
    (ig bob 50 "relationship-vp-required"),
  stp R6 "Differential VP gate" (bk [(bob, en .declined 1000 (some 1000))] over18) .owner 11000
    (.recvRequest bob true (some true) none) (bk [(bob, en .accepted 11000)] over18)
    (ap bob 11000 .accepted),
  -- Pending requests are approved or declined
  stp R7 "Owner approves from a device" (bobPending) .owner 300 (.approve bob .owner)
    (bk [(bob, en .accepted 300)] .ownerApproved) (ap bob 300 .accepted),
  stp R7 "Node approval without delegation" (bobPending .auto) .node 300 (.approve bob .node)
    (bobPending .auto) (ig bob 300 "relationship-node-not-delegated"),
  stp R7 "Decline of an accepted peer" bobAccepted .owner 300 (.decline bob)
    bobAccepted (ig bob 300 "relationship-not-pending"),
  stp R7 "Machine-checked approval authority" (bobPending .auto true) .node 300 (.approve bob .node)
    (bk [(bob, en .accepted 300)] .auto true) (ap bob 300 .accepted),
  stp R7 "Differential approvals" (bobPending) .owner 300 (.decline bob)
    (bk [(bob, en .declined 300 (some 300))] .ownerApproved) (ap bob 300 .declined),
  stp R7 "Differential approvals#2" (bobPending) .owner 300 (.approve carol .owner)
    (bobPending) (ig carol 300 "relationship-not-pending"),
  stp R7 "Differential approvals#3" (bk [(bob, en .pending 200)] .ownerApproved (blocked := [bob]))
    .owner 300 (.approve bob .owner) (bk [(bob, en .pending 200)] .ownerApproved (blocked := [bob]))
    (ig bob 300 "relationship-blocked"),
  -- Cancel ends a relationship immediately
  adm R8 "Peer cancels, then writes" (bk [(bob, en .cancelled 500)]) (create bob 501) refused,
  trc R8 "Peer cancels, then writes#2" bobAccepted .owner [(500, .recvCancel bob true)]
    (bk [(bob, en .cancelled 500)]) [ap bob 500 .cancelled] [],
  stp R8 "Owner cancel cascades to nested VIDs" withNested .owner 600 (.cancel bob)
    (bk [(pairP, en .cancelled 600 none (some bob)), (bob, en .cancelled 600)])
    (ap bob 600 .cancelled),
  -- The record admitted at 400 is the store's (cz-relationship `store`); the step touches only the
  -- book.
  stp R8 "Messages admitted before the cancel stay" (bk [(carol, en .accepted 20), (bob, en .accepted 140)])
    .owner 500 (.recvCancel bob true)
    (bk [(carol, en .accepted 20), (bob, en .cancelled 500)]) (ap bob 500 .cancelled),
  stp R8 "Machine-checked cancel" bobRequested .owner 120 (.cancel bob)
    (bk [(bob, en .cancelled 120)]) (ap bob 120 .cancelled),
  trc R8 "Differential cancel" (bk [] .ownerApproved) .owner
    [(100, .recvRequest bob true none none), (110, .cancel bob)]
    (bk [(bob, en .cancelled 110)] .ownerApproved) [ap bob 100 .pending, ap bob 110 .cancelled] [],
  adm R8 "Differential cancel#2" (bk [(bob, en .cancelled 110)] .ownerApproved) (create bob 111) refused,
  -- Declined peers wait out a cooldown
  stp R9 "Retry inside the cooldown" (malloryDeclined) .owner 5000 (.recvRequest mallory true none none)
    (malloryDeclined) (ig mallory 5000 "relationship-cooldown"),
  stp R9 "Retry at the boundary" (malloryDeclined) .owner 11000 (.recvRequest mallory true none none)
    (bk [(mallory, en .accepted 11000)]) (ap mallory 11000 .accepted),
  stp R9 "Machine-checked cooldown" (malloryDeclined) .owner 10999 (.recvRequest mallory true none none)
    (malloryDeclined) (ig mallory 10999 "relationship-cooldown"),
  stp R9 "Differential cooldown" (malloryDeclined) .owner 5000 (.request mallory)
    (malloryDeclined) (ig mallory 5000 "relationship-cooldown"),
  stp R9 "Differential cooldown#2" (malloryDeclined) .owner 11000 (.request mallory)
    (bk [(mallory, en .requested 11000)]) (ap mallory 11000 .requested),
  trc R9 "Differential cooldown#3" (bk [(mallory, en .pending 900)] .ownerApproved) .owner
    [(1000, .decline mallory), (10999, .recvRequest mallory true none none),
     (11000, .recvRequest mallory true none none)]
    (bk [(mallory, en .pending 11000)] .ownerApproved)
    [ap mallory 1000 .declined, ig mallory 10999 "relationship-cooldown", ap mallory 11000 .pending] [],
  -- Blocked VIDs never reach accepted
  stp R10 "Block an accepted peer" (bk [(eve, en .accepted 20)]) .owner 700 (.block eve)
    (bk [(eve, en .cancelled 700)] (blocked := [eve])) (ap eve 700 .cancelled),
  adm R10 "Block an accepted peer#2" (bk [(eve, en .cancelled 700)] (blocked := [eve])) (create eve 701)
    refused,
  stp R10 "Blocked VID requests under auto mode" (bk [] (blocked := [eve])) .owner 800
    (.recvRequest eve true none none) (bk [] (blocked := [eve])) (ig eve 800 "relationship-blocked"),
  stp R10 "Unblock does not restore" (bk [(eve, en .cancelled 700)] (blocked := [eve])) .owner 800
    (.unblock eve) (bk [(eve, en .cancelled 700)]) (ap eve 800 .cancelled),
  stp R10 "Machine-checked block invariant" (bk []) .owner 10 (.block mallory)
    (bk [] (blocked := [mallory])) (ap mallory 10 .none),
  trc R10 "Differential blocking" (bk [(eve, en .pending 10)] .ownerApproved) .owner
    [(20, .block eve), (30, .approve eve .owner), (40, .unblock eve),
     (50, .recvRequest eve true none none), (60, .approve eve .owner)]
    (bk [(eve, en .accepted 60)] .ownerApproved)
    [ap eve 20 .cancelled, ig eve 30 "relationship-blocked", ap eve 40 .cancelled, ap eve 50 .pending,
     ap eve 60 .accepted] [eve],
  stp R10 "Differential blocking#2" (bk [] (blocked := [eve])) .owner 30 (.recvAccept eve true)
    (bk [] (blocked := [eve])) (ig eve 30 "relationship-blocked"),
  stp R10 "Differential blocking#3" (bk [] (blocked := [eve])) .owner 30 (.request eve)
    (bk [] (blocked := [eve])) (ig eve 30 "relationship-blocked"),
  -- Duplicate control messages are idempotent
  trc R11 "Retransmitted request" (bk [] .ownerApproved) .owner
    [(50, .recvRequest bob true none none), (50, .recvRequest bob true none none)]
    (bk [(bob, en .pending 50)] .ownerApproved)
    [ap bob 50 .pending, ig bob 50 "relationship-duplicate"] [],
  trc R11 "Retransmitted accept" bobRequested .owner
    [(140, .recvAccept bob true), (150, .recvAccept bob true)]
    bobAccepted [ap bob 140 .accepted, ig bob 150 "relationship-duplicate"] [bob],
  stp R11 "Machine-checked idempotence" (bk [(bob, en .cancelled 500)]) .owner 500 (.recvCancel bob true)
    (bk [(bob, en .cancelled 500)]) (ig bob 500 "relationship-duplicate"),
  trc R11 "Differential duplicates" (bk []) .owner
    [(10, .request bob), (10, .request bob), (20, .block carol), (20, .block carol),
     (30, .unblock carol), (30, .unblock carol)]
    (bk [(bob, en .requested 10)])
    [ap bob 10 .requested, ig bob 10 "relationship-duplicate", ap carol 20 .none, ap carol 20 .none,
     ap carol 30 .none, ap carol 30 .none] [],
  stp R11 "Differential duplicates#2" (bk [(bob, en .declined 300 (some 300))]) .owner 310 (.cancel bob)
    (bk [(bob, en .declined 300 (some 300))]) (ig bob 310 "relationship-duplicate"),
  -- Nested relationships require an accepted outer relationship
  stp R12 "Pairwise VID under an accepted peer" bobAccepted .owner 200
    (.recvRequest pairP true none (some bob)) withNested (ap pairP 200 .accepted),
  stp R12 "Pairwise VID under a stranger" (bk [(carol, en .pending 30)]) .owner 200
    (.recvRequest pairQ true none (some carol)) (bk [(carol, en .pending 30)])
    (ig pairQ 200 "relationship-outer-required"),
  stp R12 "Machine-checked nesting" withNested .owner 210 (.recvRequest pairDeep true none (some pairP))
    withNested (ig pairDeep 210 "relationship-outer-required"),
  trc R12 "Differential nesting" (bk [(carol, en .pending 30), (bob, en .accepted 140)]) .owner
    [(200, .recvRequest pairP true none (some bob)), (201, .recvRequest pairQ true none (some carol)),
     (202, .recvRequest pairP true none (some bob)), (203, .recvRequest pairQ true none (some dave))]
    (bk [(pairP, en .accepted 200 none (some bob)), (carol, en .pending 30), (bob, en .accepted 140)])
    [ap pairP 200 .accepted, ig pairQ 201 "relationship-outer-required",
     ig pairP 202 "relationship-duplicate", ig pairQ 203 "relationship-outer-required"] [pairP, bob],
  stp R12 "Differential nesting#2"
    (bk [(pairP, en .cancelled 300 none (some bob)), (bob, en .accepted 400)]) .owner 410
    (.recvRequest pairP true none (some bob))
    (bk [(pairP, en .accepted 410 none (some bob)), (bob, en .accepted 400)]) (ap pairP 410 .accepted),
  -- Accepted peers are exactly the admission relationships
  adm R13 "Pending peer writes" (bk [(bob, en .pending 30)] .ownerApproved) (create bob 40) refused,
  adm R13 "Accepted peer writes" (bk [(bob, en .accepted 300)] .ownerApproved) (create bob 301)
    (.admit (.protocolAction ["inbox"] 0)),
  adm R13 "Machine-checked refinement into admission"
    (bk [(bob, en .cancelled 500), (carol, en .accepted 20)]) (create bob 501) refused,
  adm R13 "Differential admission over books" (bk []) (create owner 10) (.admit .owner),
  adm R13 "Differential admission over books#2"
    (bk [(bob, en .cancelled 500), (carol, en .accepted 20)]) (create carol 501)
    (.admit (.protocolAction ["inbox"] 0)),
  -- Every relationship event is recorded at node time
  trc R14 "History of a relationship" (bk []) .owner
    [(100, .request bob), (140, .recvAccept bob true), (500, .recvCancel bob true), (900, .request bob)]
    (bk [(bob, en .requested 900)])
    [ap bob 100 .requested, ap bob 140 .accepted, ap bob 500 .cancelled, ap bob 900 .requested] [],
  trc R14 "Ignored events are recorded too" bobRequested .owner
    [(140, .recvAccept bob false), (150, .recvAccept bob true)]
    (bk [(bob, en .accepted 150)])
    [ig bob 140 "relationship-unauthenticated", ap bob 150 .accepted] [bob],
  trc R14 "Machine-checked receipts" (bk []) .owner
    [(10, .request owner), (11, .decline carol), (12, .unblock carol)]
    (bk []) [ig owner 10 "relationship-self", ig carol 11 "relationship-not-pending", ap carol 12 .none] [],
  trc R14 "Differential receipts" withNested .owner
    [(300, .recvCancel bob true), (310, .recvRequest pairP true none (some bob)), (320, .request bob)]
    (bk [(bob, en .requested 320), (pairP, en .cancelled 300 none (some bob))])
    [ap bob 300 .cancelled, ig pairP 310 "relationship-outer-required", ap bob 320 .requested] []
]

def find (id : String) : Option Scenario := scenarios.find? (·.id == id)

end Oracle.RelationshipScenarios
