/- Model unit tests (relationships): one `#guard` per scenario that is neither `Machine-checked`
nor `Differential` (m2-relay-relationships task 2.3). Not a verified module.

Outbound effects (accept control messages, owner notifications) are produced by `cz-relationship`
from `applied` receipts; here the receipt stands for them. -/
import Credenza.Authz
import Credenza.Relationship

open Credenza.Authz Credenza.Relationship

namespace CredenzaTests.Relationship

def owner : Vid := "did:webvh:owner.example"
def bob : Vid := "did:web:bob.example"
def carol : Vid := "did:web:carol.example"
def mallory : Vid := "did:web:mallory.example"
def eve : Vid := "did:web:eve.example"
def pairP : Vid := "did:peer:2.Bob-pairwise"
def pairQ : Vid := "did:peer:2.Carol-pairwise"

def book (m : Mode) (nodeMayAccept : Bool := false) : Book :=
  { owner, entries := [], blocked := [], mode := m, nodeMayAccept, cooldown := 10000 }

/-- Run events on host `h`, keeping only the book. -/
def books (b : Book) (h : Actor) (es : List (Time × Event)) : Book := (run b h es).1

/-- The receipt of the last event. -/
def lastReceipt (b : Book) (h : Actor) (es : List (Time × Event)) (t : Time) (e : Event) : Receipt :=
  (step (books b h es) h t e).2

/-- `b` with `v` accepted through an outbound request and the peer's accept. -/
def withAccepted (b : Book) (v : Vid) (t : Time) : Book :=
  books b .owner [(t, .request v), (t + 1, .recvAccept v true)]

/-- An `inbox: open` protocol: anyone with a relationship may create. -/
def inboxProtocol : Protocol :=
  ⟨"urn:protocol:inbox", [⟨["inbox"], .node, [⟨.anyone, [.create]⟩]⟩]⟩

/-- Bob's record, admitted at node time 400. -/
def bobRecord : Record := ⟨"rBob", "urn:protocol:inbox", ["inbox"], bob, none, none, 400⟩

def state : Credenza.Authz.State :=
  { owner, protocols := [inboxProtocol], grants := [], revoked := [], records := [bobRecord],
    relationships := [], facts := [], maxDepth := 4 }

def create (from_ : Vid) (t : Time) : Message :=
  { author := from_, sender := from_, sealedTo := .node, protocol := "urn:protocol:inbox",
    path := ["inbox"], action := .create, recipient := none, parent := none, grant := none,
    «at» := t, authorSigOk := true }

def decideOn (b : Book) (m : Message) : Decision := Credenza.Authz.decide (withRelationships state b) [] m

def refusedRelationship : Decision := .refuse .envelope "relationship-required"

/-- A state change is a table row, or no change. -/
def changeAllowed (b : Book) (h : Actor) (t : Time) (e : Event) (v : Vid) : Bool :=
  let a := stateOf b v
  let c := stateOf (step b h t e).1 v
  a == c || decide (Allowed a c e)

-- scenario: Relationship state is a closed machine per peer / Unknown peer starts at none
#guard stateOf (book .auto) "did:peer:2.Ez6Mk-a" == .none
  && !(accepted (book .auto)).contains "did:peer:2.Ez6Mk-a"

-- scenario: Relationship state is a closed machine per peer / Request from the owner's own VID
#guard step (book .auto) .owner 10 (.recvRequest owner true none none)
  == (book .auto, ⟨owner, 10, .ignored "relationship-self"⟩)

-- scenario: Relationship state is a closed machine per peer / Only listed transitions change state
#guard
  let b1 := withAccepted (book .ownerApproved) bob 100
  let b2 := books b1 .owner [(200, .recvRequest carol true none none),
    (210, .recvRequest pairP true none (some bob))]
  let evs : List Event := [.request carol, .recvRequest carol true none none, .recvAccept carol true,
    .approve carol .owner, .approve carol .node, .decline carol, .recvCancel bob true, .cancel bob,
    .block bob, .unblock bob, .recvRequest pairQ true none (some carol), .request mallory]
  evs.all fun e => [bob, carol, mallory, pairP, pairQ].all fun v => changeAllowed b2 .owner 300 e v

-- scenario: Control messages must be authenticated / Forged accept
#guard
  let b1 := books (book .auto) .owner [(100, .request bob)]
  step b1 .owner 110 (.recvAccept bob false)
    == (b1, ⟨bob, 110, .ignored "relationship-unauthenticated"⟩)
  && stateOf b1 bob == .requested

-- scenario: Control messages must be authenticated / Forged cancel cannot end a relationship
#guard stateOf (step (withAccepted (book .auto) bob 100) .owner 200 (.recvCancel bob false)).1 bob
  == .accepted

-- scenario: An event moves only its own peer / Accept from the wrong VID
#guard
  let b1 := books (book .auto) .owner [(100, .request bob)]
  let r := step b1 .owner 110 (.recvAccept carol true)
  stateOf r.1 bob == .requested && stateOf r.1 carol == .none
  && r.2.result == .ignored "relationship-no-request"

-- scenario: Outbound requests complete only on the peer's accept / Accept completes the request
#guard
  let r := step (books (book .auto) .owner [(100, .request bob)]) .owner 140 (.recvAccept bob true)
  (entryOf r.1 bob).state == .accepted && (entryOf r.1 bob).since == 140
  && r.2 == ⟨bob, 140, .applied .accepted⟩

-- scenario: Outbound requests complete only on the peer's accept / Crossed requests
#guard stateOf (books (book .ownerApproved) .owner
    [(100, .request bob), (120, .recvRequest bob true none none)]) bob == .accepted

-- scenario: Outbound requests complete only on the peer's accept / Unsolicited accept
#guard step (book .auto) .owner 100 (.recvAccept bob true)
  == (book .auto, ⟨bob, 100, .ignored "relationship-no-request"⟩)

-- scenario: Inbound requests follow the acceptance mode / Auto acceptance
#guard
  let r := step (book .auto) .owner 50 (.recvRequest bob true none none)
  (entryOf r.1 bob).state == .accepted && (entryOf r.1 bob).since == 50
  && r.2.result == .applied .accepted

-- scenario: Inbound requests follow the acceptance mode / Owner-approved mode queues
#guard
  let r := step (book .ownerApproved) .owner 50 (.recvRequest bob true none none)
  stateOf r.1 bob == .pending && r.2.result == .applied .pending

-- scenario: Inbound requests follow the acceptance mode / Relay without delegation queues
#guard stateOf (step (book .auto) .node 50 (.recvRequest bob true none none)).1 bob == .pending
  && stateOf (step (book .auto true) .node 50 (.recvRequest bob true none none)).1 bob == .accepted

-- scenario: VP-gated acceptance requires a verified presentation / Request without a presentation
#guard step (book (.vpGated "over-18")) .owner 50 (.recvRequest bob true none none)
  == (book (.vpGated "over-18"), ⟨bob, 50, .ignored "relationship-vp-required"⟩)

-- scenario: VP-gated acceptance requires a verified presentation / Presentation fails the predicate
#guard step (book (.vpGated "over-18")) .owner 50 (.recvRequest bob true (some false) none)
  == (book (.vpGated "over-18"), ⟨bob, 50, .ignored "relationship-vp-invalid"⟩)

-- scenario: VP-gated acceptance requires a verified presentation / Presentation satisfies the predicate
#guard stateOf (step (book (.vpGated "over-18")) .owner 50
    (.recvRequest bob true (some true) none)).1 bob == .accepted

-- scenario: Pending requests are approved or declined / Owner approves from a device
#guard
  let b1 := books (book .ownerApproved) .owner [(100, .recvRequest bob true none none)]
  let r := step b1 .owner 300 (.approve bob .owner)
  (entryOf r.1 bob).state == .accepted && (entryOf r.1 bob).since == 300
  && r.2.result == .applied .accepted

-- scenario: Pending requests are approved or declined / Node approval without delegation
#guard
  let b1 := books (book .auto) .node [(100, .recvRequest bob true none none)]
  step b1 .node 300 (.approve bob .node)
    == (b1, ⟨bob, 300, .ignored "relationship-node-not-delegated"⟩)

-- scenario: Pending requests are approved or declined / Decline of an accepted peer
#guard (step (withAccepted (book .auto) bob 100) .owner 300 (.decline bob)).2.result
  == .ignored "relationship-not-pending"

-- scenario: Cancel ends a relationship immediately / Peer cancels, then writes
#guard
  let b1 := withAccepted (book .auto) bob 100
  let b2 := (step b1 .owner 500 (.recvCancel bob true)).1
  decideOn b1 (create bob 499) != refusedRelationship
  && decideOn b2 (create bob 501) == refusedRelationship

-- scenario: Cancel ends a relationship immediately / Owner cancel cascades to nested VIDs
#guard
  let b1 := books (withAccepted (book .auto) bob 100) .owner
    [(200, .recvRequest pairP true none (some bob))]
  let b2 := (step b1 .owner 300 (.cancel bob)).1
  stateOf b1 pairP == .accepted
  && stateOf b2 bob == .cancelled && stateOf b2 pairP == .cancelled
  && !(accepted b2).contains bob && !(accepted b2).contains pairP

-- scenario: Cancel ends a relationship immediately / Messages admitted before the cancel stay
#guard
  let b2 := (step (withAccepted (book .auto) bob 100) .owner 500 (.recvCancel bob true)).1
  (withRelationships state b2).records == state.records

-- scenario: Declined peers wait out a cooldown / Retry inside the cooldown
#guard
  let b1 := books (book .ownerApproved) .owner
    [(500, .recvRequest mallory true none none), (1000, .decline mallory)]
  step b1 .owner 5000 (.recvRequest mallory true none none)
    == (b1, ⟨mallory, 5000, .ignored "relationship-cooldown"⟩)
  && stateOf b1 mallory == .declined

-- scenario: Declined peers wait out a cooldown / Retry at the boundary
#guard
  let b1 := books (book .ownerApproved) .owner
    [(500, .recvRequest mallory true none none), (1000, .decline mallory)]
  (step b1 .owner 11000 (.recvRequest mallory true none none)).2.result == .applied .pending

-- scenario: Blocked VIDs never reach accepted / Block an accepted peer
#guard
  let b2 := (step (withAccepted (book .auto) eve 100) .owner 700 (.block eve)).1
  (entryOf b2 eve).state == .cancelled && (entryOf b2 eve).since == 700
  && decideOn b2 (create eve 701) == refusedRelationship

-- scenario: Blocked VIDs never reach accepted / Blocked VID requests under auto mode
#guard
  let b1 := books (book .auto) .owner [(100, .block eve)]
  step b1 .owner 200 (.recvRequest eve true none none)
    == (b1, ⟨eve, 200, .ignored "relationship-blocked"⟩)

-- scenario: Blocked VIDs never reach accepted / Unblock does not restore
#guard
  let b2 := books (withAccepted (book .auto) eve 100) .owner [(700, .block eve), (800, .unblock eve)]
  stateOf b2 eve == .cancelled && !b2.blocked.contains eve

-- scenario: Duplicate control messages are idempotent / Retransmitted request
#guard
  let b1 := books (book .ownerApproved) .owner [(100, .recvRequest bob true none none)]
  let r := step b1 .owner 100 (.recvRequest bob true none none)
  stateOf b1 bob == .pending && r == (b1, ⟨bob, 100, .ignored "relationship-duplicate"⟩)

-- scenario: Duplicate control messages are idempotent / Retransmitted accept
#guard
  let b1 := books (book .auto) .owner [(100, .request bob), (140, .recvAccept bob true),
    (150, .recvAccept bob true)]
  (entryOf b1 bob).state == .accepted && (entryOf b1 bob).since == 140

-- scenario: Nested relationships require an accepted outer relationship / Pairwise VID under an accepted peer
#guard
  let b1 := books (withAccepted (book .ownerApproved) bob 100) .owner
    [(200, .recvRequest pairP true none (some bob))]
  stateOf b1 pairP == .accepted && (entryOf b1 pairP).outer == some bob

-- scenario: Nested relationships require an accepted outer relationship / Pairwise VID under a stranger
#guard
  let b1 := books (book .ownerApproved) .owner [(100, .recvRequest carol true none none)]
  let r := step b1 .owner 200 (.recvRequest pairQ true none (some carol))
  stateOf b1 carol == .pending
  && r == (b1, ⟨pairQ, 200, .ignored "relationship-outer-required"⟩) && stateOf r.1 pairQ == .none

-- scenario: Accepted peers are exactly the admission relationships / Pending peer writes
#guard
  let b1 := books (book .ownerApproved) .owner [(100, .recvRequest bob true none none)]
  decideOn b1 (create bob 200) == refusedRelationship

-- scenario: Accepted peers are exactly the admission relationships / Accepted peer writes
#guard
  let b1 := books (book .ownerApproved) .owner
    [(100, .recvRequest bob true none none), (150, .approve bob .owner)]
  decideOn b1 (create bob 200) != refusedRelationship

-- scenario: Every relationship event is recorded at node time / History of a relationship
#guard
  (run (book .auto) .owner [(100, .request bob), (140, .recvAccept bob true),
    (500, .recvCancel bob true), (900, .request bob)]).2
  == [⟨bob, 100, .applied .requested⟩, ⟨bob, 140, .applied .accepted⟩,
      ⟨bob, 500, .applied .cancelled⟩, ⟨bob, 900, .applied .requested⟩]

-- scenario: Every relationship event is recorded at node time / Ignored events are recorded too
#guard (step (books (book .auto) .owner [(100, .request bob)]) .owner 110
    (.recvAccept bob false)).2 == ⟨bob, 110, .ignored "relationship-unauthenticated"⟩

end CredenzaTests.Relationship
