/- Model unit tests (mailbox): one `#guard` per scenario that is neither `Machine-checked` nor
`Differential` (m2-mailbox task 2.4). Not a verified module.

Node times are small numbers; "30 days" is `day * 30`. Blob deletion after the graph commit is
storage's (`cz-store`); here `blob = false` stands for it. -/
import Credenza.Authz
import Credenza.Mailbox

open Credenza.Authz Credenza.Mailbox

namespace CredenzaTests.Mailbox

def owner : Vid := "did:webvh:owner.example"
def bob : Vid := "did:web:bob.example"
def carol : Vid := "did:web:carol.example"
def stranger : Vid := "did:web:stranger.example"
def agentA : Vid := "did:key:agentA"
def agentB : Vid := "did:key:agentB"
def chat : Hash := "https://example.org/chat"
def other : Hash := "https://example.org/other"
def day : Time := 86400000

def scopeOf (p : Hash) (acts : List Action) (start : Time := 0) (history := true) : Scope :=
  { protocol := p, path := ["message"], actions := acts, window := ⟨start, none⟩, depth := 0,
    history, condition := .always, filter := .any }

def grantOf (id : Hash) (who : Vid) (sc : Scope) : Grant :=
  { id, kind := .delegation, issuer := owner, grantee := who, scope := sc, parent := none,
    proofOk := true }

def gA : Grant := grantOf "gA" agentA (scopeOf chat [.read, .process])
def gB : Grant := grantOf "gB" agentB (scopeOf chat [.read, .process])
def gRead : Grant := grantOf "gRead" agentA (scopeOf chat [.read])
def gLate : Grant := grantOf "gLate" agentA (scopeOf chat [.read] 1000 false)

def st (gs : List Grant) (revoked : List (Hash × Time) := []) : State :=
  { owner, protocols := [], grants := gs, revoked, records := [], relationships := [],
    facts := [], maxDepth := 3 }

def s0 : State := st [gA, gB, gRead, gLate]

def box (host : Host := .core) : Box :=
  { owner, host, last := 0, lastAt := 0, maxLease := 300000, unfetchedTtl := day * 30,
    entries := [], leases := [], refused := [] }

def rec (p : Hash) (author : Vid) (parent : Option Hash := none) : Record :=
  ⟨"r", p, ["message"], author, none, parent, 0⟩

def arrival (h : Hash) (from_ : Vid) (p : Hash := chat) (ret : Retention := .forever)
    (custody : Custody := .node) (deadline : Option Time := none) (replyTo : Option Hash := none)
    (outcome : Outcome := .projected .owner) : Arrival :=
  { hash := h, sender := from_, record := rec p from_ replyTo, custody, retention := ret, deadline,
    replyTo, outcome }

/-- Run operations, keeping the box. -/
def run (s : State) (b : Box) : List Op → Box
  | [] => b
  | op :: ops => run s (apply s b op).1 ops

def reply (s : State) (b : Box) (op : Op) : Reply := (apply s b op).2

def seqs : Reply → List Nat
  | .entries es => es.map (·.seq)
  | _ => []

def entryOf (b : Box) (h : Hash) : Option Entry := findEntry b h

/-! The mailbox sequence is the transaction number -/

-- Gaps are allowed: transactions 42 and 43 went to grant and policy writes.
#guard (run s0 (box) [.arrive 41 1 (arrival "m41" bob), .arrive 44 2 (arrival "m44" bob)]).entries.map (·.seq) = [41, 44]

-- Regression is rejected.
#guard let b := run s0 (box) [.arrive 44 1 (arrival "m44" bob)]
  apply s0 b (.arrive 40 2 (arrival "m40" bob)) = (b, .error "sequence-regression")

/-! Every accepted arrival has exactly one entry -/

-- Receipt-only message on the relay.
#guard ((run s0 (box .relay) [.arrive 70 1 (arrival "m70" bob (custody := .owner) (outcome := .receiptOnly))]).entries.map
  (fun e => (e.seq, e.hash))) = [(70, "m70")]

-- Payload erased, entry stays.
#guard let b := run s0 (box) [.arrive 61 1 (arrival "m61" bob (ret := .untilAck)), .ack owner none (.one "m61") 2]
  seqs (reply s0 b (.pull owner none 0 {} 50 3)) = [61] && (entryOf b "m61").map (·.blob) = some false

/-! Duplicate arrivals are idempotent -/

-- Sender retries.
#guard let b := run s0 (box) [.arrive 52 1 (arrival "h" bob)]
  apply s0 b (.arrive 53 2 (arrival "h" bob)) = (b, .existing 52)

-- Retry after the payload was erased.
#guard let b := run s0 (box) [.arrive 52 1 (arrival "h" bob (ret := .untilAck)), .ack owner none (.one "h") 2]
  apply s0 b (.arrive 53 3 (arrival "h" bob)) = (b, .existing 52) && (entryOf b "h").map (·.blob) = some false

/-! Order is FIFO per sender only -/

-- One sender, two messages.
#guard (run s0 (box) [.arrive 1 10 (arrival "b1" bob), .arrive 2 12 (arrival "b2" bob)]).entries.map
  (fun e => (e.hash, e.seq)) = [("b1", 1), ("b2", 2)]

-- Interleaved senders.
#guard (run s0 (box) [.arrive 1 10 (arrival "b1" bob), .arrive 2 11 (arrival "c1" carol),
  .arrive 3 12 (arrival "b2" bob)]).entries.map (·.hash) = ["b1", "c1", "b2"]

/-! Pull returns visible entries after the cursor -/

def mixed : Box := run s0 (box) [.arrive 1 900 (arrival "chat1" bob), .arrive 2 950 (arrival "other1" bob (p := other)),
  .arrive 3 1100 (arrival "chat2" carol)]

-- Agent with a protocol grant.
#guard seqs (reply s0 mixed (.pull agentA (some gA) 0 {} 50 2000)) = [1, 3]

-- Entries before the grant start.
#guard seqs (reply s0 mixed (.pull agentA (some gLate) 0 {} 50 2000)) = [3]

-- Filtered pull.
#guard seqs (reply s0 mixed (.pull owner none 0 { sender := some bob } 50 2000)) = [1, 2]

-- Filter cannot widen a grant.
#guard seqs (reply s0 mixed (.pull agentA (some gA) 0 { protocol := some other } 50 2000)) = []

/-! Paging from the last sequence loses nothing -/

def sixty : Box := run s0 (box) ((List.range 6).map fun i =>
  .arrive (60 + i) (100 + i) (arrival s!"m{60 + i}" bob))

-- Consumer crashes before acking: it pulls 60–65, then again from its persisted cursor 59.
#guard seqs (reply s0 sixty (.pull agentA (some gA) 59 {} 50 1000)) = [60, 61, 62, 63, 64, 65]

-- No gap between pages: 61 and 62 are of another protocol.
def gappy : Box := run s0 (box) [.arrive 60 1 (arrival "a" bob), .arrive 61 2 (arrival "b" bob (p := other)),
  .arrive 62 3 (arrival "c" bob (p := other)), .arrive 63 4 (arrival "d" bob), .arrive 64 5 (arrival "e" bob)]
#guard seqs (reply s0 gappy (.pull agentA (some gA) 59 {} 2 1000)) = [60, 63] &&
  seqs (reply s0 gappy (.pull agentA (some gA) 63 {} 2 1000)) = [64]

-- Filtered paging: pages of 2 with a protocol filter, each from the last sequence received.
#guard let f : PullFilter := { protocol := some chat }
  seqs (reply s0 gappy (.pull owner none 59 f 2 1000)) ++ seqs (reply s0 gappy (.pull owner none 63 f 2 1000)) =
    seqs (reply s0 gappy (.pull owner none 59 f 50 1000))

/-! Ack keeps the receipt and applies retention -/

def one61 (ret : Retention) : Box := run s0 (box) [.arrive 61 1 (arrival "m61" bob (ret := ret))]

-- Agent acks an until-ack message.
#guard let b := run s0 (one61 .untilAck) [.ack agentA (some gA) (.one "m61") 2]
  (entryOf b "m61").map (fun e => (e.acked, e.blob)) = some (true, false)

-- Read-only agent cannot ack.
#guard apply s0 (one61 .untilAck) (.ack agentA (some gRead) (.one "m61") 2) = (one61 .untilAck, .error "ack-not-permitted")

-- Forever retention keeps the blob.
#guard let b := run s0 (one61 .forever) [.ack owner none (.one "m61") 2]
  (entryOf b "m61").map (fun e => (e.acked, e.blob)) = some (true, true)

/-! Ack up to a cursor covers only what the acker may ack -/

-- Agent acks up to its cursor: 60–65 include two entries of another protocol.
def upto : Box := run s0 (box) [.arrive 60 1 (arrival "a" bob), .arrive 61 2 (arrival "b" bob (p := other)),
  .arrive 62 3 (arrival "c" bob), .arrive 63 4 (arrival "d" bob (p := other)), .arrive 64 5 (arrival "e" bob),
  .arrive 65 6 (arrival "f" bob)]
#guard reply s0 upto (.ack agentA (some gA) (.upTo 65) 10) = .acked 4

/-! Leases are exclusive and expire at node time -/

-- Competing consumers.
#guard let b := one61 .forever
  reply s0 b (.claim agentA (some gA) "m61" 30000 1000) = .leased 31000 &&
  reply s0 (run s0 b [.claim agentA (some gA) "m61" 30000 1000]) (.claim agentB (some gB) "m61" 30000 1000) =
    .error "lease-held"

-- Lease expires.
#guard reply s0 (run s0 (one61 .forever) [.claim agentA (some gA) "m61" 30000 1000])
  (.claim agentB (some gB) "m61" 30000 31000) = .leased 61000

-- Ack under another's lease: B is refused, the owner is not.
#guard let b := run s0 (one61 .forever) [.claim agentA (some gA) "m61" 30000 1000]
  reply s0 b (.ack agentB (some gB) (.one "m61") 2000) = .error "lease-held" &&
  reply s0 b (.ack owner none (.one "m61") 2000) = .acked 1

/-! Leases end when their grant is revoked -/

-- Agent revoked while holding a lease: A's grant is revoked at 5 000.
#guard let b := run s0 (one61 .forever) [.claim agentA (some gA) "m61" 30000 1000]
  let s1 := st [gA, gB, gRead, gLate] [("gA", 5000)]
  reply s1 b (.claim agentB (some gB) "m61" 30000 5000) = .leased 35000 &&
  reply s1 (run s1 b [.claim agentB (some gB) "m61" 30000 5000]) (.claim agentA (some gA) "m61" 30000 5001) =
    .error "ack-not-permitted"

/-! Requests time out at their deadline -/

def request : Arrival := arrival "req" bob (deadline := some 60000)

-- No reply in time.
#guard let b := run s0 (box) [.arrive 1 0 request, .tick 2 60000]
  (b.entries.filter fun e => e.kind == .timedOut "req").length = 1

-- Reply in time.
#guard let b := run s0 (box) [.arrive 1 0 request, .arrive 2 59999 (arrival "rep" carol (replyTo := some "req")),
  .tick 3 60000]
  (b.entries.filter fun e => e.kind == .timedOut "req").length = 0

/-! Late and unmatched replies are refused -/

-- Reply after the deadline, whether or not the tick has run.
#guard let b := run s0 (box) [.arrive 1 0 request]
  reply s0 b (.arrive 2 60001 (arrival "rep" carol (replyTo := some "req"))) = .refused .admission "reply-after-timeout" &&
  reply s0 (run s0 b [.tick 2 60000]) (.arrive 3 60001 (arrival "rep" carol (replyTo := some "req"))) =
    .refused .admission "reply-after-timeout"

-- Reply to nothing.
#guard reply s0 (box) (.arrive 1 1 (arrival "rep" carol (replyTo := some "nothing"))) =
  .refused .admission "reply-unknown-request"

/-! Refused arrivals get a receipt but no entry -/

-- Stranger refused.
#guard let b := run s0 (box) [.arrive 1 1 (arrival "s" stranger (outcome := .refused .envelope "relationship-required"))]
  b.refused.length = 1 && seqs (reply s0 b (.pull owner none 0 {} 50 2)) = []

/-! Subscriptions end when their grant is revoked -/

def revoked2000 : State := st [gA, gB, gRead, gLate] [("gA", 2000)]
def around : Box := run s0 (box) [.arrive 1 1999 (arrival "early" bob), .arrive 2 2001 (arrival "late" bob)]

-- Revocation during a subscription: the entry at 1 999 is delivered, then the stream closes.
#guard (subscriptionDeliveries revoked2000 around agentA (some gA) 0 {}).map (·.hash) = ["early"]

-- Pull after revocation.
#guard seqs (reply revoked2000 around (.pull agentA (some gA) 0 {} 50 2500)) = []

/-! Owner-custody entries stay opaque on the relay -/

def relay80 : Box := run s0 (box .relay) [.arrive 80 0 (arrival "m80" bob (custody := .owner) (outcome := .receiptOnly))]

-- Agent pulls on the relay.
#guard seqs (reply s0 relay80 (.pull agentA (some gA) 0 {} 50 1)) = []

-- Owner fetches and acks.
#guard let b := run s0 relay80 [.ack owner none (.one "m80") 2]
  (entryOf b "m80").map (fun e => (e.acked, e.blob)) = some (true, false)

/-! Unfetched owner-custody payloads expire on the relay -/

-- Owner never fetches.
#guard let b := run s0 relay80 [.tick 81 (day * 30)]
  (entryOf b "m80").map (·.blob) = some false && seqs (reply s0 b (.pull owner none 0 {} 50 (day * 30))) = [80]

-- Fetched in time: the tick at 30 days changes nothing.
#guard let b := run s0 relay80 [.ack owner none (.one "m80") (day * 29)]
  (apply s0 b (.tick 81 (day * 30))).1 = b

end CredenzaTests.Mailbox
