/-
Hand-written oracle cases for the mailbox (m2-mailbox task 4.2): at least one `mailbox-trace` case
per scenario of `specs/mailbox/spec.md`, each with the replies and the final box the spec and the
design require, written by hand (never computed by the model). The case id is
`mailbox/<Requirement>/<Scenario>`; a scenario with several cases adds `#2`, `#3`. A
`Machine-checked …` or `Differential …` scenario gets a representative trace of the property its
theorem or generator covers, as the relationship corpus does.

Together they cover every operation, every reply constructor and every error and refusal rule of
the model. "Revocation during a subscription" is a pull before and a pull after the revocation (a
trace has no subscription; `subscriptionDeliveries` is checked by `subscription_sound`).

`lake exe cz-oracle --emit-corpus mailbox` writes them with their expected result under `expect`;
`lean/oracle/cases/mailbox/mailbox-trace.jsonl` holds them, and
`lake exe cz-oracle --check oracle/cases/mailbox` runs them through the model.
-/
import Oracle.Scenarios

namespace Oracle.MailboxScenarios
open Credenza.Authz
open Credenza.Mailbox (Box Entry Lease Arrival Op Reply Retention PullFilter Refusal)
open Oracle.Scenarios (Scenario)

/-! ## The world -/

def owner : Vid := "did:webvh:owner.example"
def bob : Vid := "did:web:bob.example"
def carol : Vid := "did:web:carol.example"
def stranger : Vid := "did:web:stranger.example"
def agentA : Vid := "did:key:agentA"
def agentB : Vid := "did:key:agentB"
def chat : Hash := "https://example.org/chat"
def other : Hash := "https://example.org/other"
def day : Time := 86400000

def scopeOf (acts : List Action) (start : Time := 0) (history := true) : Scope :=
  { protocol := chat, path := ["message"], actions := acts, window := ⟨start, none⟩, depth := 0,
    history, condition := .always, filter := .any }

def grantOf (id : Hash) (who : Vid) (sc : Scope) : Grant :=
  { id, kind := .delegation, issuer := owner, grantee := who, scope := sc, parent := none,
    proofOk := true }

/-- Agent A and B may read and process `chat`; `gRead` only reads; `gLate` reads from 1 000 on,
without history. -/
def gA : Grant := grantOf "gA" agentA (scopeOf [.read, .process])
def gB : Grant := grantOf "gB" agentB (scopeOf [.read, .process])
def gRead : Grant := grantOf "gRead" agentA (scopeOf [.read])
def gLate : Grant := grantOf "gLate" agentA (scopeOf [.read] 1000 false)

def stateWith (revoked : List (Hash × Time)) : State :=
  { owner, protocols := [], grants := [gA, gB, gRead, gLate], revoked, records := [],
    relationships := [], facts := [], maxDepth := 3 }

def s0 : State := stateWith []

def bx (host : Host := .core) (last : Nat := 0) (lastAt : Time := 0) (entries : List Entry := [])
    (leases : List Lease := []) (refused : List Refusal := []) : Box :=
  { owner, host, last, lastAt, maxLease := 300000, unfetchedTtl := day * 30, entries, leases,
    refused }

def rec (p : Hash) (author : Vid) (parent : Option Hash) (addedAt : Time) : Record :=
  ⟨"r", p, ["message"], author, none, parent, addedAt⟩

def arr (h : Hash) (from_ : Vid) (p : Hash := chat) (ret : Retention := .forever)
    (custody : Custody := .node) (deadline : Option Time := none) (replyTo : Option Hash := none)
    (outcome : Outcome := .projected .owner) : Arrival :=
  { hash := h, sender := from_, record := rec p from_ replyTo 0, custody, retention := ret,
    deadline, replyTo, outcome }

/-- The entry the spec requires for an accepted arrival at transaction `seq` and node time `t`. -/
def ent (seq : Nat) (h : Hash) (from_ : Vid) (t : Time) (p : Hash := chat)
    (ret : Retention := .forever) (custody : Custody := .node) (opq := false)
    (deadline : Option Time := none) (parent : Option Hash := none) (acked := false) (blob := true) :
    Entry :=
  { seq, hash := h, kind := .message, sender := from_, record := rec p from_ parent t, custody,
    isOpaque := opq, retention := ret, deadline, acked, blob }

def trace (id : String) (s : State) (b : Box) (ops : List Op) (replies : List Reply) (final : Box) :
    Scenario :=
  { id, case := .mailboxTrace s b ops, want := .mailboxTrace replies final }

def mb (req sc : String) : String := s!"mailbox/{req}/{sc}"

/-! ## Shared traces -/

def mixedOps : List Op :=
  [.arrive 1 900 (arr "chat1" bob), .arrive 2 950 (arr "other1" bob (p := other)),
   .arrive 3 1100 (arr "chat2" carol)]
def e1 : Entry := ent 1 "chat1" bob 900
def e2 : Entry := ent 2 "other1" bob 950 (p := other)
def e3 : Entry := ent 3 "chat2" carol 1100
def mixedBox : Box := bx (last := 3) (lastAt := 1100) (entries := [e1, e2, e3])
def mixedReplies : List Reply := [.appended 1, .appended 2, .appended 3]

def gappyOps : List Op :=
  [.arrive 60 1 (arr "a" bob), .arrive 61 2 (arr "b" bob (p := other)),
   .arrive 62 3 (arr "c" bob (p := other)), .arrive 63 4 (arr "d" bob), .arrive 64 5 (arr "e" bob)]
def gA60 : Entry := ent 60 "a" bob 1
def gA63 : Entry := ent 63 "d" bob 4
def gA64 : Entry := ent 64 "e" bob 5
def gappyBox : Box := bx (last := 64) (lastAt := 5) (entries :=
  [gA60, ent 61 "b" bob 2 (p := other), ent 62 "c" bob 3 (p := other), gA63, gA64])
def gappyReplies : List Reply := [.appended 60, .appended 61, .appended 62, .appended 63, .appended 64]

def request : Arrival := arr "req" bob (deadline := some 60000)
def reqEntry : Entry := ent 1 "req" bob 0 (deadline := some 60000)
def reply_ (_t : Time) : Arrival := arr "rep" carol (replyTo := some "req")
def timeoutOf (seq : Nat) (t : Time) : Entry :=
  { seq, hash := "timedOut:req", kind := .timedOut "req", sender := owner,
    record := rec chat bob none t, custody := .node, isOpaque := false, retention := .forever,
    deadline := none, acked := false, blob := false }

def m80 : Arrival := arr "m80" bob (custody := .owner) (outcome := .receiptOnly)
def e80 (acked := false) (blob := true) : Entry :=
  ent 80 "m80" bob 0 (custody := .owner) (opq := true) (acked := acked) (blob := blob)

def leaseA (x : Time) : Lease := ⟨"m61", agentA, x, some "gA"⟩
def leaseB (x : Time) : Lease := ⟨"m61", agentB, x, some "gB"⟩

/-! ## Scenarios -/

def scenarios : List Scenario := [
  -- The mailbox sequence is the transaction number
  trace (mb "The mailbox sequence is the transaction number" "Gaps are allowed") s0 (bx)
    [.arrive 41 1 (arr "m41" bob), .arrive 44 2 (arr "m44" bob)]
    [.appended 41, .appended 44]
    (bx (last := 44) (lastAt := 2) (entries := [ent 41 "m41" bob 1, ent 44 "m44" bob 2])),
  trace (mb "The mailbox sequence is the transaction number" "Regression is rejected") s0 (bx)
    [.arrive 44 1 (arr "m44" bob), .arrive 40 2 (arr "m40" bob)]
    [.appended 44, .error "sequence-regression"]
    (bx (last := 44) (lastAt := 1) (entries := [ent 44 "m44" bob 1])),
  -- Every accepted arrival has exactly one entry
  trace (mb "Every accepted arrival has exactly one entry" "Receipt-only message on the relay") s0
    (bx .relay)
    [.arrive 70 1 (arr "m70" bob (custody := .owner) (outcome := .receiptOnly))]
    [.appended 70]
    (bx .relay (last := 70) (lastAt := 1) (entries :=
      [ent 70 "m70" bob 1 (custody := .owner) (opq := true)])),
  trace (mb "Every accepted arrival has exactly one entry" "Payload erased, entry stays") s0 (bx)
    [.arrive 61 1 (arr "m61" bob (ret := .untilAck)), .ack owner none (.one "m61") 2,
     .pull owner none 0 {} 50 3]
    [.appended 61, .acked 1,
     .entries [ent 61 "m61" bob 1 (ret := .untilAck) (acked := true) (blob := false)]]
    (bx (last := 61) (lastAt := 1) (entries :=
      [ent 61 "m61" bob 1 (ret := .untilAck) (acked := true) (blob := false)])),
  -- Duplicate arrivals are idempotent
  trace (mb "Duplicate arrivals are idempotent" "Sender retries") s0 (bx)
    [.arrive 52 1 (arr "h" bob), .arrive 53 2 (arr "h" bob)]
    [.appended 52, .existing 52]
    (bx (last := 52) (lastAt := 1) (entries := [ent 52 "h" bob 1])),
  trace (mb "Duplicate arrivals are idempotent" "Retry after the payload was erased") s0 (bx)
    [.arrive 52 1 (arr "h" bob (ret := .untilAck)), .ack owner none (.one "h") 2,
     .arrive 53 3 (arr "h" bob (ret := .untilAck))]
    [.appended 52, .acked 1, .existing 52]
    (bx (last := 52) (lastAt := 1) (entries :=
      [ent 52 "h" bob 1 (ret := .untilAck) (acked := true) (blob := false)])),
  -- Order is FIFO per sender only
  trace (mb "Order is FIFO per sender only" "One sender, two messages") s0 (bx)
    [.arrive 1 10 (arr "b1" bob), .arrive 2 12 (arr "b2" bob)]
    [.appended 1, .appended 2]
    (bx (last := 2) (lastAt := 12) (entries := [ent 1 "b1" bob 10, ent 2 "b2" bob 12])),
  trace (mb "Order is FIFO per sender only" "Interleaved senders") s0 (bx)
    [.arrive 1 10 (arr "b1" bob), .arrive 2 11 (arr "c1" carol), .arrive 3 12 (arr "b2" bob)]
    [.appended 1, .appended 2, .appended 3]
    (bx (last := 3) (lastAt := 12) (entries :=
      [ent 1 "b1" bob 10, ent 2 "c1" carol 11, ent 3 "b2" bob 12])),
  -- Pull returns visible entries after the cursor
  trace (mb "Pull returns visible entries after the cursor" "Agent with a protocol grant") s0 (bx)
    (mixedOps ++ [.pull agentA (some gA) 0 {} 50 2000])
    (mixedReplies ++ [.entries [e1, e3]]) mixedBox,
  trace (mb "Pull returns visible entries after the cursor" "Entries before the grant start") s0 (bx)
    (mixedOps ++ [.pull agentA (some gLate) 0 {} 50 2000])
    (mixedReplies ++ [.entries [e3]]) mixedBox,
  trace (mb "Pull returns visible entries after the cursor" "Filtered pull") s0 (bx)
    (mixedOps ++ [.pull owner none 0 { sender := some bob } 50 2000])
    (mixedReplies ++ [.entries [e1, e2]]) mixedBox,
  trace (mb "Pull returns visible entries after the cursor" "Filtered pull#2") s0 (bx)
    (mixedOps ++ [.pull owner none 0 { protocol := some chat, sender := some carol } 50 2000])
    (mixedReplies ++ [.entries [e3]]) mixedBox,
  trace (mb "Pull returns visible entries after the cursor" "Filter cannot widen a grant") s0 (bx)
    (mixedOps ++ [.pull agentA (some gA) 0 { protocol := some other } 50 2000])
    (mixedReplies ++ [.entries []]) mixedBox,
  -- Paging from the last sequence loses nothing
  trace (mb "Paging from the last sequence loses nothing" "Consumer crashes before acking") s0 (bx)
    ([.arrive 60 100 (arr "m60" bob), .arrive 61 101 (arr "m61" bob), .arrive 62 102 (arr "m62" bob),
      .arrive 63 103 (arr "m63" bob), .arrive 64 104 (arr "m64" bob), .arrive 65 105 (arr "m65" bob)] ++
     [.pull agentA (some gA) 59 {} 50 1000, .pull agentA (some gA) 59 {} 50 1001])
    [.appended 60, .appended 61, .appended 62, .appended 63, .appended 64, .appended 65,
     .entries [ent 60 "m60" bob 100, ent 61 "m61" bob 101, ent 62 "m62" bob 102,
       ent 63 "m63" bob 103, ent 64 "m64" bob 104, ent 65 "m65" bob 105],
     .entries [ent 60 "m60" bob 100, ent 61 "m61" bob 101, ent 62 "m62" bob 102,
       ent 63 "m63" bob 103, ent 64 "m64" bob 104, ent 65 "m65" bob 105]]
    (bx (last := 65) (lastAt := 105) (entries :=
      [ent 60 "m60" bob 100, ent 61 "m61" bob 101, ent 62 "m62" bob 102, ent 63 "m63" bob 103,
       ent 64 "m64" bob 104, ent 65 "m65" bob 105])),
  trace (mb "Paging from the last sequence loses nothing" "No gap between pages") s0 (bx)
    (gappyOps ++ [.pull agentA (some gA) 59 {} 2 1000, .pull agentA (some gA) 63 {} 2 1000])
    (gappyReplies ++ [.entries [gA60, gA63], .entries [gA64]]) gappyBox,
  trace (mb "Paging from the last sequence loses nothing" "Filtered paging") s0 (bx)
    (gappyOps ++ [.pull owner none 59 { protocol := some chat } 2 1000,
      .pull owner none 63 { protocol := some chat } 2 1000])
    (gappyReplies ++ [.entries [gA60, gA63], .entries [gA64]]) gappyBox,
  -- Ack keeps the receipt and applies retention
  trace (mb "Ack keeps the receipt and applies retention" "Agent acks an until-ack message") s0 (bx)
    [.arrive 61 1 (arr "m61" bob (ret := .untilAck)), .ack agentA (some gA) (.one "m61") 2]
    [.appended 61, .acked 1]
    (bx (last := 61) (lastAt := 1) (entries :=
      [ent 61 "m61" bob 1 (ret := .untilAck) (acked := true) (blob := false)])),
  trace (mb "Ack keeps the receipt and applies retention" "Read-only agent cannot ack") s0 (bx)
    [.arrive 61 1 (arr "m61" bob (ret := .untilAck)), .ack agentA (some gRead) (.one "m61") 2]
    [.appended 61, .error "ack-not-permitted"]
    (bx (last := 61) (lastAt := 1) (entries := [ent 61 "m61" bob 1 (ret := .untilAck)])),
  trace (mb "Ack keeps the receipt and applies retention" "Forever retention keeps the blob") s0 (bx)
    [.arrive 61 1 (arr "m61" bob), .ack owner none (.one "m61") 2]
    [.appended 61, .acked 1]
    (bx (last := 61) (lastAt := 1) (entries := [ent 61 "m61" bob 1 (acked := true)])),
  trace (mb "Ack keeps the receipt and applies retention" "Differential ack") s0 (bx)
    [.arrive 1 1 (arr "t1" bob (ret := .ttl 100)), .tick 2 99, .tick 3 100]
    [.appended 1, .idle, .idle]
    (bx (last := 1) (lastAt := 1) (entries := [ent 1 "t1" bob 1 (ret := .ttl 100) (blob := false)])),
  -- Ack up to a cursor covers only what the acker may ack
  trace (mb "Ack up to a cursor covers only what the acker may ack" "Agent acks up to its cursor") s0
    (bx)
    [.arrive 60 1 (arr "a" bob), .arrive 61 2 (arr "b" bob (p := other)), .arrive 62 3 (arr "c" bob),
     .arrive 63 4 (arr "d" bob (p := other)), .arrive 64 5 (arr "e" bob), .arrive 65 6 (arr "f" bob),
     .ack agentA (some gA) (.upTo 65) 10]
    [.appended 60, .appended 61, .appended 62, .appended 63, .appended 64, .appended 65, .acked 4]
    (bx (last := 65) (lastAt := 6) (entries :=
      [ent 60 "a" bob 1 (acked := true), ent 61 "b" bob 2 (p := other), ent 62 "c" bob 3 (acked := true),
       ent 63 "d" bob 4 (p := other), ent 64 "e" bob 5 (acked := true), ent 65 "f" bob 6 (acked := true)])),
  -- Leases are exclusive and expire at node time
  trace (mb "Leases are exclusive and expire at node time" "Competing consumers") s0 (bx)
    [.arrive 61 1 (arr "m61" bob), .claim agentA (some gA) "m61" 30000 1000,
     .claim agentB (some gB) "m61" 30000 1000]
    [.appended 61, .leased 31000, .error "lease-held"]
    (bx (last := 61) (lastAt := 1) (entries := [ent 61 "m61" bob 1]) (leases := [leaseA 31000])),
  trace (mb "Leases are exclusive and expire at node time" "Lease expires") s0 (bx)
    [.arrive 61 1 (arr "m61" bob), .claim agentA (some gA) "m61" 30000 1000,
     .claim agentB (some gB) "m61" 30000 31000]
    [.appended 61, .leased 31000, .leased 61000]
    (bx (last := 61) (lastAt := 1) (entries := [ent 61 "m61" bob 1]) (leases := [leaseB 61000])),
  trace (mb "Leases are exclusive and expire at node time" "Ack under another's lease") s0 (bx)
    [.arrive 61 1 (arr "m61" bob), .claim agentA (some gA) "m61" 30000 1000,
     .ack agentB (some gB) (.one "m61") 2000, .ack owner none (.one "m61") 2000]
    [.appended 61, .leased 31000, .error "lease-held", .acked 1]
    (bx (last := 61) (lastAt := 1) (entries := [ent 61 "m61" bob 1 (acked := true)])
      (leases := [leaseA 31000])),
  trace (mb "Leases are exclusive and expire at node time" "Differential leases") s0 (bx)
    [.arrive 61 1 (arr "m61" bob), .claim agentA (some gA) "nope" 30000 2,
     .claim agentA (some gA) "m61" 0 2, .claim agentA (some gA) "m61" 400000 3,
     .release agentA "m61" 4, .ack owner none (.one "nope") 5]
    [.appended 61, .error "not-found", .error "invalid-lease", .leased 300003, .released,
     .error "not-found"]
    (bx (last := 61) (lastAt := 1) (entries := [ent 61 "m61" bob 1])),
  -- Leases end when their grant is revoked
  trace (mb "Leases end when their grant is revoked" "Agent revoked while holding a lease")
    (stateWith [("gA", 5000)]) (bx)
    [.arrive 61 1 (arr "m61" bob), .claim agentA (some gA) "m61" 30000 1000,
     .claim agentB (some gB) "m61" 30000 5000, .claim agentA (some gA) "m61" 30000 5001]
    [.appended 61, .leased 31000, .leased 35000, .error "ack-not-permitted"]
    (bx (last := 61) (lastAt := 1) (entries := [ent 61 "m61" bob 1]) (leases := [leaseB 35000])),
  -- Requests time out at their deadline
  trace (mb "Requests time out at their deadline" "No reply in time") s0 (bx)
    [.arrive 1 0 request, .tick 2 60000]
    [.appended 1, .appended 2]
    (bx (last := 2) (lastAt := 60000) (entries := [reqEntry, timeoutOf 2 60000])),
  trace (mb "Requests time out at their deadline" "Reply in time") s0 (bx)
    [.arrive 1 0 request, .arrive 2 59999 (reply_ 59999), .tick 3 60000]
    [.appended 1, .appended 2, .idle]
    (bx (last := 2) (lastAt := 59999) (entries :=
      [reqEntry, ent 2 "rep" carol 59999 (parent := some "req")])),
  -- Late and unmatched replies are refused
  trace (mb "Late and unmatched replies are refused" "Reply after the deadline") s0 (bx)
    [.arrive 1 0 request, .arrive 2 60001 (reply_ 60001)]
    [.appended 1, .refused .admission "reply-after-timeout"]
    (bx (last := 2) (lastAt := 60001) (entries := [reqEntry])
      (refused := [⟨"rep", .admission, "reply-after-timeout", 60001⟩])),
  trace (mb "Late and unmatched replies are refused" "Reply after the deadline#2") s0 (bx)
    [.arrive 1 0 request, .tick 2 60000, .arrive 3 60001 (reply_ 60001)]
    [.appended 1, .appended 2, .refused .admission "reply-after-timeout"]
    (bx (last := 3) (lastAt := 60001) (entries := [reqEntry, timeoutOf 2 60000])
      (refused := [⟨"rep", .admission, "reply-after-timeout", 60001⟩])),
  trace (mb "Late and unmatched replies are refused" "Reply to nothing") s0 (bx)
    [.arrive 1 1 (arr "rep" carol (replyTo := some "nothing"))]
    [.refused .admission "reply-unknown-request"]
    (bx (last := 1) (lastAt := 1) (refused := [⟨"rep", .admission, "reply-unknown-request", 1⟩])),
  -- Refused arrivals get a receipt but no entry
  trace (mb "Refused arrivals get a receipt but no entry" "Stranger refused") s0 (bx)
    [.arrive 1 1 (arr "s" stranger (outcome := .refused .envelope "relationship-required")),
     .pull owner none 0 {} 50 2]
    [.refused .envelope "relationship-required", .entries []]
    (bx (last := 1) (lastAt := 1) (refused := [⟨"s", .envelope, "relationship-required", 1⟩])),
  -- Subscriptions end when their grant is revoked
  trace (mb "Subscriptions end when their grant is revoked" "Pull after revocation")
    (stateWith [("gA", 2000)]) (bx)
    [.arrive 1 1999 (arr "early" bob), .arrive 2 2001 (arr "late" bob),
     .pull agentA (some gA) 0 {} 50 2500]
    [.appended 1, .appended 2, .entries []]
    (bx (last := 2) (lastAt := 2001) (entries := [ent 1 "early" bob 1999, ent 2 "late" bob 2001])),
  -- Owner-custody entries stay opaque on the relay
  trace (mb "Owner-custody entries stay opaque on the relay" "Agent pulls on the relay") s0 (bx .relay)
    [.arrive 80 0 m80, .pull agentA (some gA) 0 {} 50 1]
    [.appended 80, .entries []]
    (bx .relay (last := 80) (lastAt := 0) (entries := [e80])),
  trace (mb "Owner-custody entries stay opaque on the relay" "Owner fetches and acks") s0 (bx .relay)
    [.arrive 80 0 m80, .pull owner none 0 {} 50 1, .ack owner none (.one "m80") 2]
    [.appended 80, .entries [e80], .acked 1]
    (bx .relay (last := 80) (lastAt := 0) (entries := [e80 (acked := true) (blob := false)])),
  -- Unfetched owner-custody payloads expire on the relay
  trace (mb "Unfetched owner-custody payloads expire on the relay" "Owner never fetches") s0 (bx .relay)
    [.arrive 80 0 m80, .tick 81 (day * 30)]
    [.appended 80, .idle]
    (bx .relay (last := 80) (lastAt := 0) (entries := [e80 (blob := false)])),
  trace (mb "Unfetched owner-custody payloads expire on the relay" "Fetched in time") s0 (bx .relay)
    [.arrive 80 0 m80, .ack owner none (.one "m80") (day * 29), .tick 81 (day * 30)]
    [.appended 80, .acked 1, .idle]
    (bx .relay (last := 80) (lastAt := 0) (entries := [e80 (acked := true) (blob := false)])),
  -- Machine-checked and Differential representatives, by requirement.
  trace (mb "The mailbox sequence is the transaction number" "Machine-checked sequence") s0 (bx)
    [.arrive 3 5 (arr "x" bob), .arrive 3 6 (arr "y" bob)]
    [.appended 3, .error "sequence-regression"]
    (bx (last := 3) (lastAt := 5) (entries := [ent 3 "x" bob 5])),
  trace (mb "The mailbox sequence is the transaction number" "Differential sequence") s0 (bx)
    [.arrive 5 10 (arr "a" bob), .tick 4 20, .arrive 7 30 (arr "b" bob), .arrive 8 25 (arr "c" bob)]
    [.appended 5, .idle, .appended 7, .error "sequence-regression"]
    (bx (last := 7) (lastAt := 30) (entries := [ent 5 "a" bob 10, ent 7 "b" bob 30])),
  trace (mb "Every accepted arrival has exactly one entry" "Machine-checked no loss") s0 (bx)
    [.arrive 1 1 (arr "p" bob), .arrive 2 2 (arr "q" bob (custody := .owner) (outcome := .receiptOnly))]
    [.appended 1, .appended 2]
    (bx (last := 2) (lastAt := 2) (entries := [ent 1 "p" bob 1, ent 2 "q" bob 2 (custody := .owner)])),
  trace (mb "Every accepted arrival has exactly one entry" "Differential no loss") s0 (bx .relay)
    [.arrive 1 1 (arr "q" bob (custody := .owner) (outcome := .receiptOnly)), .pull owner none 0 {} 50 2]
    [.appended 1, .entries [ent 1 "q" bob 1 (custody := .owner) (opq := true)]]
    (bx .relay (last := 1) (lastAt := 1) (entries := [ent 1 "q" bob 1 (custody := .owner) (opq := true)])),
  trace (mb "Duplicate arrivals are idempotent" "Machine-checked idempotent arrival") s0 (bx)
    [.arrive 10 1 (arr "h" bob), .arrive 11 2 (arr "h" bob), .arrive 12 3 (arr "h" bob)]
    [.appended 10, .existing 10, .existing 10]
    (bx (last := 10) (lastAt := 1) (entries := [ent 10 "h" bob 1])),
  trace (mb "Duplicate arrivals are idempotent" "Differential duplicates") s0 (bx)
    [.arrive 5 1 (arr "h" bob), .arrive 3 2 (arr "h" bob)]
    [.appended 5, .existing 5]
    (bx (last := 5) (lastAt := 1) (entries := [ent 5 "h" bob 1])),
  trace (mb "Order is FIFO per sender only" "Machine-checked per-sender order") s0 (bx)
    [.arrive 1 10 (arr "b1" bob), .arrive 2 11 (arr "c1" carol), .arrive 3 12 (arr "b2" bob),
     .arrive 4 13 (arr "c2" carol)]
    [.appended 1, .appended 2, .appended 3, .appended 4]
    (bx (last := 4) (lastAt := 13) (entries :=
      [ent 1 "b1" bob 10, ent 2 "c1" carol 11, ent 3 "b2" bob 12, ent 4 "c2" carol 13])),
  trace (mb "Order is FIFO per sender only" "Differential order") s0 (bx)
    [.arrive 1 10 (arr "b1" bob), .arrive 2 11 (arr "c1" carol), .arrive 3 12 (arr "b2" bob),
     .arrive 4 13 (arr "c2" carol), .pull owner none 0 { sender := some carol } 50 20]
    [.appended 1, .appended 2, .appended 3, .appended 4,
     .entries [ent 2 "c1" carol 11, ent 4 "c2" carol 13]]
    (bx (last := 4) (lastAt := 13) (entries :=
      [ent 1 "b1" bob 10, ent 2 "c1" carol 11, ent 3 "b2" bob 12, ent 4 "c2" carol 13])),
  trace (mb "Pull returns visible entries after the cursor" "Machine-checked pull") s0 (bx)
    (mixedOps ++ [.pull owner none 1 {} 50 2000])
    (mixedReplies ++ [.entries [e2, e3]]) mixedBox,
  trace (mb "Pull returns visible entries after the cursor" "Differential pull") s0 (bx)
    (mixedOps ++ [.pull agentA (some gA) 0 {} 1 2000])
    (mixedReplies ++ [.entries [e1]]) mixedBox,
  trace (mb "Paging from the last sequence loses nothing" "Machine-checked no gap") s0 (bx)
    (gappyOps ++ [.pull agentA (some gA) 59 {} 1 1000, .pull agentA (some gA) 60 {} 1 1000,
      .pull agentA (some gA) 63 {} 1 1000])
    (gappyReplies ++ [.entries [gA60], .entries [gA63], .entries [gA64]]) gappyBox,
  trace (mb "Paging from the last sequence loses nothing" "Differential paging") s0 (bx)
    (gappyOps ++ [.pull owner none 59 { sender := some bob } 3 1000,
      .pull owner none 62 { sender := some bob } 3 1000])
    (gappyReplies ++ [.entries [gA60, ent 61 "b" bob 2 (p := other), ent 62 "c" bob 3 (p := other)],
      .entries [gA63, gA64]]) gappyBox,
  trace (mb "Ack keeps the receipt and applies retention" "Machine-checked ack") s0 (bx)
    [.arrive 61 1 (arr "m61" bob (ret := .untilAck)), .ack owner none (.one "m61") 2,
     .ack agentA (some gA) (.one "m61") 3]
    [.appended 61, .acked 1, .acked 0]
    (bx (last := 61) (lastAt := 1) (entries :=
      [ent 61 "m61" bob 1 (ret := .untilAck) (acked := true) (blob := false)])),
  trace (mb "Ack up to a cursor covers only what the acker may ack" "Machine-checked bounded ack") s0
    (bx)
    (gappyOps ++ [.ack owner none (.upTo 62) 10])
    (gappyReplies ++ [.acked 3])
    (bx (last := 64) (lastAt := 5) (entries :=
      [ent 60 "a" bob 1 (acked := true), ent 61 "b" bob 2 (p := other) (acked := true),
       ent 62 "c" bob 3 (p := other) (acked := true), gA63, gA64])),
  trace (mb "Ack up to a cursor covers only what the acker may ack" "Differential bounded ack") s0
    (bx)
    [.arrive 60 1 (arr "a" bob), .arrive 61 2 (arr "b" bob), .claim agentB (some gB) "b" 30000 10,
     .ack agentA (some gA) (.upTo 61) 11]
    [.appended 60, .appended 61, .leased 30010, .acked 1]
    (bx (last := 61) (lastAt := 2) (entries := [ent 60 "a" bob 1 (acked := true), ent 61 "b" bob 2])
      (leases := [⟨"b", agentB, 30010, some "gB"⟩])),
  trace (mb "Leases are exclusive and expire at node time" "Machine-checked leases") s0 (bx)
    [.arrive 61 1 (arr "m61" bob), .claim agentA (some gA) "m61" 1000 10, .release agentA "m61" 11,
     .claim agentB (some gB) "m61" 1000 12]
    [.appended 61, .leased 1010, .released, .leased 1012]
    (bx (last := 61) (lastAt := 1) (entries := [ent 61 "m61" bob 1]) (leases := [leaseB 1012])),
  trace (mb "Leases end when their grant is revoked" "Machine-checked revocation releases leases")
    (stateWith [("gA", 5000)]) (bx)
    [.arrive 61 1 (arr "m61" bob), .claim agentA (some gA) "m61" 30000 1000,
     .claim owner none "m61" 30000 5000]
    [.appended 61, .leased 31000, .leased 35000]
    (bx (last := 61) (lastAt := 1) (entries := [ent 61 "m61" bob 1])
      (leases := [⟨"m61", owner, 35000, none⟩])),
  trace (mb "Leases end when their grant is revoked" "Differential leases under revocation")
    (stateWith [("gB", 3000)]) (bx)
    [.arrive 61 1 (arr "m61" bob), .claim agentB (some gB) "m61" 30000 1000,
     .claim agentA (some gA) "m61" 30000 3000]
    [.appended 61, .leased 31000, .leased 33000]
    (bx (last := 61) (lastAt := 1) (entries := [ent 61 "m61" bob 1]) (leases := [leaseA 33000])),
  trace (mb "Requests time out at their deadline" "Machine-checked timeouts") s0 (bx)
    [.arrive 1 0 request, .tick 2 59999, .tick 3 60000, .tick 4 60001]
    [.appended 1, .idle, .appended 3, .idle]
    (bx (last := 3) (lastAt := 60000) (entries := [reqEntry, timeoutOf 3 60000])),
  trace (mb "Requests time out at their deadline" "Differential timeouts") s0 (bx)
    [.arrive 5 0 request, .tick 4 60000]
    [.appended 5, .idle]
    (bx (last := 5) (lastAt := 0) (entries := [ent 5 "req" bob 0 (deadline := some 60000)])),
  trace (mb "Late and unmatched replies are refused" "Machine-checked late replies") s0 (bx)
    [.arrive 1 0 request, .arrive 2 60000 (reply_ 60000)]
    [.appended 1, .refused .admission "reply-after-timeout"]
    (bx (last := 2) (lastAt := 60000) (entries := [reqEntry])
      (refused := [⟨"rep", .admission, "reply-after-timeout", 60000⟩])),
  trace (mb "Late and unmatched replies are refused" "Differential late replies") s0 (bx)
    [.arrive 1 0 (arr "m" bob), .arrive 2 5 (arr "rep" carol (replyTo := some "m"))]
    [.appended 1, .appended 2]
    (bx (last := 2) (lastAt := 5) (entries := [ent 1 "m" bob 0, ent 2 "rep" carol 5 (parent := some "m")])),
  trace (mb "Refused arrivals get a receipt but no entry" "Machine-checked refusals") s0 (bx)
    [.arrive 1 1 (arr "s" stranger (outcome := .refused .envelope "relationship-required")),
     .arrive 2 2 (arr "s" stranger)]
    [.refused .envelope "relationship-required", .appended 2]
    (bx (last := 2) (lastAt := 2) (entries := [ent 2 "s" stranger 2])
      (refused := [⟨"s", .envelope, "relationship-required", 1⟩])),
  trace (mb "Refused arrivals get a receipt but no entry" "Differential refusals") s0 (bx)
    [.arrive 5 1 (arr "a" bob),
     .arrive 4 2 (arr "s" stranger (outcome := .refused .envelope "relationship-required"))]
    [.appended 5, .error "sequence-regression"]
    (bx (last := 5) (lastAt := 1) (entries := [ent 5 "a" bob 1])),
  trace (mb "Subscriptions end when their grant is revoked" "Revocation during a subscription")
    (stateWith [("gA", 2000)]) (bx)
    [.arrive 1 1000 (arr "early" bob), .pull agentA (some gA) 0 {} 50 1500,
     .arrive 2 2001 (arr "late" bob), .pull agentA (some gA) 1 {} 50 2500]
    [.appended 1, .entries [ent 1 "early" bob 1000], .appended 2, .entries []]
    (bx (last := 2) (lastAt := 2001) (entries := [ent 1 "early" bob 1000, ent 2 "late" bob 2001])),
  trace (mb "Subscriptions end when their grant is revoked" "Machine-checked revocation")
    (stateWith [("gA", 2000)]) (bx)
    [.arrive 1 1 (arr "e" bob), .pull agentA (some gA) 0 {} 50 3000, .pull owner none 0 {} 50 3000]
    [.appended 1, .entries [], .entries [ent 1 "e" bob 1]]
    (bx (last := 1) (lastAt := 1) (entries := [ent 1 "e" bob 1])),
  trace (mb "Subscriptions end when their grant is revoked" "Differential revocation")
    (stateWith [("gA", 2000)]) (bx)
    [.arrive 1 1 (arr "e" bob), .pull agentB (some gB) 0 {} 50 3000]
    [.appended 1, .entries [ent 1 "e" bob 1]]
    (bx (last := 1) (lastAt := 1) (entries := [ent 1 "e" bob 1])),
  trace (mb "Owner-custody entries stay opaque on the relay" "Machine-checked opacity") s0 (bx .relay)
    [.arrive 80 0 m80, .arrive 81 1 (arr "n81" bob), .pull agentA (some gA) 0 {} 50 2,
     .ack agentA (some gA) (.one "m80") 3]
    [.appended 80, .appended 81, .entries [ent 81 "n81" bob 1], .error "ack-not-permitted"]
    (bx .relay (last := 81) (lastAt := 1) (entries := [e80, ent 81 "n81" bob 1])),
  trace (mb "Owner-custody entries stay opaque on the relay" "Differential opacity") s0 (bx)
    [.arrive 80 0 m80, .pull agentA (some gA) 0 {} 50 1]
    [.appended 80, .entries [ent 80 "m80" bob 0 (custody := .owner)]]
    (bx (last := 80) (lastAt := 0) (entries := [ent 80 "m80" bob 0 (custody := .owner)])),
  trace (mb "Unfetched owner-custody payloads expire on the relay" "Machine-checked unfetched expiry")
    s0 (bx .relay)
    [.arrive 80 0 m80, .tick 81 (day * 30 - 1), .pull owner none 0 {} 50 (day * 30 - 1),
     .tick 82 (day * 30)]
    [.appended 80, .idle, .entries [e80], .idle]
    (bx .relay (last := 80) (lastAt := 0) (entries := [e80 (blob := false)])),
  trace (mb "Unfetched owner-custody payloads expire on the relay" "Differential unfetched expiry")
    s0 (bx)
    [.arrive 80 0 m80, .tick 81 (day * 30)]
    [.appended 80, .idle]
    (bx (last := 80) (lastAt := 0) (entries := [ent 80 "m80" bob 0 (custody := .owner)]))
]

end Oracle.MailboxScenarios
