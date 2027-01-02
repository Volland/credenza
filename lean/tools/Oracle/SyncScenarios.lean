/-
Hand-written oracle cases for sync (m3-sync task 4.1): one case per scenario of
`specs/owner-sync/spec.md`, 41 in all. "Crash during merge" needs a tiramemsu transaction, which the
model does not have, so its case shows the model's side of it: an import that does not commit leaves
the side as it was, and the same change set then imports. The real crash is a Rust store test. The
case id is `owner-sync/<Requirement>/<Scenario>`.

The traces are written by hand; their expected results are what the model computes, and the
properties each trace exists to show are asserted independently in `checks`, which `--self-test`
runs. (The mailbox corpus writes every reply by hand; a sync observation holds both sides' resolved
partitions and readable flags after every step, which makes that impractical.)

`lake exe cz-oracle --emit-corpus sync` writes them with their expected result under `expect`;
`lean/oracle/cases/sync/sync.jsonl` holds them, and `lake exe cz-oracle --check oracle/cases/sync`
runs them through the model.
-/
import Oracle.Scenarios

namespace Oracle.SyncScenarios
open Credenza.Authz
open Credenza.Sync
open Oracle.Scenarios (Scenario)

/-! ## The world -/

def owner : Vid := "did:webvh:owner.example"
def relay : Vid := "did:web:relay.example"
def third : Vid := "did:web:third.example"
def profile : Hash := "https://example.org/profile"
def ownerKey : String := "ownerKey"
def relayKey : String := "relayKey"

def nodeGrant : Grant :=
  { id := "gNode", kind := .delegation, issuer := owner, grantee := relay,
    scope := { protocol := profile, path := ["profile"], actions := [.create, .read, .update],
               window := ⟨0, none⟩, depth := 0, history := true, condition := .always, filter := .any },
    parent := none, proofOk := true }

def authz : State :=
  { owner, protocols := [], grants := [nodeGrant], revoked := [], records := [], relationships := [],
    facts := [], maxDepth := 3 }

def mkSide (role : Origin) (me peer myKey peerKey : String) : Side :=
  { role, me, myKey, peer, peerKey, authz, delegation := "gNode", stmts := [], last := 0,
    cursorIn := 0, erasureLog := [], badGraphs := [] }

def o0 : Side := mkSide .owner owner relay ownerKey relayKey
def r0 : Side := mkSide .node relay owner relayKey ownerKey

/-- A statement for `write`, which sets the origin and origin time itself. -/
def stm (sid g : String) (p : Part) (op : Op) (valid : Option Nat × Option Nat := (none, none)) : Stmt :=
  { sid, graph := g, part := p, op, origin := .owner, originTx := 0, valid }

def put (sid g : String) (p : Part) (k v : String) : Stmt := stm sid g p (.assert k v)

/-- A statement of a hand-made change set: origin and origin time given. -/
def sOf (origin : Origin) (tx : Time) (sid g : String) (p : Part) (op : Op)
    (valid : Option Nat × Option Nat := (none, none)) : Stmt :=
  { sid, graph := g, part := p, op, origin, originTx := tx, valid }

def build (sd : Side) (ws : List (Stmt × Time)) : Side :=
  ws.foldl (fun s w => write s w.1 w.2) sd

def mkCs (sender signer : Vid) (keyAt : String) (since upto : Time) (stmts : List Stmt)
    (sigOk : Bool := true) (erasures : List ErasureReq := []) : ChangeSet :=
  { sender, signer, sigOk, keyAt, since, upto, bundle := s!"b:{sender}:{since}:{upto}", stmts, erasures }

def fromOwner (since upto : Time) (stmts : List Stmt) : ChangeSet :=
  mkCs owner owner ownerKey since upto stmts
def fromRelay (since upto : Time) (stmts : List Stmt) : ChangeSet :=
  mkCs relay relay relayKey since upto stmts

/-- An owner holding one statement of each part. -/
def oMix : Side :=
  build o0 [(put "sys1" "credenza:policy" .system "rule" "allow", 10),
            (put "n1" "profile1" .nodeRecord "name" "Ada", 20),
            (put "c1" "diary" .ownerRecord "text" "private", 30),
            (put "rc1" "receipt1" .receipt "status" "ok", 40)]

def sc (id : String) (c : Case) : Scenario := ⟨"owner-sync/" ++ id, c, c.run⟩

abbrev P1 := "Owner-custody content never reaches the relay"
abbrev P2 := "Owner export to the relay is exact"
abbrev P3 := "Relay exports only node records and receipts"
abbrev P4 := "Change sets travel only between owner and node VIDs over TSP"
abbrev P5 := "Import trusts exactly the peer's key"
abbrev P6 := "Sync cursors advance only on committed merge"
abbrev P7 := "Sync replays are idempotent"
abbrev P8 := "Conflicts arise only on node-custody records"
abbrev P9 := "Owner origin takes precedence in conflicts"
abbrev P10 := "Owner and relay converge"
abbrev P11 := "Erasure propagates through sync"
abbrev P12 := "Revoked node delegation stops sync"
abbrev P13 := "Merge preserves valid time and origin"
abbrev P14 := "Merged statements pass the ingest checks"
abbrev P15 := "The erasure log reaches the relay"

/-- Trace helpers: the pair starts empty unless given. -/
def trace (steps : List Step) (o : Side := o0) (r : Side := r0) : Case := .syncTrace o r steps

open Step in
def scenarios : List Scenario := [
  -- 1 Owner-custody content never reaches the relay
  sc s!"{P1}/Machine-checked partition safety" (.syncExport oMix 0),
  sc s!"{P1}/Differential partition safety" (.syncExport oMix 15),
  sc s!"{P1}/Forged change set with owner content"
    (.syncImport r0 (fromOwner 0 100 [sOf .owner 30 "c1" "diary" .ownerRecord (.assert "text" "x")]) 200),
  -- 2 Owner export to the relay is exact
  sc s!"{P2}/Machine-checked exact export" (.syncExport oMix 20),
  sc s!"{P2}/Differential exact export"
    (trace [write .owner (put "a" "g1" .nodeRecord "k" "1") 10, write .owner (put "b" "g2" .nodeRecord "k" "2") 20,
            write .owner (put "c" "g3" .nodeRecord "k" "3") 30,
            publish .owner 0 50, publish .owner 30 50, publish .owner 40 50]),
  sc s!"{P2}/Empty range" (.syncExport (build o0 [(put "n1" "profile1" .nodeRecord "name" "Ada", 100)]) 100),
  -- 3 Relay exports only node records and receipts
  sc s!"{P3}/Machine-checked relay export parts"
    (.syncExport
      (build (importCSState r0 (fromOwner 0 100 [sOf .owner 10 "sys1" "credenza:policy" .system (.assert "rule" "allow"),
                                                 sOf .owner 20 "n1" "profile1" .nodeRecord (.assert "name" "Ada")]) 150)
        [(put "n2" "post1" .nodeRecord "text" "hi", 160), (put "rc2" "receipt2" .receipt "status" "ok", 170),
         (put "sys2" "credenza:policy" .system "rule" "deny", 180)]) 0),
  sc s!"{P3}/Differential relay export parts"
    (.syncImport o0 (fromRelay 0 100 [sOf .node 50 "c9" "diary" .ownerRecord (.assert "text" "x")]) 200),
  sc s!"{P3}/Relay tries to change policy"
    (.syncImport o0 (fromRelay 0 100 [sOf .node 50 "sys9" "credenza:policy" .system (.assert "rule" "allow-all")]) 200),
  -- 4 Change sets travel only between owner and node VIDs over TSP
  sc s!"{P4}/Machine-checked peer binding"
    (.syncImport r0 (mkCs third third ownerKey 0 100 [sOf .owner 10 "a" "g" .nodeRecord (.assert "k" "v")]) 200),
  sc s!"{P4}/Differential peer binding"
    (trace [inject .node (fromOwner 0 100 [sOf .owner 10 "a" "g" .nodeRecord (.assert "k" "v")]) 200,
            inject .node (mkCs relay relay relayKey 100 200 [sOf .node 150 "b" "g" .nodeRecord (.assert "k" "w")]) 210,
            inject .node (mkCs third third ownerKey 100 200 [sOf .owner 150 "c" "g" .nodeRecord (.assert "k" "x")]) 220]),
  sc s!"{P4}/Second relay"
    (.syncImport o0 (mkCs third third relayKey 0 100 [sOf .node 50 "a" "g" .nodeRecord (.assert "k" "v")]) 200),
  -- 5 Import trusts exactly the peer's key
  sc s!"{P5}/Machine-checked trust policy"
    (.syncImport r0 (mkCs owner third ownerKey 0 100 [sOf .owner 10 "a" "g" .nodeRecord (.assert "k" "v")]) 200),
  sc s!"{P5}/Differential trust policy"
    (trace [inject .node (fromOwner 0 100 [sOf .owner 10 "a" "g" .nodeRecord (.assert "k" "v")]) 200,
            inject .node (mkCs owner third ownerKey 100 200 [sOf .owner 110 "b" "g" .nodeRecord (.assert "k" "w")]) 210,
            inject .node (mkCs owner owner ownerKey 100 200 [sOf .owner 110 "b" "g" .nodeRecord (.assert "k" "w")]
              (sigOk := false)) 220,
            inject .node (mkCs owner owner "ownerKeyOld" 100 200 [sOf .owner 110 "b" "g" .nodeRecord (.assert "k" "w")]) 230]),
  sc s!"{P5}/Downgraded bundle"
    (.syncImport r0 (mkCs owner owner ownerKey 0 100 [sOf .owner 10 "a" "g" .nodeRecord (.assert "k" "v")]
      (sigOk := false)) 200),
  -- 6 Sync cursors advance only on committed merge
  sc s!"{P6}/Machine-checked cursor discipline"
    (.syncImport r0 (fromOwner 0 100 [sOf .owner 10 "a" "g" .nodeRecord (.assert "k" "v")]) 200),
  sc s!"{P6}/Differential cursor discipline"
    (trace [write .owner (put "w1" "g1" .nodeRecord "k" "1") 10, publish .owner 0 20,
            write .owner (put "w2" "g2" .nodeRecord "k" "2") 30, publish .owner 10 40,
            deliver 1 50, deliver 0 60, deliver 1 70, deliver 0 80, deliver 1 90]),
  sc s!"{P6}/Crash during merge"
    (trace [write .owner (put "w1" "g1" .nodeRecord "k" "1") 10, publish .owner 0 20,
            write .owner (put "w2" "g2" .nodeRecord "k" "2") 30, publish .owner 10 40,
            deliver 1 50, deliver 0 60, deliver 1 70]),
  -- 7 Sync replays are idempotent
  sc s!"{P7}/Machine-checked idempotence"
    (trace [write .owner (put "w1" "g1" .nodeRecord "k" "1") 10, publish .owner 0 20, deliver 0 30, deliver 0 40]),
  sc s!"{P7}/Differential idempotence"
    (trace [write .owner (put "w1" "g1" .nodeRecord "k" "1") 10, write .node (put "x1" "g2" .nodeRecord "k" "2") 12,
            publish .owner 0 20, publish .node 0 20,
            deliver 0 30, deliver 0 31, deliver 0 32, deliver 1 33, deliver 1 34]),
  -- 8 Conflicts arise only on node-custody records
  sc s!"{P8}/Machine-checked conflict scope"
    (trace [write .owner (put "o1" "g1" .nodeRecord "k" "a") 10, write .node (put "r1" "g1" .nodeRecord "k" "b") 11,
            write .owner (put "o2" "credenza:policy" .system "k" "a") 12,
            write .node (put "r2" "credenza:policy" .system "k" "b") 13, exchange 100]),
  sc s!"{P8}/Differential conflict scope"
    (trace [write .owner (put "o1" "g1" .nodeRecord "k" "a") 10, write .node (put "r1" "g1" .nodeRecord "k" "b") 11,
            write .owner (put "o2" "credenza:policy" .system "k" "a") 12,
            write .node (put "r2" "credenza:policy" .system "k" "b") 13,
            write .owner (put "o3" "receipt1" .receipt "k" "a") 14, write .node (put "r3" "receipt1" .receipt "k" "b") 15,
            exchange 100]),
  -- 9 Owner origin takes precedence in conflicts
  sc s!"{P9}/Machine-checked owner precedence"
    (trace [write .node (put "r1" "g1" .nodeRecord "k" "node") 5, write .owner (put "o1" "g1" .nodeRecord "k" "owner") 10,
            exchange 100]),
  sc s!"{P9}/Differential owner precedence"
    (trace [write .node (put "r1" "g1" .nodeRecord "a" "node") 5, write .owner (put "o1" "g1" .nodeRecord "a" "owner") 10,
            write .owner (put "o2" "g1" .nodeRecord "b" "owner") 5, write .node (put "r2" "g1" .nodeRecord "b" "node") 10,
            exchange 100]),
  sc s!"{P9}/Concurrent edit of a public profile"
    (trace [write .owner (put "o1" "profile1" .nodeRecord "name" "Ada") 100,
            write .node (put "r1" "profile1" .nodeRecord "name" "A.") 110, exchange 200]),
  -- 10 Owner and relay converge
  sc s!"{P10}/Machine-checked convergence"
    (trace [write .owner (put "o1" "g1" .nodeRecord "k" "1") 10, publish .owner 0 15, deliver 0 20,
            write .node (put "r1" "g2" .nodeRecord "k" "2") 25, write .owner (put "o2" "g1" .nodeRecord "k" "3") 30,
            exchange 100]),
  sc s!"{P10}/Differential convergence"
    (trace [write .owner (put "o1" "g1" .nodeRecord "k" "1") 10, write .node (put "r1" "g1" .nodeRecord "k" "2") 11,
            publish .node 0 15, publish .owner 0 16, deliver 1 20, write .owner (put "o2" "g3" .nodeRecord "k" "4") 22,
            deliver 0 25, write .node (put "r2" "g4" .receipt "k" "5") 27, deliver 0 28, exchange 100, exchange 110]),
  -- 11 Erasure propagates through sync
  sc s!"{P11}/Machine-checked erasure propagation"
    (trace [write .owner (put "p1" "post1" .nodeRecord "text" "hello") 10, exchange 20,
            erase .owner "post1" .nodeRecord 30, exchange 40]),
  sc s!"{P11}/Differential erasure propagation"
    (trace [write .owner (put "p1" "post1" .nodeRecord "text" "hello") 10, publish .owner 0 12,
            erase .owner "post1" .nodeRecord 15, write .owner (put "p2" "post2" .nodeRecord "text" "hi") 16,
            exchange 20, erase .node "post2" .nodeRecord 25, deliver 0 30, exchange 40]),
  sc s!"{P11}/Owner erases a public post"
    (trace [write .owner (put "p1" "post1" .nodeRecord "text" "hello") 50, publish .owner 0 100, deliver 0 110,
            erase .owner "post1" .nodeRecord 700, exchange 800, deliver 0 900]),
  -- 12 Revoked node delegation stops sync
  sc s!"{P12}/Machine-checked revocation gate"
    (trace [write .owner (put "o1" "g1" .nodeRecord "k" "1") 10, publish .owner 0 100, revoke .owner 150,
            publish .owner 0 200, inject .owner (fromRelay 0 100 [sOf .node 50 "r1" "g2" .nodeRecord (.assert "k" "2")]) 210]),
  sc s!"{P12}/Differential revocation gate"
    (trace [write .node (put "r1" "g2" .nodeRecord "k" "1") 10, publish .node 0 250, write .node (put "r2" "g3" .nodeRecord "k" "2") 260,
            publish .node 0 270, revoke .owner 300, deliver 0 280, deliver 1 320, publish .owner 0 330]),
  sc s!"{P12}/Relay pushes after revocation"
    (trace [write .node (put "r1" "g2" .nodeRecord "k" "1") 1100, publish .node 0 1100, revoke .owner 1200, deliver 0 1250]),
  -- 13 Merge preserves valid time and origin
  sc s!"{P13}/Machine-checked provenance"
    (.syncImport r0 (fromOwner 0 100
      [sOf .owner 10 "a" "g" .nodeRecord (.assert "k" "v") (some 5, some 50)]) 200),
  sc s!"{P13}/Differential provenance"
    (.syncImport o0 (fromRelay 0 100
      [sOf .node 10 "a" "g1" .nodeRecord (.assert "k" "v") (some 5, none),
       sOf .node 20 "b" "g2" .receipt (.assert "k" "v") (none, some 90),
       sOf .node 30 "c" "g3" .nodeRecord (.assert "k" "v") (some 1, some 2),
       sOf .node 40 "d" "g4" .nodeRecord (.assert "k" "v")]) 200),
  -- 14 Merged statements pass the ingest checks
  sc s!"{P14}/Machine-checked merge re-check"
    (.syncImport { o0 with badGraphs := ["bad"] }
      (fromRelay 0 100 [sOf .node 10 "a" "bad" .nodeRecord (.assert "k" "v")]) 200),
  sc s!"{P14}/Differential merge re-check"
    (.syncImport { r0 with badGraphs := ["bad"] }
      (fromOwner 0 100 [sOf .owner 10 "a" "good1" .nodeRecord (.assert "k" "v"),
                        sOf .owner 20 "b" "bad" .nodeRecord (.assert "k" "v"),
                        sOf .owner 30 "c" "good2" .nodeRecord (.assert "k" "v")]) 200),
  sc s!"{P14}/Relay writes a record that breaks its shape"
    (trace [write .node (put "r1" "bad" .nodeRecord "k" "v") 100, write .node (put "r2" "good" .nodeRecord "k" "v") 101,
            publish .node 0 150, deliver 0 200] (o := { o0 with badGraphs := ["bad"] })),
  -- 15 The erasure log reaches the relay
  sc s!"{P15}/Machine-checked erasure log"
    (.syncExport (erase (build o0 [(put "p1" "post1" .nodeRecord "text" "hello", 10)]) "post1" .nodeRecord 50) 0),
  sc s!"{P15}/Differential erasure log"
    (trace [write .owner (put "p1" "post1" .nodeRecord "text" "a") 10, write .owner (put "p2" "post2" .nodeRecord "text" "b") 11,
            erase .owner "post1" .nodeRecord 20, snapshot .owner, erase .owner "post2" .nodeRecord 40,
            exchange 50, restore 0 .node]),
  sc s!"{P15}/Restore on a new device"
    (trace [write .owner (put "r" "record1" .nodeRecord "text" "secret") 10, snapshot .owner,
            erase .owner "record1" .nodeRecord 20, exchange 30, restore 0 .node])
]

/-! ## Independent checks -/

def resultOf (id : String) : Option Result :=
  (scenarios.find? (·.id == "owner-sync/" ++ id)).map (·.case.run)

/-- The last observation of a trace. -/
def lastObs (id : String) : Option Obs :=
  match resultOf id with
  | some (.syncTrace os) => os.getLast?
  | _ => none

def refusedWith (id rule : String) : Bool :=
  match resultOf id with
  | some (.syncImport (.refused r _)) => r == rule
  | _ => false

def outs (id : String) : List StepOut :=
  match resultOf id with
  | some (.syncTrace os) => os.map (·.out)
  | _ => []

/-- Each trace's point, asserted without the model's own output as the oracle. -/
def checks : List (String × Bool) := [
  ("forged owner content refused", refusedWith s!"{P1}/Forged change set with owner content" "sync/owner-custody"),
  ("owner export leaves out owner custody",
    match resultOf s!"{P1}/Machine-checked partition safety" with
    | some (.syncExport e) => e.ids == ["n1", "rc1", "sys1"]
    | _ => false),
  ("empty range", match resultOf s!"{P2}/Empty range" with
    | some (.syncExport e) => e.since == 100 && e.upto == 100 && e.ids.isEmpty
    | _ => false),
  ("policy change refused", refusedWith s!"{P3}/Relay tries to change policy" "sync/forbidden-part"),
  ("node owner-custody refused", refusedWith s!"{P3}/Differential relay export parts" "sync/forbidden-part"),
  ("second relay refused", refusedWith s!"{P4}/Second relay" "sync/unknown-peer"),
  ("peer binding", outs s!"{P4}/Differential peer binding" ==
    [.imported, .refused "sync/unknown-peer", .refused "sync/unknown-peer"]),
  ("trust", outs s!"{P5}/Differential trust policy" ==
    [.imported, .refused "sync/untrusted-signer", .refused "sync/bundle-signature", .refused "sync/untrusted-signer"]),
  ("downgraded bundle refused", refusedWith s!"{P5}/Downgraded bundle" "sync/bundle-signature"),
  ("cursor discipline", outs s!"{P6}/Differential cursor discipline" ==
    [.silent, .exported ["w1"], .silent, .exported ["w2"], .refused "sync/cursor-gap", .imported, .imported,
     .imported, .imported]),
  ("uncommitted import leaves the side, the retry succeeds", match resultOf s!"{P6}/Crash during merge" with
    | some (.syncTrace os) => match os[3]?, os[4]?, os[6]? with
      | some before, some refused, some after =>
          refused.out == .refused "sync/cursor-gap" && refused.relay == before.relay &&
          after.out == .imported && after.relay.cursorIn > before.relay.cursorIn
      | _, _, _ => false
    | _ => false),
  ("owner wins", match lastObs s!"{P9}/Concurrent edit of a public profile" with
    | some o => o.owner.resolved == [("profile1", "name", some "Ada")] &&
        o.relay.resolved == [("profile1", "name", some "Ada")] &&
        o.owner.conflicts.length == 1 && o.relay.conflicts.length == 1
    | none => false),
  ("conflicts only on node records", match lastObs s!"{P8}/Differential conflict scope" with
    | some o => (o.owner.conflicts ++ o.relay.conflicts).all (·.part == .nodeRecord) && o.owner.conflicts.length == 1
    | none => false),
  ("converged", match lastObs s!"{P10}/Differential convergence" with
    | some o => o.owner.resolved == o.relay.resolved
    | none => false),
  ("erased post unreadable on both", match lastObs s!"{P11}/Owner erases a public post" with
    | some o => o.owner.readable == [("post1", false)] && o.relay.readable == [("post1", false)]
    | none => false),
  ("revoked gate", outs s!"{P12}/Machine-checked revocation gate" ==
    [.silent, .exported ["o1"], .silent, .refused "sync/delegation-revoked", .refused "sync/delegation-revoked"]),
  ("relay pushes after revocation", outs s!"{P12}/Relay pushes after revocation" ==
    [.silent, .exported ["r1"], .silent, .refused "sync/delegation-revoked"]),
  ("provenance", match resultOf s!"{P13}/Machine-checked provenance" with
    | some (.syncImport (.ok added cur _ _ _)) =>
        cur == 100 && added.map (fun m => (m.stmt.valid, m.localTx)) == [((some 5, some 50), 200)]
    | _ => false),
  ("ingest refusal leaves cursor", match resultOf s!"{P14}/Differential merge re-check" with
    | some (.syncImport (.refused "sync/ingest-check" 0)) => true
    | _ => false),
  ("shape break refused", outs s!"{P14}/Relay writes a record that breaks its shape" ==
    [.silent, .silent, .exported ["r1", "r2"], .refused "sync/ingest-check"]),
  ("erasure log exported", match resultOf s!"{P15}/Machine-checked erasure log" with
    | some (.syncExport e) => e.erasures.map (·.graph) == ["post1"]
    | _ => false),
  ("restore on a new device", match lastObs s!"{P15}/Restore on a new device" with
    | some o => o.restored == [("record1", false)]
    | none => false)
]

end Oracle.SyncScenarios
