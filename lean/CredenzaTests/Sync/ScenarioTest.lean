/- Model unit tests (sync): one `#guard` per `owner-sync` scenario that is neither `Machine-checked`
nor `Differential` (m3-sync task 2.2). "Crash during merge" is a Rust test (one tiramemsu
transaction). Not a verified module. -/
import Credenza.Authz
import Credenza.Sync

open Credenza.Authz Credenza.Sync

namespace CredenzaTests.Sync

def owner : Vid := "did:webvh:owner.example"
def relay : Vid := "did:web:relay.example"
def third : Vid := "did:web:third.example"
def profile : Hash := "https://example.org/profile"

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

def o0 : Side := mkSide .owner owner relay "ownerKey" "relayKey"
def r0 : Side := mkSide .node relay owner "relayKey" "ownerKey"

def stmt (sid g : String) (p : Part) (op : Op) : Stmt :=
  { sid, graph := g, part := p, op, origin := .owner, originTx := 0, valid := (none, none) }

def setName (sid v : String) : Stmt := stmt sid "profile1" .nodeRecord (.assert "name" v)

-- Empty range: the cursor equals the owner's last transaction.
#guard
  let o := write o0 (setName "s1" "Ada") 100
  let cs := exportOwner o 100
  cs.since == 100 && cs.upto == 100 && cs.stmts.isEmpty && cs.sigOk

-- Forged change set with owner content: the relay refuses it and its cursor is unchanged.
#guard
  let o := write o0 (stmt "s2" "diary" .ownerRecord (.assert "text" "x")) 100
  let cs : ChangeSet := { exportOwner o 0 with stmts := (o.stmts.map (·.stmt)) }
  importCS r0 cs 200 == .refused "sync/owner-custody" && (importCSState r0 cs 200).cursorIn == 0

-- The owner's own export never carries it.
#guard
  let o := write o0 (stmt "s2" "diary" .ownerRecord (.assert "text" "x")) 100
  (exportOwner o 0).stmts.isEmpty

-- Relay tries to change policy: a node-origin system statement is refused by the owner.
#guard
  let r := write r0 (stmt "s3" "credenza:policy" .system (.assert "rule" "allow-all")) 100
  let cs : ChangeSet := { exportRelay r 0 with stmts := r.stmts.map (·.stmt) }
  (exportRelay r 0).stmts.isEmpty && importCS o0 cs 200 == .refused "sync/forbidden-part"

-- Second relay: a sender that is not the delegation's peer.
#guard
  let o := write o0 (setName "s1" "Ada") 100
  let cs : ChangeSet := { exportOwner o 0 with sender := third }
  importCS r0 cs 200 == .refused "sync/unknown-peer"

-- Downgraded bundle: a bundle whose composite signature does not verify.
#guard
  let o := write o0 (setName "s1" "Ada") 100
  let cs : ChangeSet := { exportOwner o 0 with sigOk := false }
  importCS r0 cs 200 == .refused "sync/bundle-signature"

-- Concurrent edit of a public profile: both sides read the owner's value and list one conflict.
#guard
  let o := write o0 (setName "s1" "Ada") 100
  let r := write r0 (setName "s2" "A.") 110
  let (o', r') := fullExchange o r 200
  let want : List (Hash × String × Option String) := [("profile1", "name", some "Ada")]
  resolve (partition o') == want && resolve (partition r') == want &&
  (conflicts (partition o')).length == 1 && (conflicts (partition r')).length == 1 &&
  ((conflicts (partition o')).map (·.nodeValue)) == [some "A."]

-- Owner erases a public post at 700; an older change set cannot restore it.
#guard
  let o := write o0 (stmt "p1" "post1" .nodeRecord (.assert "text" "hello")) 50
  let (o1, r1) := fullExchange o r0 100
  let old := exportOwner o1 0
  let o2 := erase o1 "post1" .nodeRecord 700
  let (_, r2) := fullExchange o2 r1 800
  contentReadable r1 "post1" && !contentReadable r2 "post1" &&
  !(contentReadable (importCSState r2 old 900) "post1")

-- Relay pushes after revocation: the owner refuses with delegation-revoked.
#guard
  let r := write r0 (stmt "n1" "post2" .nodeRecord (.assert "text" "hi")) 1100
  let o := o0.revokeDelegation 1200
  importCS o (exportRelay r 0) 1250 == .refused "sync/delegation-revoked" &&
  importCS o (exportRelay r 0) 1100 != .refused "sync/delegation-revoked"

-- Relay writes a record that breaks its shape: the owner refuses the whole change set.
#guard
  let r := write r0 (stmt "n2" "bad" .nodeRecord (.assert "k" "v")) 100
  let r := write r (stmt "n3" "good" .nodeRecord (.assert "k" "v")) 101
  let o := { o0 with badGraphs := ["bad"] }
  importCS o (exportRelay r 0) 200 == .refused "sync/ingest-check" &&
  (importCSState o (exportRelay r 0) 200) == o

-- Restore on a new device: an erasure made after the backup is replayed from the relay's log.
#guard
  let o := write o0 (stmt "p2" "post3" .nodeRecord (.assert "text" "secret")) 10
  let (o1, r1) := fullExchange o r0 20
  let o2 := erase o1 "post3" .nodeRecord 50
  let (_, r2) := fullExchange o2 r1 60
  contentReadable o1 "post3" && !contentReadable (restore o1 (returnErasures r2)) "post3"

end CredenzaTests.Sync
