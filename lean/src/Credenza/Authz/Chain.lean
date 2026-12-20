/-
Grant-chain resolution with fuel, timestamped revocation and chain validity. Verified module.
-/
import Credenza.Authz.Scope

namespace Credenza.Authz

def findGrantIn (gs : List Grant) (gid : Hash) : Option Grant := gs.find? (·.id == gid)

/-- Follow `parent` links from `gid`, leaf first. `none` on a missing link or when the fuel runs
out, which is how a cycle or an over-long chain ends. -/
def resolveIn (gs : List Grant) : Nat → Hash → Option (List Grant)
  | 0, _ => none
  | n + 1, gid => match findGrantIn gs gid with
    | none => none
    | some g => match g.parent with
      | none => some [g]
      | some pid => (resolveIn gs n pid).map (g :: ·)

def findGrant (s : State) (gid : Hash) : Option Grant := findGrantIn s.grants gid

/-- The chain of `gid`, leaf first, with fuel `maxDepth + 1`. -/
def resolve (s : State) (gid : Hash) : Option (List Grant) := resolveIn s.grants (s.maxDepth + 1) gid

/-- `gid` was revoked at or before node time `t`. -/
def revokedB (s : State) (gid : Hash) (t : Time) : Bool :=
  s.revoked.any fun e => e.1 == gid && e.2 ≤ t

def revokedBy (s : State) (gid : Hash) (t : Time) : Prop := revokedB s gid t = true

/-- Consecutive `(child, parent)` pairs of a leaf-first chain. -/
def parentPairs : List Grant → List (Grant × Grant)
  | g :: g' :: rest => (g, g') :: parentPairs (g' :: rest)
  | _ => []

/-- The structural and temporal rules of a chain at node time `t`: owner root, delegation links with
verified proofs, issuer links, attenuation, no revocation at or before `t`, `t` in every window. -/
def linksOk (s : State) (t : Time) (c : List Grant) : Bool :=
  (match c.getLast? with
    | some r => r.issuer == s.owner
    | none => false) &&
  c.all (fun g => g.kind == .delegation && g.proofOk && !revokedB s g.id t &&
    inWindow g.scope.window t) &&
  (parentPairs c).all (fun p => p.1.issuer == p.2.grantee && Scope.withinB p.1.scope p.2.scope)

/-- Every link's condition holds for `x` and every link's filter matches `v`. -/
def condsOk (s : State) (x : Ctx) (v : View) (c : List Grant) : Bool :=
  c.all fun g => evalCond s x g.scope.condition && g.scope.filter.matches v

/-- A resolved chain authorizes `m`: valid links at `m.at`, conditions and filters, leaf grantee is
the author, and the leaf scope covers the message's protocol, path and action. -/
def chainValidB (s : State) (m : Message) (c : List Grant) : Bool :=
  linksOk s m.at c && condsOk s (ctxOf m) (viewOf m) c &&
  match c.head? with
  | some l => l.grantee == m.author && coversB l.scope m.protocol m.path &&
      l.scope.actions.contains m.action
  | none => false

/-- `c` is the chain resolved from the message's grant reference and it authorizes the message. -/
def ChainValid (s : State) (m : Message) (c : List Grant) : Prop :=
  ∃ gid, m.grant = some gid ∧ resolve s gid = some c ∧ chainValidB s m c = true

def chainGrants (s : State) (ids : List Hash) : List Grant := ids.filterMap (findGrant s)

def chainOfGrant (s : State) (g : Grant) : List Grant := (resolve s g.id).getD []

end Credenza.Authz
