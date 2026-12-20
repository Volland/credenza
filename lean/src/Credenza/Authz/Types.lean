/-
The vocabulary of the authorization model (design D1 of m0-authz-model).

First-order types only, so every value serializes to JSON one-to-one and `cz-model` can mirror it.
Verified module: imports `Init` only.
-/
namespace Credenza.Authz

/-- A decentralized identifier. -/
abbrev Vid := String
/-- A content hash (grant id, record id, protocol hash). -/
abbrev Hash := String
/-- Node time: the node's receive time, increasing within one owner file. Never a client timestamp. -/
abbrev Time := Nat

inductive Action | create | read | update | delete | query | subscribe | process
  deriving DecidableEq, Repr

/-- Who holds the plaintext of a type: the node VID or only the owner VID (adr:0003). -/
inductive Custody | node | owner
  deriving DecidableEq, Repr

inductive Who
  /-- Any sender that passed the relationship check. -/
  | anyone
  /-- The author of the ancestor record at protocol path `anc`. -/
  | author (anc : List String)
  /-- The recipient of the ancestor record at protocol path `anc`. -/
  | recipient (anc : List String)
  /-- The recipient of some record at `path` in this protocol. -/
  | role (path : List String)
  deriving DecidableEq, Repr

structure ActionRule where
  who : Who
  can : List Action
  deriving DecidableEq, Repr

structure TypeRule where
  path : List String
  custody : Custody
  actions : List ActionRule
  deriving DecidableEq, Repr

structure Protocol where
  hash : Hash
  rules : List TypeRule
  deriving DecidableEq, Repr

/-- Whose facts a `fact` condition consults. -/
inductive Subject | sender | author
  deriving DecidableEq, Repr

/-- The closed condition language of policy rules and grant conditions. -/
inductive Cond
  | always
  | senderIn (vs : List Vid)
  | protocolIs (h : Hash)
  | actionIs (a : Action)
  | fact (pred : String) (who : Subject)
  | not (c : Cond)
  | and (a b : Cond)
  | or (a b : Cond)
  deriving DecidableEq, Repr

/-- The closed record filter of grants. -/
inductive Filter
  | any
  | authorIn (vs : List Vid)
  | recipientIn (vs : List Vid)
  | pathUnder (p : List String)
  | not (f : Filter)
  | and (a b : Filter)
  | or (a b : Filter)
  deriving DecidableEq, Repr

/-- The half-open interval `[start, stop)` of node time; `stop = none` is unbounded. -/
structure Window where
  start : Time
  stop : Option Time
  deriving DecidableEq, Repr

structure Scope where
  protocol : Hash
  path : List String
  actions : List Action
  window : Window
  depth : Nat
  history : Bool
  /-- `always` when the grant states no condition. -/
  condition : Cond
  /-- `any` when the grant states no filter. -/
  filter : Filter
  deriving DecidableEq, Repr

/-- `relay` grants are issued by an author to a forwarder (adr:0019); they never authorize. -/
inductive GrantKind | delegation | relay
  deriving DecidableEq, Repr

structure Grant where
  id : Hash
  kind : GrantKind
  issuer : Vid
  grantee : Vid
  scope : Scope
  parent : Option Hash
  /-- The issuer's proof verified at ingest. -/
  proofOk : Bool
  deriving DecidableEq, Repr

structure Record where
  id : Hash
  protocol : Hash
  path : List String
  author : Vid
  recipient : Option Vid
  parent : Option Hash
  addedAt : Time
  deriving DecidableEq, Repr

structure Message where
  author : Vid
  /-- From the TSP envelope. -/
  sender : Vid
  /-- The custody of the envelope's receiver VID. -/
  sealedTo : Custody
  protocol : Hash
  path : List String
  action : Action
  recipient : Option Vid
  parent : Option Hash
  grant : Option Hash
  /-- Node time of receipt, never a client timestamp. -/
  «at» : Time
  /-- The author's composite signature verified at ingest. -/
  authorSigOk : Bool
  deriving DecidableEq, Repr

inductive Stage | envelope | admission | post
  deriving DecidableEq, Repr

structure Rule where
  id : String
  stage : Stage
  /-- The rule refuses when this condition holds. -/
  deny : Cond
  deriving DecidableEq, Repr

abbrev Policy := List Rule

structure State where
  owner : Vid
  protocols : List Protocol
  grants : List Grant
  /-- Grant id and the node time the revocation was recorded. -/
  revoked : List (Hash × Time)
  records : List Record
  relationships : List Vid
  /-- Results of named predicates `(predicate, vid)`, computed by M1. -/
  facts : List (String × Vid)
  maxDepth : Nat
  deriving DecidableEq, Repr

/-- What conditions are evaluated against. -/
structure Ctx where
  sender : Vid
  author : Vid
  protocol : Hash
  action : Action
  deriving DecidableEq, Repr

/-- What filters are matched against. -/
structure View where
  protocol : Hash
  path : List String
  author : Vid
  recipient : Option Vid
  deriving DecidableEq, Repr

inductive Witness
  | owner
  | protocolAction (path : List String) (ix : Nat)
  | grantChain (ids : List Hash)
  deriving DecidableEq, Repr

inductive Decision
  | admit (w : Witness)
  | refuse (stage : Stage) (rule : String)
  deriving DecidableEq, Repr

inductive Host | relay | core
  deriving DecidableEq, Repr

inductive Outcome
  | receiptOnly
  | projected (w : Witness)
  | refused (stage : Stage) (rule : String)
  deriving DecidableEq, Repr

/-- Record a revocation of `gid` at node time `tr`. -/
def State.revoke (s : State) (gid : Hash) (tr : Time) : State :=
  { s with revoked := s.revoked ++ [(gid, tr)] }

def ctxOf (m : Message) : Ctx :=
  { sender := m.sender, author := m.author, protocol := m.protocol, action := m.action }

def viewOf (m : Message) : View :=
  { protocol := m.protocol, path := m.path, author := m.author, recipient := m.recipient }

def viewOfRecord (r : Record) : View :=
  { protocol := r.protocol, path := r.path, author := r.author, recipient := r.recipient }

end Credenza.Authz
