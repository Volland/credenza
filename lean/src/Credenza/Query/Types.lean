/-
The vocabulary of record queries (design D9 of m1-records-api).

The types are fixed in this change, the `named` request and `NamedQuery` included, so that
`m3-named-queries` refines functions and never changes a type a proof cases on.
First-order types only, so every value serializes to JSON one-to-one and `cz-query` can mirror it.
Verified module: imports `Init` and verified modules only.
-/
import Credenza.Authz

namespace Credenza.Query
open Credenza.Authz

/-- Valid time (content), seconds since the epoch. Never node time. -/
abbrev ValidTime := Nat

/-- A term of a named-query pattern. -/
inductive Term
  | var (x : String)
  | param (x : String)
  | iri (v : String)
  | lit (v : String)
  deriving DecidableEq, Repr

set_option linter.unusedVariables false in
/-- A declared named query (its language and evaluation belong to `m3-named-queries`). -/
structure NamedQuery where
  hash : Hash
  protocol : Hash
  params : List String
  pattern : List (Term × Term × Term)
  /-- Equality filters. -/
  filters : List (Term × Term)
  project : List String
  orderBy : List String
  limit : Nat
  /-- Rows, steps, bindings. -/
  budget : (rows : Nat) × (steps : Nat) × Nat
  deriving DecidableEq, Repr

/-- A record as seen by queries. The design calls the first field `rec`; it is `record` here
because a structure field named `rec` would clash with the recursor `Entry.rec`. -/
structure Entry where
  /-- `Authz.Record`: id, protocol, path, author, recipient, parent, addedAt. -/
  record : Record
  /-- Node time of the retraction. -/
  retractedAt : Option Time
  validFrom : Option ValidTime
  /-- The valid interval is `[validFrom, validUntil)`; an absent bound is unbounded. -/
  validUntil : Option ValidTime
  /-- Filterable projected attributes. -/
  attrs : List (String × String)
  /-- The record's named graph (projected triples). -/
  graph : List (String × String × String)
  deriving DecidableEq, Repr

structure QState where
  authz : State
  entries : List Entry
  approved : List Hash
  /-- Declared named queries, by protocol hash. -/
  namedQueries : List (Hash × NamedQuery)
  deriving DecidableEq, Repr

inductive Principal
  | owner
  | grantee (g : Grant)
  deriving DecidableEq, Repr

/-- The closed filter language of `query`. -/
inductive QFilter
  | any
  | protocolIs (h : Hash)
  | pathUnder (p : List String)
  | authorIn (vs : List Vid)
  | recipientIn (vs : List Vid)
  | attrEq (k v : String)
  | not (f : QFilter)
  | and (a b : QFilter)
  | or (a b : QFilter)
  deriving DecidableEq, Repr

/-- The order key of a row: node time, then record id (design D3). -/
structure Key where
  addedAt : Time
  id : Hash
  deriving Ord, DecidableEq, Repr

/-- Lexicographic order on keys: `addedAt`, then `id` (bytewise string order). -/
instance : LT Key := ⟨fun a b => a.addedAt < b.addedAt ∨ (a.addedAt = b.addedAt ∧ a.id < b.id)⟩
instance : LE Key := ⟨fun a b => a.addedAt < b.addedAt ∨ (a.addedAt = b.addedAt ∧ a.id ≤ b.id)⟩

instance (a b : Key) : Decidable (a < b) :=
  inferInstanceAs (Decidable (a.addedAt < b.addedAt ∨ (a.addedAt = b.addedAt ∧ a.id < b.id)))
instance (a b : Key) : Decidable (a ≤ b) :=
  inferInstanceAs (Decidable (a.addedAt < b.addedAt ∨ (a.addedAt = b.addedAt ∧ a.id ≤ b.id)))

structure Request where
  filter : QFilter
  asOf : Option ValidTime
  asAt : Option Time
  limit : Nat
  cursor : Option Key
  deriving DecidableEq, Repr

inductive Req
  | query (q : Request)
  | read (id : Hash)
  | named (proto qid : Hash) (args : List (String × String))
  deriving DecidableEq, Repr

inductive Limit | rows | steps | bindings
  deriving DecidableEq, Repr

inductive Err
  | notFound
  | invalidQuery (field : String)
  | budgetExceeded (l : Limit)
  | unknownQuery
  | noAuthority
  deriving DecidableEq, Repr

structure Page where
  rows : List Entry
  /-- Every matching row of the view, whatever the cursor and limit. -/
  total : Nat
  /-- The key of the last row, when more rows follow. -/
  next : Option Key
  deriving DecidableEq, Repr

inductive Response
  | page (p : Page)
  | row (e : Entry)
  | bindings (bs : List (List (String × String)))
  | error (e : Err)
  deriving DecidableEq, Repr

/-- A subscription trace: admissions (the entry carries its node time) and revocations. -/
inductive Ev
  | admit (e : Entry)
  | revoke (gid : Hash) (tr : Time)
  deriving DecidableEq, Repr

inductive Out
  | deliver (id : Hash)
  | ended (reason : String)
  deriving DecidableEq, Repr

end Credenza.Query
