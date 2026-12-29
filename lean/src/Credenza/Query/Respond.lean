/-
Requests and responses: validation, the named-query gate, evaluation over the view, paging
(design D2, D3, D9). `respond = eval ∘ viewSet` after validation and the gate. Verified module.
-/
import Credenza.Query.View
import Credenza.Query.Named

namespace Credenza.Query
open Credenza.Authz

/-- The largest `limit` a query may ask for. -/
def maxLimit : Nat := 1000

/-- Syntax only, decided from the request and the node time alone: `limit` in `1..maxLimit`,
then `asAt ≤ t`. A cursor that does not decode to an order key is rejected when the request is
decoded (`Request.cursor` is already a `Key`); named-query parameters are checked against their
declaration by `gateNamed` (`m3-named-queries`). -/
def validate : Req → Time → Except Err Unit
  | .query q, t =>
    if q.limit < 1 || maxLimit < q.limit then .error (.invalidQuery "limit")
    else match q.asAt with
      | some a => if t < a then .error (.invalidQuery "asAt") else .ok ()
      | none => .ok ()
  | .read _, _ => .ok ()
  | .named _ _ _, _ => .ok ()

/-- The named-query gate (design D2 of `m3-named-queries`). A request resolves `qid` among the
queries declared by protocol `proto`; an undeclared or unapproved query answers `unknownQuery`
(a query is approved by its hash, so a changed body is a different, unapproved hash). A grantee
whose grant lacks the `query` action for `proto` answers `noAuthority`. The arguments must name
exactly the declared parameters, else `invalidQuery "args"`. The owner passes the same
declared-and-approved check. A revoked or expired grant is not judged here: its view is empty. -/
def gateNamed (s : QState) (p : Principal) :
    Req → Except Err (Option (NamedQuery × List (String × String)))
  | .named pr qid args =>
    match s.namedQueries.find? (fun e => e.1 == pr && e.2.hash == qid) with
    | none => .error .unknownQuery
    | some (_, nq) =>
      if !(s.approved.contains qid) then .error .unknownQuery
      else
        let authorized : Bool := match p with
          | .owner => true
          | .grantee g => g.scope.actions.contains .query && g.scope.protocol == pr
        if !authorized then .error .noAuthority
        else if !(nq.params.all (fun x => args.any (·.1 == x)) &&
                  args.all (fun a => nq.params.contains a.1)) then .error (.invalidQuery "args")
        else .ok (some (nq, args))
  | _ => .ok none

/-- The dataset a named query runs over: the named graphs of the view. -/
def datasetOf (view : List Entry) : List (String × String × String) := view.flatMap (·.graph)

/-- One page of a query over a view: the matching rows strictly after the cursor, at most
`limit` of them; `total` counts every matching row; `next` is the key of the last row when more
rows follow. -/
def pageOf (view : List Entry) (q : Request) : Page :=
  let ms := view.filter (matchesQ q)
  let rest := ms.filter (afterKey q.cursor)
  let rows := rest.take q.limit
  { rows, total := ms.length,
    next := if q.limit < rest.length then rows.getLast?.map keyOf else none }

/-- Evaluation over the view alone (design D1). -/
def eval (view : List Entry) (named : Option (NamedQuery × List (String × String))) :
    Req → Response
  | .query q => .page (pageOf view q)
  | .read id => match view.find? (·.record.id == id) with
    | some e => .row e
    | none => .error .notFound
  | .named _ _ _ => match named with
    | none => .error .unknownQuery
    | some (nq, args) => match evalNamed (datasetOf view) nq args with
      | .ok bs => .bindings bs
      | .error l => .error (.budgetExceeded l)

/-- The transaction time a request reads at: `asAt` of a query, else the evaluation time. -/
def asAtOf : Req → Time → Time
  | .query q, t => q.asAt.getD t
  | _, t => t

/-- Validate; gate named requests; evaluate over the view. -/
def respond (s : QState) (p : Principal) (r : Req) (t : Time) : Response :=
  match validate r t with
  | .error e => .error e
  | .ok () => match gateNamed s p r with
    | .error e => .error e
    | .ok nq => eval (viewSet s p t (asAtOf r t)) nq r

/-- Pages of `q` over a view from cursor `c`, following `next`, with fuel. -/
def pagesFrom (view : List Entry) (q : Request) : Nat → Option Key → List Entry
  | 0, _ => []
  | n + 1, c =>
    let pg := pageOf view { q with cursor := c }
    pg.rows ++ match pg.next with
      | none => []
      | some k => pagesFrom view q n (some k)

/-- Every row from cursor `c` on: the pages of `q`, concatenated. The fuel `length + 1` is never
exhausted: every page that names a `next` key returns at least one row. -/
def resume (s : QState) (p : Principal) (q : Request) (c : Option Key) (t : Time) : List Entry :=
  let view := viewSet s p t (q.asAt.getD t)
  pagesFrom view q (view.length + 1) c

/-- The concatenation of every page of `q`, from the first. -/
def allPages (s : QState) (p : Principal) (q : Request) (t : Time) : List Entry :=
  resume s p q none t

/-! ## Revocation and appends (used by the revocation and cursor theorems) -/

/-- Record a revocation of `gid` at node time `tr`. -/
def QState.revoke (s : QState) (gid : Hash) (tr : Time) : QState :=
  { s with authz := s.authz.revoke gid tr }

/-- `s'` extends `s` by admissions: same authorization state, `s.entries` a prefix. -/
def Extends (s s' : QState) : Prop := s'.authz = s.authz ∧ s.entries <+: s'.entries

/-- The entries `s'` adds to `s`. -/
def newEntries (s s' : QState) : List Entry := s'.entries.drop s.entries.length

/-- The new entries a query sees: the view of `s'` restricted to the new entries, matching `q`. -/
def newVisible (s s' : QState) (p : Principal) (q : Request) (t : Time) : List Entry :=
  (((newEntries s s').filter (fun e => presentAt e (q.asAt.getD t) && canSee s' p e t)).mergeSort
    (fun a b => keyOf a ≤ keyOf b)).filter (matchesQ q)

end Credenza.Query
