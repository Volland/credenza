/-
The grantee view and the row predicates of `query` (design D1, D3, D9). Verified module.
-/
import Credenza.Query.Types

namespace Credenza.Query
open Credenza.Authz

/-- The entry is present at node time `t`: added at or before `t` and not retracted at or
before `t`. -/
def presentAt (e : Entry) (t : Time) : Bool :=
  e.record.addedAt ≤ t && (match e.retractedAt with | none => true | some tr => t < tr)

/-- The principal may see the entry at evaluation time `t`: the owner sees everything, a
grantee what `Authz.visible` allows. -/
def canSee (s : QState) : Principal → Entry → Time → Bool
  | .owner, _, _ => true
  | .grantee g, e, t => visible s.authz g e.record t

/-- The order key `(addedAt, id)` of an entry. -/
def keyOf (e : Entry) : Key := ⟨e.record.addedAt, e.record.id⟩

/-- The view: entries present at `asAt`, visibility judged at evaluation time `t`, in key
order. Evaluation only ever sees this list (design D1). -/
def viewSet (s : QState) (p : Principal) (t : Time) (asAt : Time) : List Entry :=
  (s.entries.filter (fun e => presentAt e asAt && canSee s p e t)).mergeSort
    (fun a b => keyOf a ≤ keyOf b)

/-- Valid time `v` lies in `[validFrom, validUntil)`; an absent bound is unbounded. -/
def validAt (e : Entry) (v : ValidTime) : Bool :=
  (match e.validFrom with | none => true | some f => f ≤ v) &&
  (match e.validUntil with | none => true | some u => v < u)

/-- Whether an entry passes a query filter. -/
def QFilter.matches (e : Entry) : QFilter → Bool
  | .any => true
  | .protocolIs h => e.record.protocol == h
  | .pathUnder p => p.isPrefixOf e.record.path
  | .authorIn vs => vs.contains e.record.author
  | .recipientIn vs => match e.record.recipient with
    | some r => vs.contains r
    | none => false
  | .attrEq k v => e.attrs.contains (k, v)
  | .not f => !QFilter.matches e f
  | .and a b => QFilter.matches e a && QFilter.matches e b
  | .or a b => QFilter.matches e a || QFilter.matches e b

/-- The entry matches the request: its filter and, with `asOf v`, valid time `v`.
The cursor is not part of matching; it only selects where paging resumes. -/
def matchesQ (q : Request) (e : Entry) : Bool :=
  q.filter.matches e && (match q.asOf with | none => true | some v => validAt e v)

/-- The entry sorts strictly after the cursor (every entry, without a cursor). -/
def afterKey (c : Option Key) (e : Entry) : Bool :=
  match c with
  | none => true
  | some k => decide (k < keyOf e)

/-- Record ids are unique in the owner store (ingest admits a content-addressed record once).
Key cursors rely on it: two rows with one key could not be told apart by a cursor. -/
def QState.idsUnique (s : QState) : Prop := (s.entries.map (·.record.id)).Nodup

end Credenza.Query
