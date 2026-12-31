/-
JSON codec of the authorization model for the oracle (design D5). Shell code, not verified.

Encoding, shared with `cz-model`:
- enumerations with no data (`Action`, `Custody`, `Subject`, `GrantKind`, `Stage`, `Host`) are the
  constructor name as a string;
- other inductives are objects with the constructor name in `t` and the constructor's arguments
  under their Lean names;
- structures are objects with the Lean field names; `Option` is `null` when absent (a missing field
  reads as `null`); pairs are two-element arrays.
-/
import Lean.Data.Json
import Oracle.Case

namespace Oracle
open Lean (Json ToJson FromJson toJson fromJson?)
open Credenza.Authz

def field {α : Type} [FromJson α] (j : Json) (k : String) : Except String α :=
  match fromJson? (j.getObjValD k) with
  | .ok a => .ok a
  | .error e => .error s!"{k}: {e}"

def tag (j : Json) : Except String String := field j "t"

def obj (t : String) (fs : List (String × Json)) : Json := Json.mkObj (("t", t) :: fs)

/-! ## Enumerations -/

instance : ToJson Action := ⟨fun
  | .create => "create" | .read => "read" | .update => "update" | .delete => "delete"
  | .query => "query" | .subscribe => "subscribe" | .process => "process"⟩
instance : FromJson Action := ⟨fun j => do
  match ← j.getStr? with
  | "create" => pure .create | "read" => pure .read | "update" => pure .update
  | "delete" => pure .delete | "query" => pure .query | "subscribe" => pure .subscribe
  | "process" => pure .process
  | s => throw s!"unknown action '{s}'"⟩

instance : ToJson Custody := ⟨fun | .node => "node" | .owner => "owner"⟩
instance : FromJson Custody := ⟨fun j => do
  match ← j.getStr? with
  | "node" => pure .node | "owner" => pure .owner
  | s => throw s!"unknown custody '{s}'"⟩

instance : ToJson Subject := ⟨fun | .sender => "sender" | .author => "author"⟩
instance : FromJson Subject := ⟨fun j => do
  match ← j.getStr? with
  | "sender" => pure .sender | "author" => pure .author
  | s => throw s!"unknown subject '{s}'"⟩

instance : ToJson GrantKind := ⟨fun | .delegation => "delegation" | .relay => "relay"⟩
instance : FromJson GrantKind := ⟨fun j => do
  match ← j.getStr? with
  | "delegation" => pure .delegation | "relay" => pure .relay
  | s => throw s!"unknown grant kind '{s}'"⟩

instance : ToJson Stage := ⟨fun | .envelope => "envelope" | .admission => "admission" | .post => "post"⟩
instance : FromJson Stage := ⟨fun j => do
  match ← j.getStr? with
  | "envelope" => pure .envelope | "admission" => pure .admission | "post" => pure .post
  | s => throw s!"unknown stage '{s}'"⟩

instance : ToJson Host := ⟨fun | .relay => "relay" | .core => "core"⟩
instance : FromJson Host := ⟨fun j => do
  match ← j.getStr? with
  | "relay" => pure .relay | "core" => pure .core
  | s => throw s!"unknown host '{s}'"⟩

/-! ## Inductives with data -/

instance : ToJson Who := ⟨fun
  | .anyone => obj "anyone" []
  | .author anc => obj "author" [("anc", toJson anc)]
  | .recipient anc => obj "recipient" [("anc", toJson anc)]
  | .role path => obj "role" [("path", toJson path)]⟩
instance : FromJson Who := ⟨fun j => do
  match ← tag j with
  | "anyone" => pure .anyone
  | "author" => .author <$> field j "anc"
  | "recipient" => .recipient <$> field j "anc"
  | "role" => .role <$> field j "path"
  | t => throw s!"unknown who '{t}'"⟩

def condToJson : Cond → Json
  | .always => obj "always" []
  | .senderIn vs => obj "senderIn" [("vs", toJson vs)]
  | .protocolIs h => obj "protocolIs" [("h", toJson h)]
  | .actionIs a => obj "actionIs" [("a", toJson a)]
  | .fact p w => obj "fact" [("pred", toJson p), ("who", toJson w)]
  | .not c => obj "not" [("c", condToJson c)]
  | .and a b => obj "and" [("a", condToJson a), ("b", condToJson b)]
  | .or a b => obj "or" [("a", condToJson a), ("b", condToJson b)]

/-- Decoding is bounded by the input's nesting depth through explicit fuel. -/
def condFromJsonFuel : Nat → Json → Except String Cond
  | 0, _ => throw "condition nested too deeply"
  | n + 1, j => do
    match ← tag j with
    | "always" => pure .always
    | "senderIn" => .senderIn <$> field j "vs"
    | "protocolIs" => .protocolIs <$> field j "h"
    | "actionIs" => .actionIs <$> field j "a"
    | "fact" => return .fact (← field j "pred") (← field j "who")
    | "not" => .not <$> condFromJsonFuel n (j.getObjValD "c")
    | "and" => return .and (← condFromJsonFuel n (j.getObjValD "a")) (← condFromJsonFuel n (j.getObjValD "b"))
    | "or" => return .or (← condFromJsonFuel n (j.getObjValD "a")) (← condFromJsonFuel n (j.getObjValD "b"))
    | t => throw s!"unknown condition '{t}'"

/-- Nesting limit for conditions and filters. -/
def maxNesting : Nat := 64

instance : ToJson Cond := ⟨condToJson⟩
instance : FromJson Cond := ⟨condFromJsonFuel maxNesting⟩

def filterToJson : Filter → Json
  | .any => obj "any" []
  | .authorIn vs => obj "authorIn" [("vs", toJson vs)]
  | .recipientIn vs => obj "recipientIn" [("vs", toJson vs)]
  | .pathUnder p => obj "pathUnder" [("p", toJson p)]
  | .not f => obj "not" [("f", filterToJson f)]
  | .and a b => obj "and" [("a", filterToJson a), ("b", filterToJson b)]
  | .or a b => obj "or" [("a", filterToJson a), ("b", filterToJson b)]

def filterFromJsonFuel : Nat → Json → Except String Filter
  | 0, _ => throw "filter nested too deeply"
  | n + 1, j => do
    match ← tag j with
    | "any" => pure .any
    | "authorIn" => .authorIn <$> field j "vs"
    | "recipientIn" => .recipientIn <$> field j "vs"
    | "pathUnder" => .pathUnder <$> field j "p"
    | "not" => .not <$> filterFromJsonFuel n (j.getObjValD "f")
    | "and" => return .and (← filterFromJsonFuel n (j.getObjValD "a")) (← filterFromJsonFuel n (j.getObjValD "b"))
    | "or" => return .or (← filterFromJsonFuel n (j.getObjValD "a")) (← filterFromJsonFuel n (j.getObjValD "b"))
    | t => throw s!"unknown filter '{t}'"

instance : ToJson Filter := ⟨filterToJson⟩
instance : FromJson Filter := ⟨filterFromJsonFuel maxNesting⟩

instance : ToJson Witness := ⟨fun
  | .owner => obj "owner" []
  | .protocolAction path ix => obj "protocolAction" [("path", toJson path), ("ix", toJson ix)]
  | .grantChain ids => obj "grantChain" [("ids", toJson ids)]⟩
instance : FromJson Witness := ⟨fun j => do
  match ← tag j with
  | "owner" => pure .owner
  | "protocolAction" => return .protocolAction (← field j "path") (← field j "ix")
  | "grantChain" => .grantChain <$> field j "ids"
  | t => throw s!"unknown witness '{t}'"⟩

instance : ToJson Decision := ⟨fun
  | .admit w => obj "admit" [("w", toJson w)]
  | .refuse st r => obj "refuse" [("stage", toJson st), ("rule", toJson r)]⟩
instance : FromJson Decision := ⟨fun j => do
  match ← tag j with
  | "admit" => .admit <$> field j "w"
  | "refuse" => return .refuse (← field j "stage") (← field j "rule")
  | t => throw s!"unknown decision '{t}'"⟩

instance : ToJson Outcome := ⟨fun
  | .receiptOnly => obj "receiptOnly" []
  | .projected w => obj "projected" [("w", toJson w)]
  | .refused st r => obj "refused" [("stage", toJson st), ("rule", toJson r)]⟩
instance : FromJson Outcome := ⟨fun j => do
  match ← tag j with
  | "receiptOnly" => pure .receiptOnly
  | "projected" => .projected <$> field j "w"
  | "refused" => return .refused (← field j "stage") (← field j "rule")
  | t => throw s!"unknown outcome '{t}'"⟩

/-! ## Structures -/

instance : ToJson ActionRule := ⟨fun r => Json.mkObj [("who", toJson r.who), ("can", toJson r.can)]⟩
instance : FromJson ActionRule := ⟨fun j => return { who := ← field j "who", can := ← field j "can" }⟩

instance : ToJson TypeRule := ⟨fun r => Json.mkObj
  [("path", toJson r.path), ("custody", toJson r.custody), ("actions", toJson r.actions)]⟩
instance : FromJson TypeRule := ⟨fun j => do
  let path ← field j "path"
  let custody ← field j "custody"
  let actions ← field j "actions"
  return { path, custody, actions }⟩

instance : ToJson Protocol := ⟨fun p => Json.mkObj [("hash", toJson p.hash), ("rules", toJson p.rules)]⟩
instance : FromJson Protocol := ⟨fun j => return { hash := ← field j "hash", rules := ← field j "rules" }⟩

instance : ToJson Window := ⟨fun w => Json.mkObj [("start", toJson w.start), ("stop", toJson w.stop)]⟩
instance : FromJson Window := ⟨fun j => return { start := ← field j "start", stop := ← field j "stop" }⟩

instance : ToJson Scope := ⟨fun s => Json.mkObj
  [("protocol", toJson s.protocol), ("path", toJson s.path), ("actions", toJson s.actions),
   ("window", toJson s.window), ("depth", toJson s.depth), ("history", toJson s.history),
   ("condition", toJson s.condition), ("filter", toJson s.filter)]⟩
instance : FromJson Scope := ⟨fun j => do
  let protocol ← field j "protocol"
  let path ← field j "path"
  let actions ← field j "actions"
  let window ← field j "window"
  let depth ← field j "depth"
  let history ← field j "history"
  let condition ← field j "condition"
  let filter ← field j "filter"
  return { protocol, path, actions, window, depth, history, condition, filter }⟩

instance : ToJson Grant := ⟨fun g => Json.mkObj
  [("id", toJson g.id), ("kind", toJson g.kind), ("issuer", toJson g.issuer),
   ("grantee", toJson g.grantee), ("scope", toJson g.scope), ("parent", toJson g.parent),
   ("proofOk", toJson g.proofOk)]⟩
instance : FromJson Grant := ⟨fun j => do
  let id ← field j "id"
  let kind ← field j "kind"
  let issuer ← field j "issuer"
  let grantee ← field j "grantee"
  let scope ← field j "scope"
  let parent ← field j "parent"
  let proofOk ← field j "proofOk"
  return { id, kind, issuer, grantee, scope, parent, proofOk }⟩

instance : ToJson Record := ⟨fun r => Json.mkObj
  [("id", toJson r.id), ("protocol", toJson r.protocol), ("path", toJson r.path),
   ("author", toJson r.author), ("recipient", toJson r.recipient), ("parent", toJson r.parent),
   ("addedAt", toJson r.addedAt)]⟩
instance : FromJson Record := ⟨fun j => do
  let id ← field j "id"
  let protocol ← field j "protocol"
  let path ← field j "path"
  let author ← field j "author"
  let recipient ← field j "recipient"
  let parent ← field j "parent"
  let addedAt ← field j "addedAt"
  return { id, protocol, path, author, recipient, parent, addedAt }⟩

instance : ToJson Message := ⟨fun m => Json.mkObj
  [("author", toJson m.author), ("sender", toJson m.sender), ("sealedTo", toJson m.sealedTo),
   ("protocol", toJson m.protocol), ("path", toJson m.path), ("action", toJson m.action),
   ("recipient", toJson m.recipient), ("parent", toJson m.parent), ("grant", toJson m.grant),
   ("at", toJson m.at), ("authorSigOk", toJson m.authorSigOk)]⟩
instance : FromJson Message := ⟨fun j => do
  let author ← field j "author"
  let sender ← field j "sender"
  let sealedTo ← field j "sealedTo"
  let protocol ← field j "protocol"
  let path ← field j "path"
  let action ← field j "action"
  let recipient ← field j "recipient"
  let parent ← field j "parent"
  let grant ← field j "grant"
  let at_ ← field j "at"
  let authorSigOk ← field j "authorSigOk"
  return { author, sender, sealedTo, protocol, path, action, recipient, parent, grant, «at» := at_, authorSigOk }⟩

instance : ToJson Rule := ⟨fun r => Json.mkObj
  [("id", toJson r.id), ("stage", toJson r.stage), ("deny", toJson r.deny)]⟩
instance : FromJson Rule := ⟨fun j => do
  let id ← field j "id"
  let stage ← field j "stage"
  let deny ← field j "deny"
  return { id, stage, deny }⟩

instance : ToJson State := ⟨fun s => Json.mkObj
  [("owner", toJson s.owner), ("protocols", toJson s.protocols), ("grants", toJson s.grants),
   ("revoked", toJson s.revoked), ("records", toJson s.records),
   ("relationships", toJson s.relationships), ("facts", toJson s.facts),
   ("maxDepth", toJson s.maxDepth)]⟩
instance : FromJson State := ⟨fun j => do
  let owner ← field j "owner"
  let protocols ← field j "protocols"
  let grants ← field j "grants"
  let revoked ← field j "revoked"
  let records ← field j "records"
  let relationships ← field j "relationships"
  let facts ← field j "facts"
  let maxDepth ← field j "maxDepth"
  return { owner, protocols, grants, revoked, records, relationships, facts, maxDepth }⟩

/-! ## Acceptance (hybrid-signatures) -/

section
open Credenza.Crypto (CompositeCheck PqClass Check Proof Strength Failure)

instance : ToJson PqClass := ⟨fun | .classical => "classical" | .postQuantum => "postQuantum"⟩
instance : FromJson PqClass := ⟨fun j => do
  match ← j.getStr? with
  | "classical" => pure .classical | "postQuantum" => pure .postQuantum
  | s => throw s!"unknown class '{s}'"⟩

instance : ToJson Check := ⟨fun | .verified => "verified" | .failed => "failed" | .unsupported => "unsupported"⟩
instance : FromJson Check := ⟨fun j => do
  match ← j.getStr? with
  | "verified" => pure .verified | "failed" => pure .failed | "unsupported" => pure .unsupported
  | s => throw s!"unknown check '{s}'"⟩

instance : ToJson Strength := ⟨fun
  | .classical => "classical" | .postQuantum => "postQuantum" | .hybrid => "hybrid"⟩
instance : FromJson Strength := ⟨fun j => do
  match ← j.getStr? with
  | "classical" => pure .classical | "postQuantum" => pure .postQuantum | "hybrid" => pure .hybrid
  | s => throw s!"unknown strength '{s}'"⟩

instance : ToJson Failure := ⟨fun
  | .signatureInvalid => "signatureInvalid" | .noVerifiedProof => "noVerifiedProof"
  | .proofTooWeak => "proofTooWeak"⟩
instance : FromJson Failure := ⟨fun j => do
  match ← j.getStr? with
  | "signatureInvalid" => pure .signatureInvalid | "noVerifiedProof" => pure .noVerifiedProof
  | "proofTooWeak" => pure .proofTooWeak
  | s => throw s!"unknown failure '{s}'"⟩

instance : ToJson CompositeCheck := ⟨fun c => Json.mkObj
  [("ed25519", toJson c.ed25519), ("mlDsa65", toJson c.mlDsa65)]⟩
instance : FromJson CompositeCheck := ⟨fun j => do
  let ed25519 ← field j "ed25519"
  let mlDsa65 ← field j "mlDsa65"
  return { ed25519, mlDsa65 }⟩

instance : ToJson Proof := ⟨fun p => Json.mkObj
  [("suite", toJson p.suite), ("cls", toJson p.cls), ("check", toJson p.check)]⟩
instance : FromJson Proof := ⟨fun j => do
  let suite ← field j "suite"
  let cls ← field j "cls"
  let check ← field j "check"
  return { suite, cls, check }⟩

/-- `{"ok": strength}` or `{"error": failure}`. -/
def inboundJson : Except Failure Strength → Json
  | .ok s => Json.mkObj [("ok", toJson s)]
  | .error f => Json.mkObj [("error", toJson f)]

end

/-! ## Record queries (m1-records-api)

Encoding as above; triples are three-element arrays, `NamedQuery.budget` is
`{"rows", "steps", "bindings"}`. A request's `cursor` is `null`, an order key
`{"addedAt", "id"}`, or `{"invalid": "<token>"}` for a wire token that does not decode to an order
key (the decoder answers `InvalidQuery { field: "cursor" }`). -/

section
open Credenza.Query

def triple {α : Type} [ToJson α] (x : α × α × α) : Json := Json.arr #[toJson x.1, toJson x.2.1, toJson x.2.2]

def tripleFrom {α : Type} [FromJson α] (j : Json) : Except String (α × α × α) := do
  match j with
  | .arr #[a, b, c] => return (← fromJson? a, ← fromJson? b, ← fromJson? c)
  | _ => throw "expected a three-element array"

def triplesField {α : Type} [FromJson α] (j : Json) (k : String) : Except String (List (α × α × α)) := do
  match j.getObjValD k with
  | .arr xs => xs.toList.mapM tripleFrom |>.mapError (s!"{k}: " ++ ·)
  | _ => throw s!"{k}: expected an array"

instance : ToJson Term := ⟨fun
  | .var x => obj "var" [("x", toJson x)]
  | .param x => obj "param" [("x", toJson x)]
  | .iri v => obj "iri" [("v", toJson v)]
  | .lit v => obj "lit" [("v", toJson v)]⟩
instance : FromJson Term := ⟨fun j => do
  match ← tag j with
  | "var" => .var <$> field j "x"
  | "param" => .param <$> field j "x"
  | "iri" => .iri <$> field j "v"
  | "lit" => .lit <$> field j "v"
  | t => throw s!"unknown term '{t}'"⟩

instance : ToJson NamedQuery := ⟨fun q => Json.mkObj
  [("hash", toJson q.hash), ("protocol", toJson q.protocol), ("params", toJson q.params),
   ("pattern", Json.arr (q.pattern.map triple).toArray), ("filters", toJson q.filters),
   ("project", toJson q.project), ("orderBy", toJson q.orderBy), ("limit", toJson q.limit),
   ("budget", Json.mkObj [("rows", toJson q.budget.1), ("steps", toJson q.budget.2.1),
     ("bindings", toJson q.budget.2.2)])]⟩
instance : FromJson NamedQuery := ⟨fun j => do
  let hash ← field j "hash"
  let protocol ← field j "protocol"
  let params ← field j "params"
  let pattern ← triplesField j "pattern"
  let filters ← field j "filters"
  let project ← field j "project"
  let orderBy ← field j "orderBy"
  let limit ← field j "limit"
  let b := j.getObjValD "budget"
  let rows : Nat ← field b "rows"
  let steps : Nat ← field b "steps"
  let bindings : Nat ← field b "bindings"
  return { hash, protocol, params, pattern, filters, project, orderBy, limit,
           budget := ⟨rows, steps, bindings⟩ }⟩

instance : ToJson Entry := ⟨fun e => Json.mkObj
  [("record", toJson e.record), ("retractedAt", toJson e.retractedAt),
   ("validFrom", toJson e.validFrom), ("validUntil", toJson e.validUntil),
   ("attrs", toJson e.attrs), ("graph", Json.arr (e.graph.map triple).toArray)]⟩
instance : FromJson Entry := ⟨fun j => do
  let record ← field j "record"
  let retractedAt ← field j "retractedAt"
  let validFrom ← field j "validFrom"
  let validUntil ← field j "validUntil"
  let attrs ← field j "attrs"
  let graph ← triplesField j "graph"
  return { record, retractedAt, validFrom, validUntil, attrs, graph }⟩

instance : ToJson QState := ⟨fun s => Json.mkObj
  [("authz", toJson s.authz), ("entries", toJson s.entries), ("approved", toJson s.approved),
   ("namedQueries", toJson s.namedQueries)]⟩
instance : FromJson QState := ⟨fun j => do
  let authz ← field j "authz"
  let entries ← field j "entries"
  let approved ← field j "approved"
  let namedQueries ← field j "namedQueries"
  return { authz, entries, approved, namedQueries }⟩

instance : ToJson Principal := ⟨fun
  | .owner => obj "owner" []
  | .grantee g => obj "grantee" [("g", toJson g)]⟩
instance : FromJson Principal := ⟨fun j => do
  match ← tag j with
  | "owner" => pure .owner
  | "grantee" => .grantee <$> field j "g"
  | t => throw s!"unknown principal '{t}'"⟩

def qfilterToJson : QFilter → Json
  | .any => obj "any" []
  | .protocolIs h => obj "protocolIs" [("h", toJson h)]
  | .pathUnder p => obj "pathUnder" [("p", toJson p)]
  | .authorIn vs => obj "authorIn" [("vs", toJson vs)]
  | .recipientIn vs => obj "recipientIn" [("vs", toJson vs)]
  | .attrEq k v => obj "attrEq" [("k", toJson k), ("v", toJson v)]
  | .not f => obj "not" [("f", qfilterToJson f)]
  | .and a b => obj "and" [("a", qfilterToJson a), ("b", qfilterToJson b)]
  | .or a b => obj "or" [("a", qfilterToJson a), ("b", qfilterToJson b)]

def qfilterFromJsonFuel : Nat → Json → Except String QFilter
  | 0, _ => throw "filter nested too deeply"
  | n + 1, j => do
    match ← tag j with
    | "any" => pure .any
    | "protocolIs" => .protocolIs <$> field j "h"
    | "pathUnder" => .pathUnder <$> field j "p"
    | "authorIn" => .authorIn <$> field j "vs"
    | "recipientIn" => .recipientIn <$> field j "vs"
    | "attrEq" => return .attrEq (← field j "k") (← field j "v")
    | "not" => .not <$> qfilterFromJsonFuel n (j.getObjValD "f")
    | "and" => return .and (← qfilterFromJsonFuel n (j.getObjValD "a")) (← qfilterFromJsonFuel n (j.getObjValD "b"))
    | "or" => return .or (← qfilterFromJsonFuel n (j.getObjValD "a")) (← qfilterFromJsonFuel n (j.getObjValD "b"))
    | t => throw s!"unknown filter '{t}'"

instance : ToJson QFilter := ⟨qfilterToJson⟩
instance : FromJson QFilter := ⟨qfilterFromJsonFuel maxNesting⟩

instance : ToJson Key := ⟨fun k => Json.mkObj [("addedAt", toJson k.addedAt), ("id", toJson k.id)]⟩
instance : FromJson Key := ⟨fun j => return { addedAt := ← field j "addedAt", id := ← field j "id" }⟩

def requestFields (q : Request) (cursor : Json) : Json := Json.mkObj
  [("filter", toJson q.filter), ("asOf", toJson q.asOf), ("asAt", toJson q.asAt),
   ("limit", toJson q.limit), ("cursor", cursor)]

instance : ToJson Request := ⟨fun q => requestFields q (toJson q.cursor)⟩
instance : FromJson Request := ⟨fun j => do
  let filter ← field j "filter"
  let asOf ← field j "asOf"
  let asAt ← field j "asAt"
  let limit ← field j "limit"
  let cursor ← field j "cursor"
  return { filter, asOf, asAt, limit, cursor }⟩

instance : ToJson Req := ⟨fun
  | .query q => obj "query" [("q", toJson q)]
  | .read id => obj "read" [("id", toJson id)]
  | .named proto qid args => obj "named" [("proto", toJson proto), ("qid", toJson qid), ("args", toJson args)]⟩
instance : FromJson Req := ⟨fun j => do
  match ← tag j with
  | "query" => .query <$> field j "q"
  | "read" => .read <$> field j "id"
  | "named" => return .named (← field j "proto") (← field j "qid") (← field j "args")
  | t => throw s!"unknown request '{t}'"⟩

instance : ToJson Wire := ⟨fun
  | .req r => toJson r
  | .badCursor q raw => obj "query" [("q", requestFields q (Json.mkObj [("invalid", toJson raw)]))]⟩
instance : FromJson Wire := ⟨fun j => do
  let q := j.getObjValD "q"
  match (tag j : Except String String), q.getObjValD "cursor" |>.getObjVal? "invalid" with
  | .ok "query", .ok raw =>
    let raw ← (fromJson? raw : Except String String)
    let q' ← (fromJson? (q.setObjVal! "cursor" Json.null) : Except String Request)
    return .badCursor q' raw
  | _, _ => .req <$> fromJson? j⟩

instance : ToJson Limit := ⟨fun | .rows => "rows" | .steps => "steps" | .bindings => "bindings"⟩
instance : FromJson Limit := ⟨fun j => do
  match ← j.getStr? with
  | "rows" => pure .rows | "steps" => pure .steps | "bindings" => pure .bindings
  | s => throw s!"unknown limit '{s}'"⟩

instance : ToJson Err := ⟨fun
  | .notFound => obj "notFound" []
  | .invalidQuery f => obj "invalidQuery" [("field", toJson f)]
  | .budgetExceeded l => obj "budgetExceeded" [("l", toJson l)]
  | .unknownQuery => obj "unknownQuery" []
  | .noAuthority => obj "noAuthority" []⟩
instance : FromJson Err := ⟨fun j => do
  match ← tag j with
  | "notFound" => pure .notFound
  | "invalidQuery" => .invalidQuery <$> field j "field"
  | "budgetExceeded" => .budgetExceeded <$> field j "l"
  | "unknownQuery" => pure .unknownQuery
  | "noAuthority" => pure .noAuthority
  | t => throw s!"unknown error '{t}'"⟩

instance : ToJson Page := ⟨fun p => Json.mkObj
  [("rows", toJson p.rows), ("total", toJson p.total), ("next", toJson p.next)]⟩
instance : FromJson Page := ⟨fun j => do
  let rows ← field j "rows"
  let total ← field j "total"
  let next ← field j "next"
  return { rows, total, next }⟩

instance : ToJson Response := ⟨fun
  | .page p => obj "page" [("p", toJson p)]
  | .row e => obj "row" [("e", toJson e)]
  | .bindings bs => obj "bindings" [("bs", toJson bs)]
  | .error e => obj "error" [("e", toJson e)]⟩
instance : FromJson Response := ⟨fun j => do
  match ← tag j with
  | "page" => .page <$> field j "p"
  | "row" => .row <$> field j "e"
  | "bindings" => .bindings <$> field j "bs"
  | "error" => .error <$> field j "e"
  | t => throw s!"unknown response '{t}'"⟩

instance : ToJson Ev := ⟨fun
  | .admit e => obj "admit" [("e", toJson e)]
  | .revoke gid tr => obj "revoke" [("gid", toJson gid), ("tr", toJson tr)]⟩
instance : FromJson Ev := ⟨fun j => do
  match ← tag j with
  | "admit" => .admit <$> field j "e"
  | "revoke" => return .revoke (← field j "gid") (← field j "tr")
  | t => throw s!"unknown event '{t}'"⟩

instance : ToJson Out := ⟨fun
  | .deliver id => obj "deliver" [("id", toJson id)]
  | .ended reason => obj "ended" [("reason", toJson reason)]⟩
instance : FromJson Out := ⟨fun j => do
  match ← tag j with
  | "deliver" => .deliver <$> field j "id"
  | "ended" => .ended <$> field j "reason"
  | t => throw s!"unknown output '{t}'"⟩

end

/-! ## Relationships (m2-relay-relationships)

`RState` and `Actor` are strings; `Mode`, `Event` and `Result` carry their constructor in `t`;
`Event.approve`'s `by_` is the field `by`; book entries are `[vid, entry]` pairs. -/

section
open Credenza.Relationship (RState Mode Actor Event Book Receipt)

instance : ToJson RState := ⟨fun
  | .none => "none" | .requested => "requested" | .pending => "pending"
  | .accepted => "accepted" | .declined => "declined" | .cancelled => "cancelled"⟩
instance : FromJson RState := ⟨fun j => do
  match ← j.getStr? with
  | "none" => pure .none | "requested" => pure .requested | "pending" => pure .pending
  | "accepted" => pure .accepted | "declined" => pure .declined | "cancelled" => pure .cancelled
  | s => throw s!"unknown relationship state '{s}'"⟩

instance : ToJson Actor := ⟨fun | .owner => "owner" | .node => "node"⟩
instance : FromJson Actor := ⟨fun j => do
  match ← j.getStr? with
  | "owner" => pure .owner | "node" => pure .node
  | s => throw s!"unknown actor '{s}'"⟩

instance : ToJson Mode := ⟨fun
  | .auto => obj "auto" []
  | .vpGated pred => obj "vpGated" [("pred", toJson pred)]
  | .ownerApproved => obj "ownerApproved" []⟩
instance : FromJson Mode := ⟨fun j => do
  match ← tag j with
  | "auto" => pure .auto
  | "vpGated" => .vpGated <$> field j "pred"
  | "ownerApproved" => pure .ownerApproved
  | t => throw s!"unknown mode '{t}'"⟩

instance : ToJson Event := ⟨fun
  | .request p => obj "request" [("peer", toJson p)]
  | .recvRequest p a vp o => obj "recvRequest"
      [("peer", toJson p), ("authOk", toJson a), ("vpOk", toJson vp), ("outer", toJson o)]
  | .recvAccept p a => obj "recvAccept" [("peer", toJson p), ("authOk", toJson a)]
  | .approve p by_ => obj "approve" [("peer", toJson p), ("by", toJson by_)]
  | .decline p => obj "decline" [("peer", toJson p)]
  | .recvCancel p a => obj "recvCancel" [("peer", toJson p), ("authOk", toJson a)]
  | .cancel p => obj "cancel" [("peer", toJson p)]
  | .block p => obj "block" [("peer", toJson p)]
  | .unblock p => obj "unblock" [("peer", toJson p)]⟩
instance : FromJson Event := ⟨fun j => do
  match ← tag j with
  | "request" => .request <$> field j "peer"
  | "recvRequest" =>
    return .recvRequest (← field j "peer") (← field j "authOk") (← field j "vpOk") (← field j "outer")
  | "recvAccept" => return .recvAccept (← field j "peer") (← field j "authOk")
  | "approve" => return .approve (← field j "peer") (← field j "by")
  | "decline" => .decline <$> field j "peer"
  | "recvCancel" => return .recvCancel (← field j "peer") (← field j "authOk")
  | "cancel" => .cancel <$> field j "peer"
  | "block" => .block <$> field j "peer"
  | "unblock" => .unblock <$> field j "peer"
  | t => throw s!"unknown relationship event '{t}'"⟩

instance : ToJson Credenza.Relationship.Entry := ⟨fun e => Json.mkObj
  [("state", toJson e.state), ("since", toJson e.since), ("declinedAt", toJson e.declinedAt),
   ("outer", toJson e.outer)]⟩
instance : FromJson Credenza.Relationship.Entry := ⟨fun j => do
  return { state := ← field j "state", since := ← field j "since",
           declinedAt := ← field j "declinedAt", outer := ← field j "outer" }⟩

instance : ToJson Book := ⟨fun b => Json.mkObj
  [("owner", toJson b.owner), ("entries", toJson b.entries), ("blocked", toJson b.blocked),
   ("mode", toJson b.mode), ("nodeMayAccept", toJson b.nodeMayAccept),
   ("cooldown", toJson b.cooldown)]⟩
instance : FromJson Book := ⟨fun j => do
  return { owner := ← field j "owner", entries := ← field j "entries", blocked := ← field j "blocked",
           mode := ← field j "mode", nodeMayAccept := ← field j "nodeMayAccept",
           cooldown := ← field j "cooldown" }⟩

instance : ToJson Credenza.Relationship.Result := ⟨fun
  | .applied s => obj "applied" [("s", toJson s)]
  | .ignored rule => obj "ignored" [("rule", toJson rule)]⟩
instance : FromJson Credenza.Relationship.Result := ⟨fun j => do
  match ← tag j with
  | "applied" => .applied <$> field j "s"
  | "ignored" => .ignored <$> field j "rule"
  | t => throw s!"unknown relationship result '{t}'"⟩

instance : ToJson Receipt := ⟨fun r => Json.mkObj
  [("peer", toJson r.peer), ("at", toJson r.at), ("result", toJson r.result)]⟩
instance : FromJson Receipt := ⟨fun j => do
  return { peer := ← field j "peer", «at» := ← field j "at", result := ← field j "result" }⟩

end

/-! ## Mailbox (m2-mailbox)

`Kind`, `Retention`, `AckTarget`, `Op` and `Reply` carry their constructor in `t` and their
arguments under their Lean names, except an operation's node time `t`, which is `at`; the
structures use their Lean field names. -/

section
open Credenza.Mailbox (Kind Retention Entry Lease PullFilter Refusal Box Arrival AckTarget Op Reply)

instance : ToJson Kind := ⟨fun
  | .message => obj "message" []
  | .timedOut r => obj "timedOut" [("request", toJson r)]⟩
instance : FromJson Kind := ⟨fun j => do
  match ← tag j with
  | "message" => pure .message
  | "timedOut" => .timedOut <$> field j "request"
  | t => throw s!"unknown entry kind '{t}'"⟩

instance : ToJson Retention := ⟨fun
  | .forever => obj "forever" []
  | .ttl u => obj "ttl" [("expiresAt", toJson u)]
  | .untilAck => obj "untilAck" []⟩
instance : FromJson Retention := ⟨fun j => do
  match ← tag j with
  | "forever" => pure .forever
  | "ttl" => .ttl <$> field j "expiresAt"
  | "untilAck" => pure .untilAck
  | t => throw s!"unknown retention '{t}'"⟩

instance : ToJson Entry := ⟨fun e => Json.mkObj
  [("seq", toJson e.seq), ("hash", toJson e.hash), ("kind", toJson e.kind), ("sender", toJson e.sender),
   ("record", toJson e.record), ("custody", toJson e.custody), ("isOpaque", toJson e.isOpaque),
   ("retention", toJson e.retention), ("deadline", toJson e.deadline), ("acked", toJson e.acked),
   ("blob", toJson e.blob)]⟩
instance : FromJson Entry := ⟨fun j => do
  return { seq := ← field j "seq", hash := ← field j "hash", kind := ← field j "kind",
           sender := ← field j "sender", record := ← field j "record", custody := ← field j "custody",
           isOpaque := ← field j "isOpaque", retention := ← field j "retention",
           deadline := ← field j "deadline", acked := ← field j "acked", blob := ← field j "blob" }⟩

instance : ToJson Lease := ⟨fun l => Json.mkObj
  [("hash", toJson l.hash), ("holder", toJson l.holder), ("expires", toJson l.expires),
   ("grant", toJson l.grant)]⟩
instance : FromJson Lease := ⟨fun j => do
  return { hash := ← field j "hash", holder := ← field j "holder", expires := ← field j "expires",
           grant := ← field j "grant" }⟩

instance : ToJson PullFilter := ⟨fun f => Json.mkObj
  [("protocol", toJson f.protocol), ("sender", toJson f.sender)]⟩
instance : FromJson PullFilter := ⟨fun j => do
  return { protocol := ← field j "protocol", sender := ← field j "sender" }⟩

instance : ToJson Refusal := ⟨fun r => Json.mkObj
  [("hash", toJson r.hash), ("stage", toJson r.stage), ("rule", toJson r.rule), ("at", toJson r.at)]⟩
instance : FromJson Refusal := ⟨fun j => do
  return { hash := ← field j "hash", stage := ← field j "stage", rule := ← field j "rule",
           «at» := ← field j "at" }⟩

instance : ToJson Box := ⟨fun b => Json.mkObj
  [("owner", toJson b.owner), ("host", toJson b.host), ("last", toJson b.last),
   ("lastAt", toJson b.lastAt), ("maxLease", toJson b.maxLease), ("unfetchedTtl", toJson b.unfetchedTtl),
   ("entries", toJson b.entries), ("leases", toJson b.leases), ("refused", toJson b.refused)]⟩
instance : FromJson Box := ⟨fun j => do
  return { owner := ← field j "owner", host := ← field j "host", last := ← field j "last",
           lastAt := ← field j "lastAt", maxLease := ← field j "maxLease",
           unfetchedTtl := ← field j "unfetchedTtl", entries := ← field j "entries",
           leases := ← field j "leases", refused := ← field j "refused" }⟩

instance : ToJson Arrival := ⟨fun a => Json.mkObj
  [("hash", toJson a.hash), ("sender", toJson a.sender), ("record", toJson a.record),
   ("custody", toJson a.custody), ("retention", toJson a.retention), ("deadline", toJson a.deadline),
   ("replyTo", toJson a.replyTo), ("outcome", toJson a.outcome)]⟩
instance : FromJson Arrival := ⟨fun j => do
  return { hash := ← field j "hash", sender := ← field j "sender", record := ← field j "record",
           custody := ← field j "custody", retention := ← field j "retention",
           deadline := ← field j "deadline", replyTo := ← field j "replyTo",
           outcome := ← field j "outcome" }⟩

instance : ToJson AckTarget := ⟨fun
  | .one h => obj "one" [("h", toJson h)]
  | .upTo n => obj "upTo" [("seq", toJson n)]⟩
instance : FromJson AckTarget := ⟨fun j => do
  match ← tag j with
  | "one" => .one <$> field j "h"
  | "upTo" => .upTo <$> field j "seq"
  | t => throw s!"unknown ack target '{t}'"⟩

instance : ToJson Op := ⟨fun
  | .arrive tx t a => obj "arrive" [("tx", toJson tx), ("at", toJson t), ("a", toJson a)]
  | .pull who g c f n t => obj "pull" [("who", toJson who), ("g", toJson g), ("cursor", toJson c),
      ("f", toJson f), ("limit", toJson n), ("at", toJson t)]
  | .ack who g x t => obj "ack" [("who", toJson who), ("g", toJson g), ("target", toJson x),
      ("at", toJson t)]
  | .claim who g h d t => obj "claim" [("who", toJson who), ("g", toJson g), ("h", toJson h),
      ("dur", toJson d), ("at", toJson t)]
  | .release who h t => obj "release" [("who", toJson who), ("h", toJson h), ("at", toJson t)]
  | .tick tx t => obj "tick" [("tx", toJson tx), ("at", toJson t)]⟩
instance : FromJson Op := ⟨fun j => do
  match ← tag j with
  | "arrive" => return .arrive (← field j "tx") (← field j "at") (← field j "a")
  | "pull" => return .pull (← field j "who") (← field j "g") (← field j "cursor") (← field j "f") (← field j "limit") (← field j "at")
  | "ack" => return .ack (← field j "who") (← field j "g") (← field j "target") (← field j "at")
  | "claim" => return .claim (← field j "who") (← field j "g") (← field j "h") (← field j "dur") (← field j "at")
  | "release" => return .release (← field j "who") (← field j "h") (← field j "at")
  | "tick" => return .tick (← field j "tx") (← field j "at")
  | t => throw s!"unknown mailbox op '{t}'"⟩

instance : ToJson Reply := ⟨fun
  | .appended n => obj "appended" [("seq", toJson n)]
  | .existing n => obj "existing" [("seq", toJson n)]
  | .refused st r => obj "refused" [("stage", toJson st), ("rule", toJson r)]
  | .entries es => obj "entries" [("es", toJson es)]
  | .acked n => obj "acked" [("n", toJson n)]
  | .leased x => obj "leased" [("expires", toJson x)]
  | .released => obj "released" []
  | .idle => obj "idle" []
  | .error r => obj "error" [("rule", toJson r)]⟩
instance : FromJson Reply := ⟨fun j => do
  match ← tag j with
  | "appended" => .appended <$> field j "seq"
  | "existing" => .existing <$> field j "seq"
  | "refused" => return .refused (← field j "stage") (← field j "rule")
  | "entries" => .entries <$> field j "es"
  | "acked" => .acked <$> field j "n"
  | "leased" => .leased <$> field j "expires"
  | "released" => pure .released
  | "idle" => pure .idle
  | "error" => .error <$> field j "rule"
  | t => throw s!"unknown mailbox reply '{t}'"⟩

end

/-! ## Sync (m3-sync)

`Origin` and `Part` are strings; `Op`, `Step`, `StepOut` and `ImportOut` carry their constructor in
`t` and their arguments under their Lean names, except a step's node time, which is `time`; the
structures use their Lean field names. A resolved entry is `{graph, key, value}`, a readable flag
`{graph, readable}`, and a conflict's evidence is `ownerBundle`, `ownerTx`, `nodeBundle`, `nodeTx`. -/

section
open Credenza.Sync (Origin Part Op Stmt Merged ErasureReq Side ChangeSet Conflict Step StepOut Obs SideObs
  ExportOut ImportOut)

instance : ToJson Origin := ⟨fun | .owner => "owner" | .node => "node"⟩
instance : FromJson Origin := ⟨fun j => do
  match ← j.getStr? with
  | "owner" => pure .owner | "node" => pure .node
  | s => throw s!"unknown origin '{s}'"⟩

instance : ToJson Part := ⟨fun
  | .system => "system" | .nodeRecord => "nodeRecord" | .receipt => "receipt"
  | .ownerRecord => "ownerRecord"⟩
instance : FromJson Part := ⟨fun j => do
  match ← j.getStr? with
  | "system" => pure .system | "nodeRecord" => pure .nodeRecord | "receipt" => pure .receipt
  | "ownerRecord" => pure .ownerRecord
  | s => throw s!"unknown part '{s}'"⟩

instance : ToJson Op := ⟨fun
  | .assert k v => obj "assert" [("key", toJson k), ("val", toJson v)]
  | .retract k => obj "retract" [("key", toJson k)]
  | .shred => obj "shred" []⟩
instance : FromJson Op := ⟨fun j => do
  match ← tag j with
  | "assert" => return .assert (← field j "key") (← field j "val")
  | "retract" => .retract <$> field j "key"
  | "shred" => pure .shred
  | t => throw s!"unknown op '{t}'"⟩

instance : ToJson Stmt := ⟨fun st => Json.mkObj
  [("sid", toJson st.sid), ("graph", toJson st.graph), ("part", toJson st.part), ("op", toJson st.op),
   ("origin", toJson st.origin), ("originTx", toJson st.originTx), ("valid", toJson st.valid)]⟩
instance : FromJson Stmt := ⟨fun j => do
  return { sid := ← field j "sid", graph := ← field j "graph", part := ← field j "part",
           op := ← field j "op", origin := ← field j "origin", originTx := ← field j "originTx",
           valid := ← field j "valid" }⟩

instance : ToJson Merged := ⟨fun m => Json.mkObj
  [("stmt", toJson m.stmt), ("localTx", toJson m.localTx), ("bundle", toJson m.bundle)]⟩
instance : FromJson Merged := ⟨fun j => do
  return { stmt := ← field j "stmt", localTx := ← field j "localTx", bundle := ← field j "bundle" }⟩

instance : ToJson ErasureReq := ⟨fun e => Json.mkObj
  [("graph", toJson e.graph), ("tx", toJson e.tx), ("sig", toJson e.sig)]⟩
instance : FromJson ErasureReq := ⟨fun j => do
  return { graph := ← field j "graph", tx := ← field j "tx", sig := ← field j "sig" }⟩

instance : ToJson Side := ⟨fun sd => Json.mkObj
  [("role", toJson sd.role), ("me", toJson sd.me), ("myKey", toJson sd.myKey), ("peer", toJson sd.peer),
   ("peerKey", toJson sd.peerKey), ("authz", toJson sd.authz), ("delegation", toJson sd.delegation),
   ("stmts", toJson sd.stmts), ("last", toJson sd.last), ("cursorIn", toJson sd.cursorIn),
   ("erasureLog", toJson sd.erasureLog), ("badGraphs", toJson sd.badGraphs)]⟩
instance : FromJson Side := ⟨fun j => do
  return { role := ← field j "role", me := ← field j "me", myKey := ← field j "myKey",
           peer := ← field j "peer", peerKey := ← field j "peerKey", authz := ← field j "authz",
           delegation := ← field j "delegation", stmts := ← field j "stmts", last := ← field j "last",
           cursorIn := ← field j "cursorIn", erasureLog := ← field j "erasureLog",
           badGraphs := ← field j "badGraphs" }⟩

instance : ToJson ChangeSet := ⟨fun cs => Json.mkObj
  [("sender", toJson cs.sender), ("signer", toJson cs.signer), ("sigOk", toJson cs.sigOk),
   ("keyAt", toJson cs.keyAt), ("since", toJson cs.since), ("upto", toJson cs.upto),
   ("bundle", toJson cs.bundle), ("stmts", toJson cs.stmts), ("erasures", toJson cs.erasures)]⟩
instance : FromJson ChangeSet := ⟨fun j => do
  return { sender := ← field j "sender", signer := ← field j "signer", sigOk := ← field j "sigOk",
           keyAt := ← field j "keyAt", since := ← field j "since", upto := ← field j "upto",
           bundle := ← field j "bundle", stmts := ← field j "stmts", erasures := ← field j "erasures" }⟩

instance : ToJson Conflict := ⟨fun c => Json.mkObj
  [("graph", toJson c.graph), ("key", toJson c.key), ("part", toJson c.part),
   ("ownerValue", toJson c.ownerValue), ("nodeValue", toJson c.nodeValue),
   ("ownerBundle", toJson c.evidence.1), ("ownerTx", toJson c.evidence.2.1),
   ("nodeBundle", toJson c.evidence.2.2.1), ("nodeTx", toJson c.evidence.2.2.2)]⟩

def resolvedJson (rs : List (Hash × String × Option String)) : Json :=
  toJson (rs.map fun e => Json.mkObj [("graph", toJson e.1), ("key", toJson e.2.1), ("value", toJson e.2.2)])

def readableJson (rs : List (Hash × Bool)) : Json :=
  toJson (rs.map fun e => Json.mkObj [("graph", toJson e.1), ("readable", toJson e.2)])

instance : ToJson Step := ⟨fun
  | .write side st time => obj "write" [("side", toJson side), ("stmt", toJson st), ("time", toJson time)]
  | .erase side g p time => obj "erase" [("side", toJson side), ("graph", toJson g), ("part", toJson p),
      ("time", toJson time)]
  | .publish side since time => obj "publish" [("side", toJson side), ("since", toJson since),
      ("time", toJson time)]
  | .deliver i time => obj "deliver" [("wire", toJson i), ("time", toJson time)]
  | .inject to cs time => obj "inject" [("to", toJson to), ("changeSet", toJson cs), ("time", toJson time)]
  | .revoke side time => obj "revoke" [("side", toJson side), ("time", toJson time)]
  | .snapshot side => obj "snapshot" [("side", toJson side)]
  | .restore i source => obj "restore" [("snapshot", toJson i), ("source", toJson source)]
  | .exchange time => obj "exchange" [("time", toJson time)]⟩
instance : FromJson Step := ⟨fun j => do
  match ← tag j with
  | "write" => return .write (← field j "side") (← field j "stmt") (← field j "time")
  | "erase" => return .erase (← field j "side") (← field j "graph") (← field j "part") (← field j "time")
  | "publish" => return .publish (← field j "side") (← field j "since") (← field j "time")
  | "deliver" => return .deliver (← field j "wire") (← field j "time")
  | "inject" => return .inject (← field j "to") (← field j "changeSet") (← field j "time")
  | "revoke" => return .revoke (← field j "side") (← field j "time")
  | "snapshot" => .snapshot <$> field j "side"
  | "restore" => return .restore (← field j "snapshot") (← field j "source")
  | "exchange" => .exchange <$> field j "time"
  | t => throw s!"unknown sync step '{t}'"⟩

instance : ToJson StepOut := ⟨fun
  | .silent => obj "silent" []
  | .exported ids => obj "exported" [("ids", toJson ids)]
  | .imported => obj "imported" []
  | .refused r => obj "refused" [("rule", toJson r)]⟩

instance : ToJson SideObs := ⟨fun o => Json.mkObj
  [("cursorIn", toJson o.cursorIn), ("last", toJson o.last), ("resolved", resolvedJson o.resolved),
   ("conflicts", toJson o.conflicts), ("readable", readableJson o.readable)]⟩

instance : ToJson Obs := ⟨fun o => Json.mkObj
  [("out", toJson o.out), ("owner", toJson o.owner), ("relay", toJson o.relay),
   ("restored", readableJson o.restored)]⟩

instance : ToJson ExportOut := ⟨fun e => Json.mkObj
  [("since", toJson e.since), ("upto", toJson e.upto), ("ids", toJson e.ids),
   ("erasures", toJson e.erasures)]⟩

instance : ToJson ImportOut := ⟨fun
  | .ok added cursorIn last cs rs => obj "ok" [("added", toJson added), ("cursorIn", toJson cursorIn),
      ("last", toJson last), ("conflicts", toJson cs), ("resolved", resolvedJson rs)]
  | .refused r c => obj "refused" [("rule", toJson r), ("cursorIn", toJson c)]⟩

end

/-! ## Cases and results -/

/-- The case object without its `id`. -/
def caseFields : Case → List (String × Json)
  | .decide s p m => [("kind", "decide"), ("state", toJson s), ("policy", toJson p), ("message", toJson m)]
  | .route h s p m => [("kind", "route"), ("host", toJson h), ("state", toJson s),
      ("policy", toJson p), ("message", toJson m)]
  | .visible s g r t => [("kind", "visible"), ("state", toJson s), ("grant", toJson g),
      ("record", toJson r), ("at", toJson t)]
  | .acceptComposite c => [("kind", "accept"), ("composite", toJson c)]
  | .acceptInbound req ps => [("kind", "accept"), ("required", toJson req), ("proofs", toJson ps)]
  | .queryView s p w t => [("kind", "query-view"), ("state", toJson s), ("principal", toJson p),
      ("request", toJson w), ("at", toJson t)]
  | .queryNoninterference a b p w t => [("kind", "query-noninterference"), ("stateA", toJson a),
      ("stateB", toJson b), ("principal", toJson p), ("request", toJson w), ("at", toJson t)]
  | .queryNamed a b p proto qid args t => [("kind", "query-named"), ("state", toJson a),
      ("stateB", toJson b), ("principal", toJson p), ("protocol", toJson proto),
      ("queryId", toJson qid), ("args", toJson args), ("at", toJson t)]
  | .querySubscribe s g t0 f evs => [("kind", "query-subscribe"), ("state", toJson s),
      ("grant", toJson g), ("t0", toJson t0), ("filter", toJson f), ("events", toJson evs)]
  | .relStep b h t e => [("kind", "relationship-step"), ("book", toJson b), ("host", toJson h),
      ("now", toJson t), ("event", toJson e)]
  | .relTrace b h es => [("kind", "relationship-trace"), ("book", toJson b), ("host", toJson h),
      ("events", toJson es)]
  | .relAdmission b s p m => [("kind", "relationship-admission"), ("book", toJson b),
      ("state", toJson s), ("policy", toJson p), ("message", toJson m)]
  | .mailboxTrace s b ops => [("kind", "mailbox-trace"), ("state", toJson s), ("box", toJson b),
      ("ops", toJson ops)]
  | .syncExport sd since => [("kind", "sync-export"), ("side", toJson sd), ("since", toJson since)]
  | .syncImport sd cs t => [("kind", "sync-import"), ("side", toJson sd), ("changeSet", toJson cs),
      ("at", toJson t)]
  | .syncTrace o r steps => [("kind", "sync-trace"), ("owner", toJson o), ("relay", toJson r),
      ("steps", toJson steps)]

def caseJson (id : String) (c : Case) : Json := Json.mkObj (("id", toJson id) :: caseFields c)

def Case.fromJson? (j : Json) : Except String Case := do
  match ← (field j "kind" : Except String String) with
  | "decide" => return .decide (← field j "state") (← field j "policy") (← field j "message")
  | "route" => return .route (← field j "host") (← field j "state") (← field j "policy") (← field j "message")
  | "visible" => return .visible (← field j "state") (← field j "grant") (← field j "record") (← field j "at")
  | "accept" =>
    if j.getObjValD "composite" == Json.null then
      return .acceptInbound (← field j "required") (← field j "proofs")
    else
      return .acceptComposite (← field j "composite")
  | "query-view" => return .queryView (← field j "state") (← field j "principal") (← field j "request") (← field j "at")
  | "query-noninterference" =>
    return .queryNoninterference (← field j "stateA") (← field j "stateB") (← field j "principal")
      (← field j "request") (← field j "at")
  | "query-named" =>
    return .queryNamed (← field j "state") (← field j "stateB") (← field j "principal")
      (← field j "protocol") (← field j "queryId") (← field j "args") (← field j "at")
  | "query-subscribe" =>
    return .querySubscribe (← field j "state") (← field j "grant") (← field j "t0") (← field j "filter")
      (← field j "events")
  | "relationship-step" =>
    return .relStep (← field j "book") (← field j "host") (← field j "now") (← field j "event")
  | "relationship-trace" => return .relTrace (← field j "book") (← field j "host") (← field j "events")
  | "relationship-admission" =>
    return .relAdmission (← field j "book") (← field j "state") (← field j "policy") (← field j "message")
  | "mailbox-trace" => return .mailboxTrace (← field j "state") (← field j "box") (← field j "ops")
  | "sync-export" => return .syncExport (← field j "side") (← field j "since")
  | "sync-import" => return .syncImport (← field j "side") (← field j "changeSet") (← field j "at")
  | "sync-trace" => return .syncTrace (← field j "owner") (← field j "relay") (← field j "steps")
  | k => throw s!"unknown kind '{k}'"

def resultJson : Result → Json
  | .decision d wf => Json.mkObj [("decision", toJson d), ("wf", toJson wf)]
  | .outcome o => Json.mkObj [("outcome", toJson o)]
  | .visible b => Json.mkObj [("visible", toJson b)]
  | .accepted b => Json.mkObj [("accepted", toJson b)]
  | .inbound r => Json.mkObj [("inbound", inboundJson r)]
  | .response r => Json.mkObj [("response", toJson r)]
  | .responses a b eq veq => Json.mkObj
      [("responseA", toJson a), ("responseB", toJson b), ("equal", toJson eq), ("viewEqual", toJson veq)]
  | .outs os => Json.mkObj [("outs", toJson os)]
  | .relStep b r => Json.mkObj [("book", toJson b), ("receipt", toJson r)]
  | .relTrace b rs acc => Json.mkObj [("book", toJson b), ("receipts", toJson rs), ("accepted", toJson acc)]
  | .relDecision d => Json.mkObj [("decision", toJson d)]
  | .mailboxTrace rs b => Json.mkObj [("replies", toJson rs), ("box", toJson b)]
  | .syncExport e => toJson e
  | .syncImport r => Json.mkObj [("import", toJson r)]
  | .syncTrace obs => Json.mkObj [("observations", toJson obs)]

end Oracle
