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
  | k => throw s!"unknown kind '{k}'"

def resultJson : Result → Json
  | .decision d wf => Json.mkObj [("decision", toJson d), ("wf", toJson wf)]
  | .outcome o => Json.mkObj [("outcome", toJson o)]
  | .visible b => Json.mkObj [("visible", toJson b)]
  | .accepted b => Json.mkObj [("accepted", toJson b)]
  | .inbound r => Json.mkObj [("inbound", inboundJson r)]

end Oracle
