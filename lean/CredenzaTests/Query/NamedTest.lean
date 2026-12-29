/- Model unit tests (record-queries, named part): one `#guard` per scenario that is neither
`Machine-checked` nor `Differential` (m3-named-queries task 2.3), plus the gate and parser
cases the scenarios rely on. Not a verified module. -/
import Oracle.QueryScenarios

open Credenza.Authz Credenza.Query Oracle Oracle.QueryScenarios
open Oracle.Scenarios (alice bob P dg scope)

/-- Bob may read and query protocol `P` under `["album"]`. -/
def gq : Grant := dg "gq" alice bob (scope ["album"] [.read, .query] 1 (history := true))
def bobQ : Principal := .grantee gq

def mustParse : Except ParseError NamedQuery → NamedQuery
  | .ok q => q
  | .error _ => { hash := "PARSE-FAILED", protocol := "", params := [], pattern := [], filters := [],
                  project := [], orderBy := [], limit := 0, budget := ⟨0, 0, 0⟩ }

def okP : Except ParseError NamedQuery → Bool
  | .ok _ => true
  | .error _ => false

def rich : Nat × Nat × Nat → Hash → String → Except ParseError NamedQuery
  | (r, s, b), h, text => parse h P ⟨r, s, b⟩ text

def eKnows : Entry :=
  { ent "rK" ["album", "k"] 10 with graph := [("did:web:alice", "knows", "did:web:bob")] }
def eHidden : Entry :=
  { ent "rH" ["diary"] 11 with graph := [("did:web:alice", "knows", "did:web:eve")] }

def whoText : String := "SELECT ?o WHERE { <did:web:alice> <knows> ?o }"

def withQuery (nq : NamedQuery) (approved : List Hash) : QState :=
  { authz := qworld [gq], entries := [eKnows, eHidden], approved, namedQueries := [(P, nq)] }

def nqWho : NamedQuery := (rich (10, 100, 100) "h1" whoText)|> mustParse
def sWho : QState := withQuery nqWho ["h1"]

-- scenario: Protocol update changes the query / the new hash is unapproved
-- (the model takes the hash from the declaration; a changed body is a different hash)
#guard
  let nq2 := (rich (10, 100, 100) "h2" "SELECT ?o WHERE { <did:web:alice> <knows> ?o } LIMIT 3")|> mustParse
  respond (withQuery nq2 ["h1"]) bobQ (.named P "h2" []) 20 == .error .unknownQuery
  && respond (withQuery nq2 ["h1"]) bobQ (.named P "h1" []) 20 == .error .unknownQuery
  && respond (withQuery nq2 ["h1", "h2"]) bobQ (.named P "h2" []) 20 ==
       .bindings [[("o", "did:web:bob")]]

-- scenario: Shared IRI across graphs
#guard respond sWho bobQ (.named P "h1" []) 20 == .bindings [[("o", "did:web:bob")]]
  -- the owner's own view has both graphs; Bob's has the visible one only
  && respond sWho .owner (.named P "h1" []) 20 ==
       .bindings [[("o", "did:web:bob")], [("o", "did:web:eve")]]

-- scenario: Step limit hit
-- Three triples, two patterns: the first costs 1 * 3, the second costs (matches) * 3.
def eChain : Entry :=
  { ent "rC" ["album", "c"] 12 with
    graph := [("a", "p", "b"), ("b", "p", "c"), ("c", "p", "d")] }
def sChain (steps : Nat) : QState :=
  let nq := (rich (10, steps, 100) "h3" "SELECT ?x ?z WHERE { ?x <p> ?y . ?y <p> ?z }")|> mustParse
  { authz := qworld [gq], entries := [eChain], approved := ["h3"], namedQueries := [(P, nq)] }
-- cost: first pattern 3 steps, 3 bindings; second pattern 3 * 3 = 9 steps → 12 in all
#guard respond (sChain 12) bobQ (.named P "h3" []) 20 ==
    .bindings [[("x", "a"), ("z", "c")], [("x", "b"), ("z", "d")]]
  && respond (sChain 11) bobQ (.named P "h3" []) 20 == .error (.budgetExceeded .steps)
  && respond (sChain 11) bobQ (.named P "h3" []) 20 == respond (sChain 11) bobQ (.named P "h3" []) 20
  && respond (sChain 13) bobQ (.named P "h3" []) 20 ==
    .bindings [[("x", "a"), ("z", "c")], [("x", "b"), ("z", "d")]]

-- bindings and rows limits
#guard
  let t := "SELECT ?x ?y WHERE { ?x <p> ?y }"
  let mk (rows binds : Nat) : QState :=
    let nq := (rich (rows, 100, binds) "h4" t)|> mustParse
    { authz := qworld [gq], entries := [eChain], approved := ["h4"], namedQueries := [(P, nq)] }
  respond (mk 2 100) bobQ (.named P "h4" []) 20 == .error (.budgetExceeded .rows)
  && respond (mk 3 2) bobQ (.named P "h4" []) 20 == .error (.budgetExceeded .bindings)
  && (respond (mk 3 3) bobQ (.named P "h4" []) 20 matches .bindings _)

-- the gate: authority and arguments
#guard
  let noQuery := { gq with scope := { gq.scope with actions := [.read] } }
  let s := { sWho with authz := qworld [noQuery] }
  respond s (.grantee noQuery) (.named P "h1" []) 20 == .error .noAuthority
  && respond sWho bobQ (.named "P2" "h1" []) 20 == .error .unknownQuery
  && respond sWho bobQ (.named P "h1" [("x", "1")]) 20 == .error (.invalidQuery "args")

-- the parser: the subset and its rejections
#guard okP (rich (1, 1, 1) "h" "SELECT ?s WHERE { ?s <p> $c . FILTER($c = \"x\") } ORDER BY ?s LIMIT 2")
  && !okP (rich (1, 1, 1) "h" "SELECT ?s WHERE { OPTIONAL { ?s <p> ?o } }")
  && !okP (rich (1, 1, 1) "h" "SELECT ?s WHERE { ?s <p> ?o } ORDER BY ?o")
  && !okP (rich (1, 1, 1) "h" "SELECT ?q WHERE { ?s <p> ?o }")
  && !okP (rich (1, 1, 1) "h" "SELECT ?s WHERE { }")

