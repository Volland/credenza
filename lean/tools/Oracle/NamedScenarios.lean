/-
Hand-written oracle cases for the named-query part of record-queries (m3-named-queries task 4.1):
30 queries over one small contact graph, each with the result the spec requires, worked out by hand
(never computed by the model). Ids are `record-queries/<Requirement>/<Scenario>#<n>`.

The visible graph (Bob, who may read and query `["contacts"]`) has 8 triples:
  c1: name Ann, city Paris, knows c2     c2: name Bo, city Rome, knows c3     c3: name Cy, city Paris
An invisible entry under `["private"]` adds `c1 city Oslo` and `c1 secret x`: it reuses the IRI `c1`.
The owner sees 10 triples. Costs follow design D5: a pattern over `n` bindings charges `n * |dataset|`
steps, and `bindings` is the largest set after a pattern.

`lake exe cz-oracle --emit-corpus named-queries` writes them as `oracle/cases/query/named-smoke.jsonl`.
-/
import Oracle.QueryScenarios

namespace Oracle.NamedScenarios
open Credenza.Authz Credenza.Query
open Oracle.Scenarios (Scenario alice bob P dg scope)
open Oracle.QueryScenarios (qworld ent rq)

/-! ## The world -/

def entC1 : Entry := { ent "c1" ["contacts", "c1"] 10 with
  graph := [("c1", "name", "Ann"), ("c1", "city", "Paris"), ("c1", "knows", "c2")] }
def entC2 : Entry := { ent "c2" ["contacts", "c2"] 11 with
  graph := [("c2", "name", "Bo"), ("c2", "city", "Rome"), ("c2", "knows", "c3")] }
def entC3 : Entry := { ent "c3" ["contacts", "c3"] 12 with
  graph := [("c3", "name", "Cy"), ("c3", "city", "Paris")] }
/-- Invisible to Bob; its graph reuses the visible IRI `c1`. -/
def entHidden : Entry := { ent "h1" ["private", "h"] 13 with
  graph := [("c1", "city", "Oslo"), ("c1", "secret", "x")] }

def gN : Grant := dg "gn" alice bob (scope ["contacts"] [.read, .query] 1 (history := true))
def gReadOnly : Grant := dg "gr" alice bob (scope ["contacts"] [.read] 1 (history := true))
def bobN : Principal := .grantee gN
def bobR : Principal := .grantee gReadOnly

def mustParse : Except ParseError NamedQuery → NamedQuery
  | .ok q => q
  | .error _ => { hash := "PARSE-FAILED", protocol := "", params := [], pattern := [], filters := [],
                  project := [], orderBy := [], limit := 0, budget := ⟨0, 0, 0⟩ }

def nq (hash : Hash) (text : String) (rows steps binds : Nat := 0) : NamedQuery :=
  mustParse (parse hash P ⟨rows, steps, binds⟩ text)

/-- The state: `with` hidden or not, one declared query, approved or not, grant `g`. -/
def st (q : NamedQuery) (hidden : Bool := false) (approved : Bool := true) (g : Grant := gN) :
    QState :=
  { authz := qworld [g],
    entries := [entC1, entC2, entC3] ++ (if hidden then [entHidden] else []),
    approved := if approved then [q.hash] else [],
    namedQueries := [(P, q)] }

/-! ## The queries -/

def tName := "SELECT ?n WHERE { ?s <name> ?n }"
def tCity := "SELECT ?c ?s WHERE { ?s <city> ?c } ORDER BY ?c"
def tCityP := "SELECT ?s WHERE { ?s <city> $c }"
def tJoin := "SELECT ?n ?m WHERE { ?s <knows> ?o . ?s <name> ?n . ?o <name> ?m }"
def tPairs := "SELECT ?s WHERE { ?s <city> ?c . ?t <city> ?d . FILTER(?c = ?d) }"
def tLimit := "SELECT ?n WHERE { ?s <name> ?n } ORDER BY ?n LIMIT 2"
def tConst := "SELECT ?p ?o WHERE { <c1> ?p ?o }"
def tShared := "SELECT ?o WHERE { <c1> <city> ?o }"
def tSecret := "SELECT ?v WHERE { ?s <secret> ?v }"
def tFilterP := "SELECT ?s WHERE { ?s <city> ?c . FILTER(?c = $c) }"
def tLit := "SELECT ?s WHERE { ?s <name> \"Bo\" }"

def one (x v : String) : List (String × String) := [(x, v)]
def two (x v y w : String) : List (String × String) := [(x, v), (y, w)]
def rowsOf (xs : List (List (String × String))) : Response := .bindings xs

/-! ## Scenarios -/

def RG := "Named queries require approval and the query action"
def RD := "Named queries see only the grantee view"
def RB := "Query budgets are deterministic"
def SG := "Differential named-query gate"
def SD := "Differential restricted dataset"
def SB := "Differential budgets"

def one_ (req sc : String) (a : QState) (p : Principal) (proto qid : Hash)
    (args : List (String × String)) (want : Response) : Scenario :=
  ⟨rq req sc, .queryNamed a none p proto qid args 20, .response want⟩

def paired (req sc : String) (a b : QState) (p : Principal) (qid : Hash)
    (args : List (String × String)) (want : Response) : Scenario :=
  ⟨rq req sc, .queryNamed a (some b) p P qid args 20, .responses want want true true⟩

def big : Nat × Nat × Nat := (10, 1000, 1000)
def qn (h : Hash) (t : String) : NamedQuery := nq h t 10 1000 1000

def scenarios : List Scenario :=
  let name := qn "q-name" tName
  let city := qn "q-city" tCity
  let cityP := qn "q-cityp" tCityP
  let join := qn "q-join" tJoin
  let lim := qn "q-limit" tLimit
  let cnst := qn "q-const" tConst
  let shared := qn "q-shared" tShared
  let secret := qn "q-secret" tSecret
  let filterP := qn "q-filterp" tFilterP
  let lit := qn "q-lit" tLit
  [ -- 1-9, 14, 30: results over the grantee view
    one_ RD (SD ++ "#1") (st name) bobN P "q-name" []
      (rowsOf [one "n" "Ann", one "n" "Bo", one "n" "Cy"]),
    one_ RD (SD ++ "#2") (st city) bobN P "q-city" []
      (rowsOf [two "c" "Paris" "s" "c1", two "c" "Paris" "s" "c3", two "c" "Rome" "s" "c2"]),
    one_ RD (SD ++ "#3") (st cityP) bobN P "q-cityp" (one "c" "Paris")
      (rowsOf [one "s" "c1", one "s" "c3"]),
    one_ RD (SD ++ "#4") (st cityP) bobN P "q-cityp" (one "c" "Rome") (rowsOf [one "s" "c2"]),
    one_ RD (SD ++ "#5") (st cityP) bobN P "q-cityp" (one "c" "Nowhere") (rowsOf []),
    one_ RD (SD ++ "#6") (st join) bobN P "q-join" []
      (rowsOf [two "n" "Ann" "m" "Bo", two "n" "Bo" "m" "Cy"]),
    one_ RD (SD ++ "#7") (st (qn "q-pairs" tPairs)) bobN P "q-pairs" []
      (rowsOf [one "s" "c1", one "s" "c1", one "s" "c2", one "s" "c3", one "s" "c3"]),
    one_ RD (SD ++ "#8") (st lim) bobN P "q-limit" [] (rowsOf [one "n" "Ann", one "n" "Bo"]),
    one_ RD (SD ++ "#9") (st cnst) bobN P "q-const" []
      (rowsOf [two "p" "name" "o" "Ann", two "p" "city" "o" "Paris", two "p" "knows" "o" "c2"]),
    one_ RD (SD ++ "#10") (st filterP) bobN P "q-filterp" (one "c" "Rome") (rowsOf [one "s" "c2"]),
    one_ RD (SD ++ "#11") (st lit) bobN P "q-lit" [] (rowsOf [one "s" "c2"]),
    -- the invisible graph reuses the IRI `c1`: Bob never sees it, the owner does
    paired RD (SD ++ "#12") (st shared) (st shared true) bobN "q-shared" []
      (rowsOf [one "o" "Paris"]),
    one_ RD (SD ++ "#13") (st shared true) .owner P "q-shared" []
      (rowsOf [one "o" "Paris", one "o" "Oslo"]),
    paired RD (SD ++ "#14") (st secret) (st secret true) bobN "q-secret" [] (rowsOf []),
    one_ RD (SD ++ "#15") (st secret true) .owner P "q-secret" [] (rowsOf [one "v" "x"]),
    -- steps: the join costs 8 + 16 + 16 = 40
    one_ RB (SB ++ "#1") (st (nq "q-join" tJoin 10 39 1000)) bobN P "q-join" []
      (.error (.budgetExceeded .steps)),
    one_ RB (SB ++ "#2") (st (nq "q-join" tJoin 10 40 1000)) bobN P "q-join" []
      (rowsOf [two "n" "Ann" "m" "Bo", two "n" "Bo" "m" "Cy"]),
    one_ RB (SB ++ "#3") (st (nq "q-join" tJoin 10 41 1000)) bobN P "q-join" []
      (rowsOf [two "n" "Ann" "m" "Bo", two "n" "Bo" "m" "Cy"]),
    -- bindings: the pairs query peaks at 9
    one_ RB (SB ++ "#4") (st (nq "q-pairs" tPairs 10 1000 8)) bobN P "q-pairs" []
      (.error (.budgetExceeded .bindings)),
    one_ RB (SB ++ "#5") (st (nq "q-pairs" tPairs 10 1000 9)) bobN P "q-pairs" []
      (rowsOf [one "s" "c1", one "s" "c1", one "s" "c2", one "s" "c3", one "s" "c3"]),
    one_ RB (SB ++ "#6") (st (nq "q-pairs" tPairs 10 1000 10)) bobN P "q-pairs" []
      (rowsOf [one "s" "c1", one "s" "c1", one "s" "c2", one "s" "c3", one "s" "c3"]),
    -- rows: three names
    one_ RB (SB ++ "#7") (st (nq "q-name" tName 2 1000 1000)) bobN P "q-name" []
      (.error (.budgetExceeded .rows)),
    one_ RB (SB ++ "#8") (st (nq "q-name" tName 3 1000 1000)) bobN P "q-name" []
      (rowsOf [one "n" "Ann", one "n" "Bo", one "n" "Cy"]),
    one_ RB (SB ++ "#9") (st (nq "q-name" tName 4 1000 1000)) bobN P "q-name" []
      (rowsOf [one "n" "Ann", one "n" "Bo", one "n" "Cy"]),
    -- the gate
    one_ RG (SG ++ "#1") (st name) bobN P "nope" [] (.error .unknownQuery),
    one_ RG (SG ++ "#2") (st name (approved := false)) bobN P "q-name" [] (.error .unknownQuery),
    one_ RG (SG ++ "#3") (st name) bobN "P2" "q-name" [] (.error .unknownQuery),
    one_ RG (SG ++ "#4") (st name (g := gReadOnly)) bobR P "q-name" [] (.error .noAuthority),
    one_ RG (SG ++ "#5") (st cityP) bobN P "q-cityp" [] (.error (.invalidQuery "args")),
    one_ RG (SG ++ "#6") (st name) bobN P "q-name" (one "x" "1") (.error (.invalidQuery "args")),
    -- scenarios that name a property or a changed query: each has a case over the same model
    one_ RG "Machine-checked named-query gate" (st name (approved := false)) bobN P "q-name" []
      (.error .unknownQuery),
    one_ RG "Protocol update changes the query" (st name (approved := false)) bobN P "q-name" []
      (.error .unknownQuery),
    paired RD "Machine-checked restricted dataset" (st shared) (st shared true) bobN "q-shared" []
      (rowsOf [one "o" "Paris"]),
    paired RD "Shared IRI across graphs" (st shared) (st shared true) bobN "q-shared" []
      (rowsOf [one "o" "Paris"]),
    one_ RB "Machine-checked deterministic budgets" (st (nq "q-join" tJoin 10 40 1000)) bobN P
      "q-join" [] (rowsOf [two "n" "Ann" "m" "Bo", two "n" "Bo" "m" "Cy"]),
    one_ RB "Step limit hit" (st (nq "q-join" tJoin 10 39 1000)) bobN P "q-join" []
      (.error (.budgetExceeded .steps)) ]

end Oracle.NamedScenarios
