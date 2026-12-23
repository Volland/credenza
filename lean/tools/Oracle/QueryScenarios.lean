/-
Hand-written oracle cases for record-queries (m1-records-api task 4.2): at least one case per
scenario of `specs/record-queries/spec.md`, each with the result the spec requires, written by
hand (never computed by the model). The case id is `record-queries/<Requirement>/<Scenario>`; a
scenario with several cases adds `#2`, `#3`.

`lake exe cz-oracle --emit-corpus record-queries` writes them, with their expected result under
`expect`; the files `lean/oracle/cases/query/<kind>.jsonl` hold the lines of each kind, and
`lake exe cz-oracle --check oracle/cases/query` runs them through the model.
-/
import Oracle.Scenarios

namespace Oracle.QueryScenarios
open Credenza.Authz Credenza.Query
open Oracle.Scenarios (Scenario alice bob carol P win scope dg)

/-! ## The world -/

def qworld (grants : List Grant) (revoked : List (Hash × Time) := []) : State :=
  { owner := alice, protocols := [], grants, revoked, records := [], relationships := [],
    facts := [], maxDepth := 3 }

def ent (id : Hash) (path : List String) (addedAt : Time) (retractedAt : Option Time := none)
    (validFrom validUntil : Option ValidTime := none) (attrs : List (String × String) := [])
    (protocol : Hash := P) (author : Vid := alice) : Entry :=
  { record := { id, protocol, path, author, recipient := none, parent := none, addedAt },
    retractedAt, validFrom, validUntil, attrs, graph := [(id, "path", path.toString)] }

def qs (authz : State) (entries : List Entry) : QState :=
  { authz, entries, approved := [P], namedQueries := [] }

def qr (filter : QFilter := .any) (asOf : Option ValidTime := none) (asAt : Option Time := none)
    (limit : Nat := 10) (cursor : Option Key := none) : Request :=
  { filter, asOf, asAt, limit, cursor }

def page (rows : List Entry) (total : Nat) (next : Option Key := none) : Response :=
  .page { rows, total, next }

/-- Bob reads protocol `P` under `["album"]`, history included. -/
def gb : Grant := dg "gb" alice bob (scope ["album"] [.read] 1 (history := true))
def bobP : Principal := .grantee gb

def ePhoto : Entry := ent "rPhoto" ["album", "photo"] 10
def eAlbum : Entry := ent "rAlbum" ["album"] 11
/-- Owner-only: outside every grant. -/
def eDiary : Entry := ent "rDiary" ["diary"] 12
def eNew : Entry := ent "rNew" ["album"] 30
def eGone : Entry := ent "rGone" ["album"] 5 (retractedAt := some 8)

def s1 : QState := qs (qworld [gb]) [ePhoto, eAlbum, eDiary]
def s1appended : QState := qs (qworld [gb]) [ePhoto, eAlbum, eDiary, eNew]

/-- Records and grants outside Bob's view: owner-only paths, another protocol, a grant to Carol
on the diary, a graph reusing a visible IRI. -/
def invisibles : List Entry :=
  [ent "rDiary2" ["diary"] 13, ent "rDiary3" ["diary"] 14, ent "rOther" ["album"] 15 (protocol := "P2"),
   { ent "rDiary4" ["diary"] 16 with graph := [("rAlbum", "path", "[album]")] }]
def gc : Grant := dg "gc" alice carol (scope ["diary"] [.read] 1 (history := true))
def s1noisy : QState := qs (qworld [gb, gc]) ([ePhoto, eAlbum, eDiary] ++ invisibles)

/-- 2026-01-01T00:00:00Z and 2027-01-01T00:00:00Z. -/
def jan2026 : ValidTime := 1767225600
def jan2027 : ValidTime := 1798761600
def eCred : Entry := ent "rCred" ["album", "cred"] 15 (validFrom := some jan2026) (validUntil := some jan2027)
def sCred : QState := qs (qworld [gb]) [ePhoto, eAlbum, eCred]

/-- A grant without history starting at node time 11. -/
def gStart : Grant := dg "gs" alice bob (scope ["album"] [.read] 1 (win 11))
def gStartH : Grant := { gStart with scope := { gStart.scope with history := true } }
def eAlbum2 : Entry := ent "rAlbum2" ["album"] 12
def clipEntries : List Entry := [ePhoto, eAlbum, eAlbum2]

/-- Chain alice → bob (`G1`) → carol (`G2`). -/
def G1 : Grant := dg "G1" alice bob (scope [] [.read] 2 (history := true))
def G2 : Grant := dg "G2" bob carol (scope ["album"] [.read] 1 (history := true)) (parent := some "G1")
def chainState (revoked : List (Hash × Time)) : QState := qs (qworld [G1, G2] revoked) [ePhoto, eAlbum, eDiary]

/-- A grant whose window closes at 550. -/
def gExp : Grant := dg "gx" alice bob (scope ["album"] [.read] 1 (win 0 (some 550)) (history := true))

def e850 : Entry := ent "r850" ["album"] 850
def e901 : Entry := ent "r901" ["album"] 901
def eOld : Entry := ent "rOld" ["album"] 700
def eTagged : Entry := ent "rTagged" ["album"] 820 (attrs := [("tag", "x")])
def eUntagged : Entry := ent "rUntagged" ["album"] 830
def eDiary810 : Entry := ent "rDiary810" ["diary"] 810 (attrs := [("tag", "x")])

/-! ## Scenarios -/

def rq (req sc : String) : String := s!"record-queries/{req}/{sc}"

def view (req sc : String) (s : QState) (p : Principal) (r : Req) (t : Time) (want : Response) :
    Scenario := ⟨rq req sc, .queryView s p (.req r) t, .response want⟩

def ni (req sc : String) (a b : QState) (p : Principal) (r : Req) (t : Time) (want : Response) :
    Scenario := ⟨rq req sc, .queryNoninterference a b p (.req r) t, .responses want want true true⟩

def sub (req sc : String) (s : QState) (g : Grant) (t0 : Time) (f : QFilter) (evs : List Ev)
    (want : List Out) : Scenario := ⟨rq req sc, .querySubscribe s g t0 f evs, .outs want⟩

def R1 := "Query results are visible to the caller"
def R2 := "Every visible match is returned"
def R3 := "Owner queries see every present record"
def R4 := "Read hides existence"
def R5 := "Responses depend only on the grantee view"
def R6 := "Pagination is stable under appends"
def R7 := "Valid time selects with asOf"
def R8 := "Transaction-time travel never revives access"
def R9 := "Grant start clips query results"
def R10 := "Revocation ends query access"
def R11 := "Subscriptions deliver exactly the visible admissions"
def R12 := "Invalid requests are rejected before evaluation"

def scenarios : List Scenario := [
  -- Query results are visible to the caller
  view R1 "Machine-checked soundness" s1 bobP (.query (qr)) 20 (page [ePhoto, eAlbum] 2),
  view R1 "Machine-checked soundness#2" s1 bobP (.read "rAlbum") 20 (.row eAlbum),
  view R1 "Differential soundness" s1noisy bobP (.query (qr)) 20 (page [ePhoto, eAlbum] 2),
  view R1 "Record outside the grant's path" s1 bobP (.query (qr (.pathUnder ["album", "photo"]))) 20
    (page [ePhoto] 1),
  view R1 "Record outside the grant's path#2" s1 bobP (.query (qr (.pathUnder ["diary"]))) 20
    (page [] 0),
  -- Every visible match is returned
  view R2 "Machine-checked completeness" s1 bobP (.query (qr (limit := 1))) 20
    (page [ePhoto] 2 (some ⟨10, "rPhoto"⟩)),
  view R2 "Machine-checked completeness#2" s1 bobP (.query (qr (limit := 1) (cursor := some ⟨10, "rPhoto"⟩))) 20
    (page [eAlbum] 2),
  view R2 "Differential completeness" s1noisy .owner (.query (qr (limit := 3))) 20
    (page [ePhoto, eAlbum, eDiary] 7 (some ⟨12, "rDiary"⟩)),
  view R2 "Differential completeness#2" s1noisy .owner (.query (qr (limit := 3) (cursor := some ⟨12, "rDiary"⟩))) 20
    (page (invisibles.take 3) 7 (some ⟨15, "rOther"⟩)),
  view R2 "Differential completeness#3" s1noisy .owner (.query (qr (limit := 3) (cursor := some ⟨15, "rOther"⟩))) 20
    (page (invisibles.drop 3) 7),
  view R2 "Empty view" s1 bobP (.query (qr (.attrEq "tag" "missing"))) 20 (page [] 0),
  -- Owner queries see every present record
  view R3 "Machine-checked owner view" (qs (qworld [gb]) [eNew, eDiary, eGone, eAlbum, ePhoto]) .owner
    (.query (qr)) 20 (page [ePhoto, eAlbum, eDiary] 3),
  view R3 "Differential owner view" (qs (qworld [gb]) [eDiary, eGone, eAlbum]) .owner
    (.query (qr (.or (.pathUnder ["diary"]) (.protocolIs P)))) 7 (page [eGone] 1),
  -- Read hides existence
  view R4 "Machine-checked indistinguishable not-found" s1 bobP (.read "rDiary") 20 (.error .notFound),
  ni R4 "Differential not-found shape" s1 (qs (qworld [gb]) [ePhoto, eAlbum]) bobP (.read "rDiary") 20
    (.error .notFound),
  view R4 "Invisible versus nonexistent" s1 bobP (.read "rDiary") 20 (.error .notFound),
  view R4 "Invisible versus nonexistent#2" s1 bobP (.read "rZ") 20 (.error .notFound),
  -- Responses depend only on the grantee view
  ni R5 "Machine-checked noninterference" s1 s1noisy bobP (.query (qr)) 20 (page [ePhoto, eAlbum] 2),
  ni R5 "Machine-checked noninterference#2" s1 s1noisy bobP (.named P "q1" [("x", "1")]) 20
    (.error .unknownQuery),
  ni R5 "Differential noninterference" s1 s1noisy bobP (.read "rAlbum") 20 (.row eAlbum),
  ni R5 "Differential noninterference#2" s1 s1noisy bobP (.query (qr (.not (.authorIn [bob])) (limit := 1))) 20
    (page [ePhoto] 2 (some ⟨10, "rPhoto"⟩)),
  ni R5 "Count does not leak" s1 s1noisy bobP (.query (qr (.pathUnder ["album"]))) 20
    (page [ePhoto, eAlbum] 2),
  -- Pagination is stable under appends
  view R6 "Machine-checked cursor stability" s1appended bobP (.query (qr (cursor := some ⟨10, "rPhoto"⟩))) 40
    (page [eAlbum, eNew] 3),
  view R6 "Differential pagination under appends" s1 bobP (.query (qr (limit := 1))) 20
    (page [ePhoto] 2 (some ⟨10, "rPhoto"⟩)),
  view R6 "Differential pagination under appends#2" s1appended bobP
    (.query (qr (limit := 1) (cursor := some ⟨10, "rPhoto"⟩))) 40 (page [eAlbum] 3 (some ⟨11, "rAlbum"⟩)),
  view R6 "Differential pagination under appends#3" s1appended bobP
    (.query (qr (limit := 1) (cursor := some ⟨11, "rAlbum"⟩))) 40 (page [eNew] 3),
  ⟨rq R6 "Tampered cursor", .queryView s1 bobP (.badCursor (qr) "not-a-cursor") 20,
    .response (.error (.invalidQuery "cursor"))⟩,
  -- Valid time selects with asOf
  view R7 "Machine-checked valid-time filter" sCred bobP (.query (qr (asOf := some jan2026))) 20
    (page [ePhoto, eAlbum, eCred] 3),
  view R7 "Differential valid-time filter" sCred bobP (.query (qr (asOf := some (jan2026 - 1)))) 20
    (page [ePhoto, eAlbum] 2),
  view R7 "Credential valid on a date" sCred bobP
    (.query (qr (.pathUnder ["album", "cred"]) (asOf := some (jan2027 - 1)))) 20 (page [eCred] 1),
  view R7 "Credential valid on a date#2" sCred bobP
    (.query (qr (.pathUnder ["album", "cred"]) (asOf := some jan2027))) 20 (page [] 0),
  -- Transaction-time travel never revives access
  view R8 "Machine-checked no revival" (qs (qworld [gExp]) [ePhoto, eAlbum]) (.grantee gExp)
    (.query (qr (asAt := some 400))) 600 (page [] 0),
  view R8 "Differential transaction-time travel" (qs (qworld [gb]) [eGone]) .owner
    (.query (qr (asAt := some 7))) 20 (page [eGone] 1),
  view R8 "Differential transaction-time travel#2" (qs (qworld [gb]) [eGone]) .owner
    (.query (qr (asAt := some 8))) 20 (page [] 0),
  view R8 "Differential transaction-time travel#3" (qs (qworld [gb]) [eGone]) .owner
    (.query (qr (asAt := some 21))) 20 (.error (.invalidQuery "asAt")),
  view R8 "Revoked grantee looks into the past" (qs (qworld [gb] [("gb", 500)]) [ePhoto, eAlbum]) bobP
    (.query (qr (asAt := some 400))) 600 (page [] 0),
  -- Grant start clips query results
  view R9 "Machine-checked clipping" (qs (qworld [gStart]) clipEntries) (.grantee gStart)
    (.query (qr)) 20 (page [eAlbum, eAlbum2] 2),
  view R9 "Differential clipping" (qs (qworld [gStartH]) clipEntries) (.grantee gStartH)
    (.query (qr)) 20 (page [ePhoto, eAlbum, eAlbum2] 3),
  view R9 "Differential clipping#2" (qs (qworld [gStart]) clipEntries) (.grantee gStart)
    (.read "rPhoto") 20 (.error .notFound),
  -- Revocation ends query access
  view R10 "Machine-checked revocation" (chainState [("G2", 50)]) (.grantee G2) (.query (qr)) 60 (page [] 0),
  view R10 "Differential revocation" (chainState [("G1", 200)]) (.grantee G2) (.query (qr)) 100
    (page [ePhoto, eAlbum] 2),
  view R10 "Differential revocation#2" (chainState [("G1", 100)]) (.grantee G2) (.read "rAlbum") 150
    (.error .notFound),
  view R10 "Parent revoked" (chainState [("G1", 100)]) (.grantee G2) (.query (qr)) 100 (page [] 0),
  view R10 "Parent revoked#2" (chainState [("G1", 100)]) (.grantee G2) (.query (qr)) 99
    (page [ePhoto, eAlbum] 2),
  -- Subscriptions deliver exactly the visible admissions
  sub R11 "Machine-checked subscription" (qs (qworld [gb]) []) gb 800 (.attrEq "tag" "x")
    [.admit eOld, .admit eDiary810, .admit eTagged, .admit eUntagged, .admit eTagged] [.deliver "rTagged"],
  sub R11 "Differential subscription" (qs (qworld [gb, gc]) []) gb 800 .any
    [.revoke "gc" 805, .admit e850, .revoke "gb" 900, .admit e901] [.deliver "r850", .ended "grant-revoked"],
  sub R11 "Revocation closes the stream" (qs (qworld [gb]) []) gb 800 .any
    [.admit e850, .revoke "gb" 900, .admit e901] [.deliver "r850", .ended "grant-revoked"],
  sub R11 "Remote subscribers" (qs (qworld [gb]) []) gb 800 (.pathUnder ["album"])
    [.admit eOld, .admit e850, .admit e901] [.deliver "r850", .deliver "r901"],
  -- Invalid requests are rejected before evaluation
  view R12 "Machine-checked request validation" s1 bobP (.query (qr (asAt := some 30))) 20
    (.error (.invalidQuery "asAt")),
  view R12 "Differential request validation" s1 bobP (.query (qr (asAt := some 30) (limit := 0))) 20
    (.error (.invalidQuery "limit")),
  view R12 "Limit out of range" s1 bobP (.query (qr (limit := 0))) 20 (.error (.invalidQuery "limit")),
  view R12 "Limit out of range#2" s1 .owner (.query (qr (limit := 1001))) 20 (.error (.invalidQuery "limit"))
]

def find (id : String) : Option Scenario := scenarios.find? (·.id == id)

/-- The scenario's case gives the result the spec requires. -/
def check (id : String) : Bool :=
  match find id with
  | some sc => sc.case.run == sc.want
  | none => false

end Oracle.QueryScenarios
