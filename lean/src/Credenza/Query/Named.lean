/-
Named queries: the SPARQL-subset template parser (design D1) and the evaluator with the cost
model of design D5 of `m3-named-queries`. Verified module: `Init` and verified modules only,
total, no clock. Budgets are counted by the model, never by wall-clock time.

Cost model (D5). Evaluation joins the pattern triples left to right, starting from the single
empty binding. Joining one pattern over `n` bindings and a dataset of `m` triples examines
`n * m` triples: that is `n * m` steps, charged before the join runs. After the join the size of
the new binding set is checked against `maxBindings`; `bindings` is therefore the size of the
largest intermediate set. A violation stops evaluation at once, so the reported limit is the
first one reached, in the order: steps, then bindings (per pattern), then rows (at the end).
-/
import Credenza.Query.Types

namespace Credenza.Query
open Credenza.Authz

/-- A binding: variable names with the values they are bound to, in order of first binding. -/
abbrev Binding := List (String × String)

/-- A triple of the dataset. -/
abbrev Triple := String × String × String

/-- Why a template does not parse. -/
structure ParseError where
  msg : String
  deriving DecidableEq, Repr

/-! ## Tokens -/

inductive Tok
  | kw (s : String)
  | var (x : String)
  | param (x : String)
  | iri (v : String)
  | lit (v : String)
  | num (v : String)
  | sym (c : Char)
  deriving DecidableEq, Repr

private def isNameChar (c : Char) : Bool := c.isAlphanum || c == '_'

/-- Split `cs` at the first occurrence of `stop`; fails when `stop` never occurs. -/
private def untilChar (stop : Char) (cs : List Char) : Option (String × List Char) :=
  match cs.span (· != stop) with
  | (a, _ :: rest) => some (String.ofList a, rest)
  | (_, []) => none

private def keywords : List String := ["SELECT", "WHERE", "FILTER", "ORDER", "BY", "LIMIT"]

/-- The tokens of a template. `fuel` is the number of characters left, so every call consumes
at least one character. -/
def tokenize : Nat → List Char → Except ParseError (List Tok)
  | _, [] => .ok []
  | 0, _ => .error ⟨"token budget"⟩
  | n + 1, c :: cs =>
    if c.isWhitespace then tokenize n cs
    else if c == '{' || c == '}' || c == '.' || c == '(' || c == ')' || c == '=' then
      (tokenize n cs).map (Tok.sym c :: ·)
    else if c == '?' || c == '$' then
      match cs.span isNameChar with
      | ([], _) => .error ⟨"empty variable name"⟩
      | (a, rest) =>
        (tokenize n rest).map ((if c == '?' then Tok.var (String.ofList a)
                                 else Tok.param (String.ofList a)) :: ·)
    else if c == '<' then
      match untilChar '>' cs with
      | some (v, rest) => (tokenize n rest).map (Tok.iri v :: ·)
      | none => .error ⟨"unterminated IRI"⟩
    else if c == '"' then
      match untilChar '"' cs with
      | some (v, rest) => (tokenize n rest).map (Tok.lit v :: ·)
      | none => .error ⟨"unterminated literal"⟩
    else if c.isDigit then
      match cs.span Char.isDigit with
      | (a, rest) => (tokenize n rest).map (Tok.num (String.ofList (c :: a)) :: ·)
    else if c.isAlpha then
      match cs.span isNameChar with
      | (a, rest) =>
        let w := (String.ofList (c :: a)).toUpper
        if keywords.contains w then (tokenize n rest).map (Tok.kw w :: ·)
        else .error ⟨"unknown keyword " ++ w⟩
    else .error ⟨"unexpected character"⟩

/-! ## Parser -/

private def termOf : Tok → Except ParseError Term
  | .var x => .ok (.var x)
  | .param x => .ok (.param x)
  | .iri v => .ok (.iri v)
  | .lit v => .ok (.lit v)
  | .num v => .ok (.lit v)
  | _ => .error ⟨"expected a term"⟩

/-- The body of the `WHERE { ... }` block: triples and equality filters, up to `}`. -/
private def parseBody :
    Nat → List Tok → Except ParseError
      (List (Term × Term × Term) × List (Term × Term) × List Tok)
  | 0, _ => .error ⟨"body budget"⟩
  | n + 1, ts =>
    match ts with
    | .sym '}' :: rest => .ok ([], [], rest)
    | .kw "FILTER" :: .sym '(' :: a :: .sym '=' :: b :: .sym ')' :: rest => do
      let ta ← termOf a
      let tb ← termOf b
      let (ps, fs, r) ← parseBody n (match rest with | .sym '.' :: r => r | r => r)
      .ok (ps, (ta, tb) :: fs, r)
    | s :: p :: o :: rest => do
      let ts' ← termOf s
      let tp ← termOf p
      let to ← termOf o
      let (ps, fs, r) ← parseBody n (match rest with | .sym '.' :: r => r | r => r)
      .ok ((ts', tp, to) :: ps, fs, r)
    | _ => .error ⟨"malformed pattern"⟩

private def takeVars : List Tok → List String × List Tok
  | .var x :: rest => let (xs, r) := takeVars rest; (x :: xs, r)
  | ts => ([], ts)

/-- `SELECT ?x ... WHERE`: the projection. -/
private def parseHead : List Tok → Except ParseError (List String × List Tok)
  | .kw "SELECT" :: rest =>
    match takeVars rest with
    | ([], _) => .error ⟨"empty projection"⟩
    | (xs, .kw "WHERE" :: .sym '{' :: r) => .ok (xs, r)
    | _ => .error ⟨"expected WHERE {"⟩
  | _ => .error ⟨"expected SELECT"⟩

/-- `ORDER BY ?x ...` and `LIMIT n`, both optional, in that order. -/
private def parseTail : List Tok → Except ParseError (List String × Option Nat)
  | [] => .ok ([], none)
  | .kw "LIMIT" :: .num n :: [] => .ok ([], n.toNat?)
  | .kw "ORDER" :: .kw "BY" :: rest =>
    match takeVars rest with
    | ([], _) => .error ⟨"empty ORDER BY"⟩
    | (xs, []) => .ok (xs, none)
    | (xs, [.kw "LIMIT", .num n]) => .ok (xs, n.toNat?)
    | _ => .error ⟨"malformed ORDER BY or LIMIT"⟩
  | _ => .error ⟨"trailing input"⟩

private def termsOfPattern : List (Term × Term × Term) → List Term
  | [] => []
  | (s, p, o) :: r => s :: p :: o :: termsOfPattern r

private def addNew (xs : List String) (x : String) : List String :=
  if xs.contains x then xs else xs ++ [x]

/-- The `$parameters` of a template, in order of first use. -/
def paramsOf (pat : List (Term × Term × Term)) (fs : List (Term × Term)) : List String :=
  ((termsOfPattern pat ++ fs.flatMap (fun (a, b) => [a, b])).foldl
    (fun acc t => match t with | .param x => addNew acc x | _ => acc) [])

set_option linter.unusedVariables false in
/-- Parse a template (design D1). The hash, protocol and budget come from the declaration, not
from the text. Rejects anything outside the subset, a projected or ordered variable that the
pattern never binds, and an `ORDER BY` variable that is not projected. An absent `LIMIT` is
`rows + 1`, the least limit that still lets an oversized result show as `BudgetExceeded rows`
(design D3: an overflow is an error, never a silent cut). -/
def parse (hash protocol : Hash) (budget : (rows : Nat) × (steps : Nat) × Nat) (text : String) :
    Except ParseError NamedQuery := do
  let ts ← tokenize (text.toList.length + 1) text.toList
  let (proj, afterHead) ← parseHead ts
  let (pat, fs, tail) ← parseBody (afterHead.length + 1) afterHead
  let (ord, lim) ← parseTail tail
  if pat.isEmpty then .error ⟨"empty pattern"⟩ else
  let bound := termsOfPattern pat
  if !(proj.all (fun x => bound.contains (.var x))) then .error ⟨"unbound projected variable"⟩
  else if !(ord.all (fun x => proj.contains x)) then .error ⟨"ORDER BY variable not projected"⟩
  else if !(fs.all (fun (a, b) =>
      (match a with | .var x => bound.contains (.var x) | _ => true) &&
      (match b with | .var x => bound.contains (.var x) | _ => true))) then
    .error ⟨"unbound FILTER variable"⟩
  else
    .ok { hash, protocol, params := paramsOf pat fs, pattern := pat, filters := fs,
          project := proj, orderBy := ord, limit := lim.getD (budget.1 + 1), budget }

/-! ## Evaluation -/

/-- Extend binding `b` so that term `t` denotes value `v`; `none` when it cannot. -/
def unify (args : List (String × String)) (b : Binding) (t : Term) (v : String) :
    Option Binding :=
  match t with
  | .var x => match b.lookup x with
    | some w => if w == v then some b else none
    | none => some (b ++ [(x, v)])
  | .param x => match args.lookup x with
    | some w => if w == v then some b else none
    | none => none
  | .iri c => if c == v then some b else none
  | .lit c => if c == v then some b else none

/-- Match one pattern triple against one dataset triple under `b`. -/
def matchTriple (args : List (String × String)) (b : Binding) :
    Term × Term × Term → Triple → Option Binding
  | (s, p, o), (ts, tp, to) =>
    (unify args b s ts).bind fun b1 => (unify args b1 p tp).bind fun b2 => unify args b2 o to

/-- Join one pattern: every binding extended by every matching triple, bindings in order, and
triples in dataset order within a binding. -/
def joinPattern (ds : List Triple) (args : List (String × String)) (pat : Term × Term × Term)
    (bs : List Binding) : List Binding :=
  bs.flatMap fun b => ds.filterMap (matchTriple args b pat)

/-- Join the patterns left to right with the step and binding limits of design D5. Returns the
steps charged and the bindings, or the limit reached first. -/
def joinAll (ds : List Triple) (args : List (String × String)) (maxSteps maxBindings : Nat) :
    List (Term × Term × Term) → Nat → List Binding → Nat × Except Limit (List Binding)
  | [], n, bs => (n, .ok bs)
  | pat :: rest, n, bs =>
    let n' := n + bs.length * ds.length
    if maxSteps < n' then (n', .error .steps)
    else
      let bs' := joinPattern ds args pat bs
      if maxBindings < bs'.length then (n', .error .bindings)
      else joinAll ds args maxSteps maxBindings rest n' bs'

/-- The value a term denotes under binding `b`, if it denotes one. -/
def valueOf (args : List (String × String)) (b : Binding) : Term → Option String
  | .var x => b.lookup x
  | .param x => args.lookup x
  | .iri v => some v
  | .lit v => some v

/-- Equality filters: both sides denote a value and the values are equal. -/
def passes (args : List (String × String)) (fs : List (Term × Term)) (b : Binding) : Bool :=
  fs.all fun (a, c) =>
    match valueOf args b a, valueOf args b c with
    | some x, some y => x == y
    | _, _ => false

/-- The row of a binding: the projected variables, in projection order. -/
def projectRow (proj : List String) (b : Binding) : Binding :=
  proj.filterMap fun x => (b.lookup x).map (x, ·)

/-- Lexicographic order on the `ORDER BY` values of two rows (bytewise string order). -/
def rowLe (ord : List String) (a b : Binding) : Bool :=
  let ka := ord.map fun x => (a.lookup x).getD ""
  let kb := ord.map fun x => (b.lookup x).getD ""
  let rec go : List String → List String → Bool
    | [], _ => true
    | _ :: _, [] => false
    | x :: xs, y :: ys => if x == y then go xs ys else decide (x < y)
  go ka kb

/-- Run a named query: the steps charged and the result. Filters, projection and ordering cost
no steps. The `LIMIT` is applied, then the result is checked against the rows budget. -/
def run (ds : List Triple) (q : NamedQuery) (args : List (String × String)) :
    Nat × Except Limit (List Binding) :=
  match joinAll ds args q.budget.2.1 q.budget.2.2 q.pattern 0 [[]] with
  | (n, .error l) => (n, .error l)
  | (n, .ok bs) =>
    let rows := ((bs.filter (passes args q.filters)).map (projectRow q.project)).mergeSort
      (rowLe q.orderBy)
    let rows := rows.take q.limit
    if q.budget.1 < rows.length then (n, .error .rows) else (n, .ok rows)

/-- Named-query evaluation over a dataset (design D5). Total: it takes no clock. -/
def evalNamed (ds : List Triple) (q : NamedQuery) (args : List (String × String)) :
    Except Limit (List Binding) :=
  (run ds q args).2

/-- The steps the evaluation charged, whether it succeeded or stopped on a limit. -/
def stepsUsed (ds : List Triple) (q : NamedQuery) (args : List (String × String)) : Nat :=
  (run ds q args).1

end Credenza.Query
