/-
`cz-oracle`: read oracle cases (JSON lines) on standard input and write one result line per case,
computed by the verified definitions of `Credenza.Authz`, `Credenza.Crypto`, `Credenza.Query` and
`Credenza.Relationship`, `Credenza.Mailbox` and `Credenza.Sync` (differential-oracle "Lean runner").

`cz-oracle --emit-corpus [capability]` writes the recorded scenario cases instead (those of one
capability when it is given). The record-queries, relationships and mailbox cases are written only
for `--emit-corpus record-queries`, `--emit-corpus relationships`, `--emit-corpus mailbox` and
`--emit-corpus sync`, each
with its expected result under `expect`.

`cz-oracle --check <dir>` runs every case of `<dir>/*.jsonl` and compares its result with the
case's `expect`; every case must name a kind registered in `oracle/kinds.toml`.

`cz-oracle --self-test` checks the registry against the kinds the runner implements, the JSON
round trip of every recorded scenario, and the expected result of every record-queries and
relationships scenario.
Run both from `lean/`.
-/
import Oracle.Json
import Oracle.Scenarios
import Oracle.QueryScenarios
import Oracle.NamedScenarios
import Oracle.RelationshipScenarios
import Oracle.MailboxScenarios
import Oracle.SyncScenarios

open Lean (Json toJson)
open Oracle

/-- The result line for one input line. A line that does not decode gives an error result and the
run continues. -/
def answer (line : String) : Json :=
  match Json.parse line with
  | .error e => Json.mkObj [("id", Json.null), ("error", toJson s!"invalid JSON: {e}")]
  | .ok j =>
    let id := j.getObjValD "id"
    match Case.fromJson? j with
    | .error e => Json.mkObj [("id", id), ("error", toJson e)]
    | .ok c => Json.mkObj [("id", id), ("result", resultJson c.run)]

partial def loop (stdin : IO.FS.Stream) (stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then return
  let l := line.trimAscii.toString
  unless l.isEmpty do
    stdout.putStrLn (answer l).compress
  loop stdin stdout

/-! ## The kind registry -/

def kindsPath : System.FilePath := "oracle/kinds.toml"

/-- The kinds the runner implements. -/
def implementedKinds : List String :=
  ["decide", "route", "visible", "accept", "query-view", "query-noninterference", "query-named", "query-subscribe",
   "relationship-step", "relationship-trace", "relationship-admission", "mailbox-trace",
   "sync-export", "sync-import", "sync-trace"]

/-- `[kinds.<name>]` tables of the registry with the number of their buckets (a line-level reading:
the registry's `buckets` arrays hold one quoted string per line). -/
def readKinds (text : String) : List (String × Nat) := Id.run do
  let mut out : List (String × Nat) := []
  let mut cur : Option String := none
  let mut inBuckets := false
  let mut n := 0
  for raw in text.splitOn "\n" do
    let l := raw.trimAscii.toString
    if l.startsWith "[kinds." && l.endsWith "]" then
      if let some k := cur then out := out ++ [(k, n)]
      cur := some ((l.drop "[kinds.".length).dropEnd 1).toString
      n := 0
      inBuckets := false
    else if l.startsWith "buckets" then
      inBuckets := true
    else if inBuckets then
      if l.startsWith "]" then inBuckets := false
      else if l.startsWith "\"" then n := n + 1
  if let some k := cur then out := out ++ [(k, n)]
  return out

/-! ## `--check` -/

/-- One case line against its `expect`: `none` when it passes, else the reason. -/
def checkLine (kinds : List String) (line : String) : String × Option String :=
  match Json.parse line with
  | .error e => ("?", some s!"invalid JSON: {e}")
  | .ok j =>
    let id := (j.getObjValAs? String "id").toOption.getD "?"
    match Case.fromJson? j with
    | .error e => (id, some e)
    | .ok c =>
      if !kinds.contains c.kind then (id, some s!"kind '{c.kind}' is not registered in {kindsPath}")
      else match j.getObjVal? "expect" with
        | .error _ => (id, some "no expected result (`expect`)")
        | .ok want =>
          let got := resultJson c.run
          if got.compress == want.compress then (id, none)
          else (id, some s!"expected {want.compress}, got {got.compress}")

def checkDir (dir : System.FilePath) : IO UInt32 := do
  let kinds := (readKinds (← IO.FS.readFile kindsPath)).map (·.1)
  let files := ((← dir.readDir).map (·.path)).filter (·.extension == some "jsonl") |>.qsort
    (·.toString < ·.toString)
  let mut total := 0
  let mut failed := 0
  for f in files do
    for line in (← IO.FS.readFile f).splitOn "\n" do
      let l := line.trimAscii.toString
      if l.isEmpty then continue
      total := total + 1
      let (id, r) := checkLine kinds l
      if let some why := r then
        failed := failed + 1
        IO.println s!"FAIL {f.fileName.getD ""}: {id}: {why}"
  IO.println s!"cz-oracle check: {total - failed}/{total} cases pass ({files.size} file(s) in {dir})"
  return if failed == 0 && total > 0 then 0 else 1

/-! ## `--self-test` -/

def roundTrips (sc : Scenarios.Scenario) : Bool :=
  match Json.parse (caseJson sc.id sc.case).compress with
  | .error _ => false
  | .ok j => match Case.fromJson? j with
    | .ok c => c == sc.case
    | .error _ => false

def selfTest : IO UInt32 := do
  let mut problems : Array String := #[]
  let kinds := readKinds (← IO.FS.readFile kindsPath)
  for k in implementedKinds do
    match kinds.find? (·.1 == k) with
    | none => problems := problems.push s!"kind '{k}' is implemented but not registered"
    | some (_, 0) => problems := problems.push s!"kind '{k}' has no coverage bucket"
    | some _ => pure ()
  for (k, _) in kinds do
    unless implementedKinds.contains k do
      problems := problems.push s!"kind '{k}' is registered but not implemented"
  let expected := QueryScenarios.scenarios ++ NamedScenarios.scenarios ++
    RelationshipScenarios.scenarios ++
    MailboxScenarios.scenarios ++ SyncScenarios.scenarios
  let all := Scenarios.corpus ++ expected
  for sc in all do
    unless roundTrips sc do problems := problems.push s!"{sc.id}: does not round-trip through JSON"
    unless implementedKinds.contains sc.case.kind do
      problems := problems.push s!"{sc.id}: kind '{sc.case.kind}' not implemented"
  for sc in expected do
    unless sc.case.run == sc.want do problems := problems.push s!"{sc.id}: model result differs from the expected one"
  for k in ["query-view", "query-noninterference", "query-subscribe"] do
    unless QueryScenarios.scenarios.any (·.case.kind == k) do
      problems := problems.push s!"kind '{k}' has no record-queries scenario"
  unless NamedScenarios.scenarios.any (·.case.kind == "query-named") do
    problems := problems.push "kind 'query-named' has no named-query scenario"
  for k in ["relationship-step", "relationship-trace", "relationship-admission"] do
    unless RelationshipScenarios.scenarios.any (·.case.kind == k) do
      problems := problems.push s!"kind '{k}' has no relationships scenario"
  unless MailboxScenarios.scenarios.any (·.case.kind == "mailbox-trace") do
    problems := problems.push "kind 'mailbox-trace' has no mailbox scenario"
  for k in ["sync-export", "sync-import", "sync-trace"] do
    unless SyncScenarios.scenarios.any (·.case.kind == k) do
      problems := problems.push s!"kind '{k}' has no sync scenario"
  unless SyncScenarios.scenarios.length == 40 do
    problems := problems.push s!"sync corpus has {SyncScenarios.scenarios.length} cases, not 40"
  unless (SyncScenarios.scenarios.map (·.id)).eraseDups.length == SyncScenarios.scenarios.length do
    problems := problems.push "sync corpus has a duplicate case id"
  for (name, ok) in SyncScenarios.checks do
    unless ok do problems := problems.push s!"sync check failed: {name}"
  for p in problems do IO.println s!"FAIL {p}"
  if problems.isEmpty then
    IO.println s!"cz-oracle self-test: ok ({kinds.length} kinds, {all.length} scenarios)"
    return 0
  else
    IO.println s!"cz-oracle self-test: {problems.size} problem(s)"
    return 1

/-- Hand-written scenarios with their expected result under `expect`. -/
def emitExpected (stdout : IO.FS.Stream) (scs : List Scenarios.Scenario) : IO UInt32 := do
  for sc in scs do
    let line := Json.mkObj (("id", toJson sc.id) :: caseFields sc.case ++ [("expect", resultJson sc.want)])
    stdout.putStrLn line.compress
  return 0

-- @tg: implements:: [[openspec:differential-oracle#Lean runner]]
def main (args : List String) : IO UInt32 := do
  let stdout ← IO.getStdout
  match args with
  | ["--emit-corpus", "record-queries"] => emitExpected stdout QueryScenarios.scenarios
  | ["--emit-corpus", "named-queries"] => emitExpected stdout NamedScenarios.scenarios
  | ["--emit-corpus", "relationships"] => emitExpected stdout RelationshipScenarios.scenarios
  | ["--emit-corpus", "mailbox"] => emitExpected stdout MailboxScenarios.scenarios
  | ["--emit-corpus", "sync"] => emitExpected stdout SyncScenarios.scenarios
  | "--emit-corpus" :: cap =>
    for sc in Scenarios.corpus do
      if cap.all (fun c => sc.id.startsWith (c ++ "/")) then
        stdout.putStrLn (caseJson sc.id sc.case).compress
    return 0
  | ["--check", dir] => checkDir dir
  | ["--self-test"] => selfTest
  | [] =>
    loop (← IO.getStdin) stdout
    stdout.flush
    return 0
  | _ =>
    IO.eprintln "usage: cz-oracle [--emit-corpus [capability] | --check <dir> | --self-test] < cases.jsonl > results.jsonl"
    return 2
