/-
`cz-oracle`: read oracle cases (JSON lines) on standard input and write one result line per case,
computed by the verified definitions of `Credenza.Authz` (differential-oracle "Lean runner").

`cz-oracle --emit-corpus [capability]` writes the recorded scenario cases instead (those of one
capability when it is given).
-/
import Oracle.Json
import Oracle.Scenarios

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

-- @tg: implements:: [[openspec:differential-oracle#Lean runner]]
def main (args : List String) : IO UInt32 := do
  let stdout ← IO.getStdout
  match args with
  | "--emit-corpus" :: cap =>
    for sc in Scenarios.corpus do
      if cap.all (fun c => sc.id.startsWith (c ++ "/")) then
        stdout.putStrLn (caseJson sc.id sc.case).compress
    return 0
  | [] =>
    loop (← IO.getStdin) stdout
    stdout.flush
    return 0
  | _ =>
    IO.eprintln "usage: cz-oracle [--emit-corpus [capability]] < cases.jsonl > results.jsonl"
    return 2
