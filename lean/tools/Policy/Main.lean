/-
`policy-check`: runs every proof-policy rule on the built libraries, or (`--self-test`) on the
seeded fixtures. Exit status 1 on any violation. Run from `lean/`.

  policy-check                             all rules; theorem index strict for openspec/specs,
                                           report-only for active changes
  policy-check --change <name> --strict    also strict on that change's specs (pre-archive run)
  policy-check --self-test [rule-id ...]   each seeded fixture is rejected by exactly its rule
                                           (all cases, or those exercising the given rules)
-/
import Policy.Rules

open Lean Policy

/-- Non-empty, non-comment lines of a list file, as names. -/
def readList (p : System.FilePath) : IO (Array Name) := do
  if !(← p.pathExists) then return #[]
  let lines := (← IO.FS.readFile p).splitOn "\n" |>.map (·.trimAscii.toString)
  return (lines.filter fun l => !l.isEmpty && !l.startsWith "#").toArray.map (·.toName)

/-- The Lean source files of a directory tree, with their module names. -/
partial def leanFiles (dir : System.FilePath) (pre : Name) : IO (Array (Name × System.FilePath)) := do
  if !(← dir.isDir) then return #[]
  let mut out := #[]
  for e in ← dir.readDir do
    if ← e.path.isDir then
      out := out ++ (← leanFiles e.path (pre.str e.fileName))
    else if e.path.extension == some "lean" then
      out := out.push (pre.str (e.fileName.dropEnd 5).toString, e.path)
  return out

def importEnv (mods : Array Name) : IO Environment := do
  importModules (mods.map fun m => { module := m }) {} (loadExts := false)

def report (vs : Array Violation) : IO Unit :=
  for v in vs do IO.println (toString v)

def repoConfig : IO Config := do
  return {
    libRoots := #[`Credenza, `CredenzaProofs]
    proofRoots := #[`CredenzaProofs]
    verified := ← readList "policy/verified-modules.txt"
    -- The oracle executable is the runtime: its import closure is checked.
    runtimeRoots := #[`Oracle.Main]
    runtimeAllowed := #[`Init, `Std, `Credenza, `Oracle]
    toolchainImports := ← readList "policy/toolchain-imports.txt" }

def checkRepo (change : Option String) (strictChange : Bool) : IO UInt32 := do
  let cfg ← repoConfig
  let env ← importEnv #[`Credenza, `CredenzaProofs, `Oracle.Main]
  let files := (← leanFiles "src" .anonymous) ++ (← leanFiles "CredenzaProofs" `CredenzaProofs)
    ++ #[(`CredenzaProofs, ("CredenzaProofs.lean" : System.FilePath))]
  let mut vs := envRules env cfg ++ runtimeImports env cfg
  vs := vs ++ (← sourceRules files)
  -- Specs live at the repository root, one level above `lean/`.
  let reqs ← loadRequirements ".."
  let index ← loadIndex "policy/theorem-index.toml"
  let strict (src : String) := src == "project" || (strictChange && change == some src)
  let (iv, pending) := indexRule env cfg reqs index strict
  vs := vs ++ iv
  report vs
  for p in pending do IO.println s!"pending: {p}"
  let proven := reqs.filter (·.proven)
  IO.println s!"policy-check: {vs.size} violation(s); {index.size} indexed requirements; {proven.size} proven requirement(s); {pending.size} pending"
  return if vs.isEmpty then 0 else 1

/-! ## Self-test -/

structure Case where
  name : String
  modules : Array Name := #[]
  cfg : Config → Config := id
  /-- Extra violations of the case (source and index rules). -/
  extra : Environment → Config → IO (Array Violation) := fun _ _ => pure #[]
  expect : Array String
  /-- Rules the case exercises when it expects acceptance (for `--self-test <rule>` filtering). -/
  about : Array String := #[]

def fixtureConfig : Config := {
  libRoots := #[`Fixture], proofRoots := #[`Fixture], verified := #[], runtimeRoots := #[],
  runtimeAllowed := #[`Init, `Std, `Fixture], toolchainImports := #[] }

def fixtureFile (m : Name) : System.FilePath :=
  ("tools/Policy/Fixtures" : System.FilePath) / (System.mkFilePath (m.components.map toString)).toString
    |>.addExtension "lean"

def sourcesOf (m : Name) (_ : Environment) (_ : Config) : IO (Array Violation) :=
  sourceRules #[(m, fixtureFile m)]

/-- An index case over the fixture spec tree; `Fixture.Clean` is the verified model there. -/
def indexCase (indexFile : String) (strictChange : Bool := false) :
    Environment → Config → IO (Array Violation) := fun env cfg => do
  let root : System.FilePath := "tools/Policy/Fixtures/index"
  let reqs ← loadRequirements root
  let index ← loadIndex (root / indexFile)
  let (vs, pending) := indexRule env { cfg with verified := #[`Fixture.Clean] } reqs index
    (fun s => s == "project" || (strictChange && s == "pending-change"))
  for p in pending do IO.println s!"       pending: {p}"
  return vs

def verifiedOnly (m : Name) (c : Config) : Config := { c with verified := #[m] }

-- @tg: implements:: [[openspec:proof-policy#Gates are self-tested]]
def cases : Array Case := #[
  -- @tg: verifies:: [[openspec:proof-policy#No unfinished proofs or user axioms#Sorry through a helper]]
  { name := "sorry through a helper", modules := #[`Fixture.SorryHelper], expect := #["no-sorry"] },
  { name := "project axiom", modules := #[`Fixture.ProjectAxiom], expect := #["no-user-axiom"] },
  -- @tg: verifies:: [[openspec:proof-policy#Axiom set of every theorem#Unexpected reduction axiom]]
  { name := "Lean.ofReduceBool", modules := #[`Fixture.OfReduceBool], expect := #["axiom-set"] },
  -- @tg: verifies:: [[openspec:proof-policy#Axiom set of every theorem#Trusted compiler axiom]]
  { name := "Lean.trustCompiler", modules := #[`Fixture.TrustCompiler], expect := #["axiom-set"] },
  { name := "standard axioms accepted", modules := #[`Fixture.Clean],
    cfg := verifiedOnly `Fixture.Clean, expect := #[], about := #["axiom-set", "verified-total"] },
  -- @tg: verifies:: [[openspec:proof-policy#Verified modules are designated and total#Partial resolver]]
  { name := "partial def in a verified module", modules := #[`Fixture.PartialDef],
    cfg := verifiedOnly `Fixture.PartialDef, expect := #["verified-total"] },
  { name := "unsafe def in a verified module", modules := #[`Fixture.UnsafeDef],
    cfg := verifiedOnly `Fixture.UnsafeDef, expect := #["verified-total"] },
  { name := "opaque in a verified module", modules := #[`Fixture.OpaqueDef],
    cfg := verifiedOnly `Fixture.OpaqueDef, expect := #["verified-total"] },
  { name := "shell code may be partial", modules := #[`Fixture.PartialDef], expect := #[],
    about := #["verified-total"] },
  { name := "verified module imports Lean", modules := #[`Fixture.BadImport],
    cfg := verifiedOnly `Fixture.BadImport, expect := #["verified-imports"] },
  -- @tg: verifies:: [[openspec:proof-policy#Verified modules are designated and total#Oracle shell may use Lean.Data.Json]]
  { name := "oracle shell may import Lean.Data.Json", modules := #[`Fixture.OracleJsonImport],
    cfg := verifiedOnly `Fixture.Clean, expect := #[], about := #["verified-imports"] },
  -- @tg: verifies:: [[openspec:proof-policy#Overrides need an equality theorem#Override without csimp]]
  { name := "implemented_by without csimp", modules := #[`Fixture.ImplementedByNoCsimp],
    cfg := verifiedOnly `Fixture.ImplementedByNoCsimp, expect := #["override-csimp"] },
  { name := "implemented_by with csimp accepted", modules := #[`Fixture.CsimpOk],
    cfg := verifiedOnly `Fixture.CsimpOk, expect := #[], about := #["override-csimp"] },
  { name := "Mathlib reached from the runtime", modules := #[`Fixture.MathlibImport],
    cfg := fun c => { c with runtimeRoots := #[`Fixture.MathlibImport] },
    expect := #["runtime-imports"] },
  { name := "listed toolchain module accepted in the runtime", modules := #[`Fixture.OracleJsonImport],
    cfg := fun c => { c with runtimeRoots := #[`Fixture.OracleJsonImport],
                             toolchainImports := #[`Lean.Data.Json.Basic] },
    expect := #[], about := #["runtime-imports"] },
  -- @tg: verifies:: [[openspec:proof-policy#No native evaluation in proofs#native_decide in a proof]]
  { name := "native_decide", modules := #[`Fixture.NativeDecide],
    extra := sourcesOf `Fixture.NativeDecide, expect := #["no-native-decide"] },
  { name := "decide +native", modules := #[`Fixture.DecideNative],
    extra := sourcesOf `Fixture.DecideNative, expect := #["no-native-decide"] },
  { name := "bv_decide", modules := #[`Fixture.BvDecide],
    extra := sourcesOf `Fixture.BvDecide, expect := #["no-native-decide"] },
  { name := "index names a missing theorem", modules := #[`Fixture.Clean],
    extra := indexCase "index-missing-theorem.toml", expect := #["theorem-index"] },
  -- @tg: verifies:: [[openspec:proof-policy#Theorem index for proven requirements#Unindexed proven requirement]]
  { name := "unindexed proven requirement", modules := #[`Fixture.Clean],
    extra := indexCase "index-unindexed.toml", expect := #["theorem-index"] },
  { name := "index names a requirement that is not proven", modules := #[`Fixture.Clean],
    extra := indexCase "index-not-proven.toml", expect := #["theorem-index"] },
  -- @tg: verifies:: [[openspec:proof-policy#Theorem index for proven requirements#Pending change]]
  { name := "complete index accepted, pending change reported", modules := #[`Fixture.Clean],
    extra := indexCase "index-ok.toml", expect := #[], about := #["theorem-index"] },
  { name := "pending change fails its pre-archive run", modules := #[`Fixture.Clean],
    extra := indexCase "index-ok.toml" (strictChange := true), expect := #["theorem-index"] },
  -- @tg: verifies:: [[openspec:proof-policy#Theorem index for proven requirements#Theorem unrelated to the model]]
  { name := "indexed theorem unrelated to the model", modules := #[`Fixture.Clean, `Fixture.TrueTheorem],
    extra := indexCase "index-true-theorem.toml", expect := #["index-mentions-model"] }
]

-- @tg: verifies:: [[openspec:proof-policy#Gates are self-tested#Seeded violation missed]]
def selfTest (only : Array String) : IO UInt32 := do
  let selected := if only.isEmpty then cases
    else cases.filter fun c => (c.expect ++ c.about).any only.contains
  let mut failures := 0
  for c in selected do
    let cfg := c.cfg fixtureConfig
    let env ← importEnv c.modules
    let vs := envRules env cfg ++ runtimeImports env cfg ++ (← c.extra env cfg)
    let got := (vs.map (·.rule)).toList.eraseDups.toArray.qsort (· < ·)
    let want := c.expect.qsort (· < ·)
    if got == want then
      let verdict := if want.isEmpty then "accepted" else s!"rejected by {", ".intercalate want.toList}"
      IO.println s!"ok   {c.name}: {verdict}"
      for v in vs do IO.println s!"       {v}"
    else
      failures := failures + 1
      for r in want do
        unless got.contains r do IO.println s!"seeded violation missed: {r} ({c.name})"
      IO.println s!"FAIL {c.name}: expected {want.toList}, got {got.toList}"
      report vs
  let rules := if only.isEmpty then allRules else only
  let covered := rules.filter fun r => cases.any (·.expect.contains r)
  for r in rules do
    unless covered.contains r do IO.println s!"seeded violation missed: {r} (no fixture)"
  IO.println s!"policy self-test: {selected.size - failures}/{selected.size} cases as expected; {rules.size} rules, {covered.size} covered, {rules.size - covered.size + failures} missed"
  return if failures == 0 && covered.size == rules.size then 0 else 1

def main (args : List String) : IO UInt32 := do
  initSearchPath (← findSysroot)
  match args with
  | "--self-test" :: rules => selfTest rules.toArray
  | [] => checkRepo none false
  | ["--change", c] => checkRepo (some c) false
  | ["--change", c, "--strict"] | ["--strict", "--change", c] => checkRepo (some c) true
  | _ =>
    IO.eprintln "usage: policy-check [--change <name> [--strict]] | --self-test [rule-id ...]"
    return 2
