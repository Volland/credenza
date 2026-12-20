/-
The proof-policy rules, ported from ../lean-tiramemsu/tools/Policy (see README.md for the source
commit). Environment facts (axioms, unsafe/opaque constants, overrides, imports, theorem types)
are read from the built environments; only source-level facts (`native_decide`, `bv_decide`) use
text scans. Tooling only: never linked into the model or the oracle.

Differences from the source: no `bv_decide` allowlist (Credenza forbids `bv_decide` outright, so
it is reported by `no-native-decide`), no stray-C rule (Credenza's Lean side has no C), and the
new rule `index-mentions-model`.
-/
import Lean
import Policy.Index

namespace Policy

open Lean

/-- A rule violation: the rule identifier, what violates it and why. -/
structure Violation where
  rule : String
  subject : String
  detail : String := ""
  deriving Repr, Inhabited

instance : ToString Violation where
  toString v := s!"[{v.rule}] {v.subject}" ++ (if v.detail.isEmpty then "" else s!": {v.detail}")

/-- Every rule identifier the checker reports (the self-test needs a fixture for each). -/
def allRules : Array String := #[
  "no-sorry", "no-user-axiom", "axiom-set", "verified-total", "override-csimp",
  "verified-imports", "runtime-imports", "no-native-decide", "theorem-index",
  "index-mentions-model"]

/-- What the rules check, and against which lists. -/
structure Config where
  /-- Module roots of the checked libraries. -/
  libRoots : Array Name
  /-- Root of the proof library (indexed theorems must live there). -/
  proofRoots : Array Name
  /-- Prefixes of verified modules (`policy/verified-modules.txt`). -/
  verified : Array Name
  /-- Roots of the runtime import closure (the `cz-oracle` executable, once it exists). -/
  runtimeRoots : Array Name
  /-- Module roots the runtime closure may contain. -/
  runtimeAllowed : Array Name
  /-- Toolchain modules the runtime may import (`policy/toolchain-imports.txt`). -/
  toolchainImports : Array Name
  deriving Repr, Inhabited

/-- The axioms every theorem may use. -/
def standardAxioms : Array Name := #[``propext, ``Classical.choice, ``Quot.sound]

private instance : MonadEnv (StateM Environment) where
  getEnv := get
  modifyEnv := modify

/-- The axioms a constant depends on. -/
def axiomsOf (env : Environment) (c : Name) : Array Name :=
  (collectAxioms c : StateM Environment (Array Name)).run' env |>.run

def moduleOf? (env : Environment) (c : Name) : Option Name := do
  let i ← env.getModuleIdxFor? c
  env.header.moduleNames[i.toNat]?

def Config.isLib (cfg : Config) (m : Name) : Bool := cfg.libRoots.contains m.getRoot
def Config.isVerified (cfg : Config) (m : Name) : Bool := cfg.verified.any (·.isPrefixOf m)

/-- Modules of the checked libraries with their index in the environment. -/
def libModules (env : Environment) (cfg : Config) : Array (Nat × Name) := Id.run do
  let mut out := #[]
  for h : i in [0:env.header.moduleNames.size] do
    let m := env.header.moduleNames[i]
    if cfg.isLib m then out := out.push (i, m)
  return out

/-- The declaration a native-evaluation axiom was created for: `T` for an axiom named
`T._native.<tactic>.ax…`, with the tactic name. -/
def nativeAxiomOwner? (a : Name) : Option (Name × String) :=
  let cs := a.components
  let rec go : List Name → List Name → Option (Name × String)
    | pre, n :: t :: rest =>
      if n == `_native then
        some (pre.reverse.foldl (fun acc c => acc ++ c) .anonymous, t.toString)
      else go (n :: pre) (t :: rest)
    | _, _ => none
  go [] cs

/-- A native-evaluation certificate axiom (`T._native.<tactic>.ax…`), created by `bv_decide`
or `native_decide`. Not a user axiom; a theorem using one fails `axiom-set`. -/
def isNativeAxiom (a : Name) : Bool := (nativeAxiomOwner? a).isSome

/-- Axioms outside the standard set that a theorem uses. Missing proofs and user axioms are
left to their own rules. -/
def badAxioms (env : Environment) (cfg : Config) (c : Name) : Array Name :=
  (axiomsOf env c).filter fun a =>
    !standardAxioms.contains a && a != ``sorryAx &&
      (isNativeAxiom a || !((moduleOf? env a).map cfg.isLib |>.getD false))

/-- `@[csimp]` replacements declared in the checked libraries: replaced constant ↦ replacement. -/
def csimpMap (env : Environment) (cfg : Config) : Std.HashMap Name Name := Id.run do
  let mut out := {}
  for (i, _) in libModules env cfg do
    for e in Compiler.CSimp.ext.ext.getModuleEntries env i (level := .private) do
      let entry := match e with
        | .global x => x
        | .scoped _ x => x
      out := out.insert entry.fromDeclName entry.toDeclName
  return out

-- @tg: implements:: [[openspec:proof-policy#No unfinished proofs or user axioms]]
-- @tg: implements:: [[openspec:proof-policy#Axiom set of every theorem]]
-- @tg: implements:: [[openspec:proof-policy#Verified modules are designated and total]]
-- @tg: implements:: [[openspec:proof-policy#Overrides need an equality theorem]]
/-- Rules over the elaborated declarations: `no-sorry`, `no-user-axiom`, `axiom-set`,
`verified-total`, `override-csimp`, `verified-imports`. -/
def envRules (env : Environment) (cfg : Config) : Array Violation := Id.run do
  let mut out := #[]
  let csimp := csimpMap env cfg
  for (i, m) in libModules env cfg do
    let some md := env.header.moduleData[i]? | continue
    for c in md.constNames do
      let some ci := env.find? c | continue
      if ci matches .axiomInfo _ then
        unless isNativeAxiom c do
          out := out.push { rule := "no-user-axiom", subject := c.toString, detail := s!"axiom in {m}" }
      let axs := axiomsOf env c
      if axs.contains ``sorryAx then
        out := out.push { rule := "no-sorry", subject := c.toString, detail := "depends on sorry" }
      if ci matches .thmInfo _ then
        let bad := badAxioms env cfg c
        unless bad.isEmpty do
          out := out.push { rule := "axiom-set", subject := c.toString,
                            detail := s!"axioms {axs.toList}" }
      if cfg.isVerified m then
        let isOpaque := ci matches .opaqueInfo _
        if ci.isUnsafe || isOpaque then
          let detail := if ci.isUnsafe then s!"unsafe in verified module {m}"
            else s!"opaque or partial in verified module {m}"
          out := out.push { rule := "verified-total", subject := c.toString, detail }
        else
          let impl := Compiler.getImplementedBy? env c
          if impl.isSome || isExtern env c then
            let ok := match csimp[c]? with
              | some target => impl.all (· == target)
              | none => false
            unless ok do
              let detail := "implemented_by/extern without a @[csimp] theorem equating it"
              out := out.push { rule := "override-csimp", subject := c.toString, detail }
    if cfg.isVerified m then
      for imp in md.imports do
        let r := imp.module.getRoot
        unless r == `Init || r == `Std || cfg.isVerified imp.module do
          out := out.push { rule := "verified-imports", subject := m.toString,
                            detail := s!"imports {imp.module}" }
  return out

/-- The runtime import closure: every module reachable from the runtime roots has an allowed
root or is an allowlisted toolchain module (whose own imports are then not inspected). -/
def runtimeImports (env : Environment) (cfg : Config) : Array Violation := Id.run do
  let names := env.header.moduleNames
  let mut idx : Std.HashMap Name Nat := {}
  for h : i in [0:names.size] do idx := idx.insert names[i] i
  let mut parent : Std.HashMap Name Name := {}
  let mut seen : Std.HashSet Name := {}
  let mut queue := cfg.runtimeRoots
  let mut out := #[]
  for r in cfg.runtimeRoots do seen := seen.insert r
  let mut qi := 0
  while h : qi < queue.size do
    let m := queue[qi]
    qi := qi + 1
    let allowed := cfg.runtimeAllowed.contains m.getRoot
    let listed := cfg.toolchainImports.contains m
    if !allowed && !listed then
      let mut chain := [m]
      let mut cur := m
      for _ in [0:names.size] do
        match parent[cur]? with
        | some p => chain := p :: chain; cur := p
        | none => break
      out := out.push { rule := "runtime-imports", subject := m.toString,
                        detail := "import chain " ++ " -> ".intercalate (chain.map toString) }
      continue
    if listed then continue
    let some i := idx[m]? | continue
    let some md := env.header.moduleData[i]? | continue
    for imp in md.imports do
      unless seen.contains imp.module do
        seen := seen.insert imp.module
        parent := parent.insert imp.module m
        queue := queue.push imp.module
  return out

-- @tg: implements:: [[openspec:proof-policy#No native evaluation in proofs]]
/-- Source rule `no-native-decide`: no `native_decide`, `decide +native`, `native := true` or
`bv_decide` anywhere (Credenza keeps no allowlist). Reports module and line. -/
def sourceRules (files : Array (Name × System.FilePath)) : IO (Array Violation) := do
  let mut out := #[]
  for (m, f) in files do
    let lines := ((← IO.FS.readFile f).splitOn "\n").toArray
    for h : i in [0:lines.size] do
      let l := lines[i]
      let has (needle : String) := (l.splitOn needle).length > 1
      if has "native_decide" || has "decide +native" || has "native := true" || has "bv_decide" then
        out := out.push { rule := "no-native-decide", subject := s!"{m}:{i + 1}",
                          detail := l.trimAscii.toString }
  return out

-- @tg: implements:: [[openspec:proof-policy#Theorem index for proven requirements]]
/-- The theorem-index rule. Requirements from sources in `strict` fail when unindexed or when
an indexed theorem is missing; other sources only report them as pending. An indexed theorem
must also mention a constant declared in a verified module (`index-mentions-model`). -/
def indexRule (env : Environment) (cfg : Config) (reqs : Array Requirement)
    (index : Array IndexEntry) (strict : String → Bool) : Array Violation × Array String := Id.run do
  let mut out := #[]
  let mut pending := #[]
  for r in reqs do
    unless r.proven do continue
    let entries := index.filter fun e => e.spec == r.capability && e.requirement == r.name
    if entries.all (·.theorems.isEmpty) then
      let what := s!"{r.capability}: {r.name}"
      if strict r.source then
        out := out.push { rule := "theorem-index", subject := what,
                          detail := "proven requirement has no theorem in the index" }
      else pending := pending.push s!"{what} ({r.source}): no index entry"
  for e in index do
    let what := s!"{e.spec}: {e.requirement}"
    match reqs.find? fun r => r.capability == e.spec && r.name == e.requirement with
    | none => out := out.push { rule := "theorem-index", subject := what,
                                detail := "names a requirement that does not exist" }
    | some r =>
      if !r.proven then
        out := out.push { rule := "theorem-index", subject := what,
                          detail := "names a requirement that is not proven" }
      for t in e.theorems do
        let n := t.toName
        match env.find? n with
        | none =>
          if strict r.source then
            out := out.push { rule := "theorem-index", subject := what,
                              detail := s!"missing theorem {t}" }
          else pending := pending.push s!"{what} ({r.source}): theorem {t} not written yet"
        | some ci =>
          let inProofs := (moduleOf? env n).map (cfg.proofRoots.contains ·.getRoot) |>.getD false
          if !(ci matches .thmInfo _) || !inProofs then
            out := out.push { rule := "theorem-index", subject := what,
                              detail := s!"{t} is not a theorem of the proof library" }
          else
            let bad := badAxioms env cfg n
            if !bad.isEmpty || (axiomsOf env n).contains ``sorryAx then
              out := out.push { rule := "theorem-index", subject := what,
                                detail := s!"{t} fails the axiom rule: {(axiomsOf env n).toList}" }
            let mentionsModel := ci.type.getUsedConstants.any fun c =>
              (moduleOf? env c).map cfg.isVerified |>.getD false
            unless mentionsModel do
              out := out.push { rule := "index-mentions-model", subject := s!"{what} -> {t}",
                                detail := "the theorem's statement uses no constant of a verified module" }
  return (out, pending)

end Policy
