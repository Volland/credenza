import Lake
open Lake DSL

/-
Credenza: Lean model and proofs of the authorization critical path (adr:0017).

Pins (openspec/changes/m0-toolchain, task 1.1), shared with ../lean-tiramemsu
(commit 9b2adfbf5229802398b21bbb8aaca37b680ba9a6):
- toolchain: leanprover/lean4:v4.34.0
- Mathlib:   commit 5ed2965256430c3649e86755f9576b54eca72435 (proofs only)
-/
package credenza where
  version := v!"0.1.0"
  leanOptions := #[⟨`autoImplicit, false⟩]

require mathlib from git
  "https://github.com/leanprover-community/mathlib4.git" @ "5ed2965256430c3649e86755f9576b54eca72435"

/-- Verified models: Init and Std only. Sources under `src/` (case-insensitive filesystems). -/
@[default_target]
lean_lib Credenza where
  srcDir := "src"

/-- Theorems about `Credenza` definitions; the only library that may import Mathlib. -/
@[default_target]
lean_lib CredenzaProofs where

/-- Proof-policy checker (ported from ../lean-tiramemsu/tools/Policy). Tooling only. -/
lean_lib Policy where
  srcDir := "tools"
  globs := #[.one `Policy.Toml, .one `Policy.Index, .one `Policy.Rules]

@[default_target]
lean_exe «policy-check» where
  srcDir := "tools"
  root := `Policy.Main
  supportInterpreter := true

/-- Seeded policy violations, built only by the checker self-test. -/
lean_lib PolicyFixtures where
  srcDir := "tools/Policy/Fixtures"
  globs := #[.submodules `Fixture]
