/-
Windows, scope containment (`Scope.within`) and coverage. Verified module.
-/
import Credenza.Authz.Cond

namespace Credenza.Authz

/-- `t` lies in `[start, stop)`. -/
def inWindow (w : Window) (t : Time) : Bool :=
  w.start ≤ t && match w.stop with
    | none => true
    | some s => t < s

/-- Window `a` lies inside window `b`. -/
def Window.inside (a b : Window) : Bool :=
  b.start ≤ a.start && match a.stop, b.stop with
    | _, none => true
    | none, some _ => false
    | some x, some y => x ≤ y

/-- Boolean form of scope containment: `a` (child) is within `b` (parent). -/
def Scope.withinB (a b : Scope) : Bool :=
  a.protocol == b.protocol && b.path.isPrefixOf a.path && a.actions.all (b.actions.contains ·) &&
  a.window.inside b.window && a.depth < b.depth && (!a.history || b.history) &&
  condWithin a.condition b.condition && filterWithin a.filter b.filter

/-- Propositional form of scope containment; `within_iff_decide` relates the two. -/
def Scope.within (a b : Scope) : Prop :=
  a.protocol = b.protocol ∧ b.path <+: a.path ∧ (∀ x ∈ a.actions, x ∈ b.actions) ∧
  a.window.inside b.window = true ∧ a.depth < b.depth ∧ (a.history = true → b.history = true) ∧
  condWithin a.condition b.condition = true ∧ filterWithin a.filter b.filter = true

/-- The scope covers a protocol and a path under its own. -/
def coversB (sc : Scope) (protocol : Hash) (path : List String) : Bool :=
  sc.protocol == protocol && sc.path.isPrefixOf path

end Credenza.Authz
