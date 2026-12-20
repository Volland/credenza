/-
The grantee view: which records a grant lets its grantee read at query node time `t`.
Verified module.
-/
import Credenza.Authz.Chain

namespace Credenza.Authz

/-- The context a grant's conditions are evaluated in when its grantee reads `r`. -/
def granteeCtx (g : Grant) (r : Record) : Ctx :=
  { sender := g.grantee, author := g.grantee, protocol := r.protocol, action := .read }

def visible (s : State) (g : Grant) (r : Record) (t : Time) : Bool :=
  g.kind == .delegation && inWindow g.scope.window t && g.scope.actions.contains .read &&
  coversB g.scope r.protocol r.path && g.scope.filter.matches (viewOfRecord r) &&
  (g.scope.history || g.scope.window.start ≤ r.addedAt) &&
  match resolve s g.id with
  | some c => linksOk s t c && condsOk s (granteeCtx g r) (viewOfRecord r) c
  | none => false

end Credenza.Authz
