/-
Local subscriptions over a trace of admissions and revocations (design D6, D9). Verified module.
-/
import Credenza.Query.Respond

namespace Credenza.Query
open Credenza.Authz

/-- The ids of the links of `g`'s chain, leaf first. -/
def chainIds (s : QState) (g : Grant) : List Hash := (chainOfGrant s.authz g).map (·.id)

/-- Process a trace with the current authorization state `a` and the ids already delivered.
An admission is delivered when it was added after `t0`, is visible under `g` at its admission
node time in the current state, matches `f` and its id was not delivered yet. The first
revocation of a chain link ends the subscription. -/
def subscribeFrom (s : QState) (g : Grant) (t0 : Time) (f : QFilter) :
    State → List Hash → List Ev → List Out
  | _, _, [] => []
  | a, sent, .admit e :: rest =>
    if t0 < e.record.addedAt && visible a g e.record e.record.addedAt && f.matches e &&
        !sent.contains e.record.id then
      .deliver e.record.id :: subscribeFrom s g t0 f a (e.record.id :: sent) rest
    else subscribeFrom s g t0 f a sent rest
  | a, sent, .revoke gid tr :: rest =>
    if (chainIds s g).contains gid then [.ended "grant-revoked"]
    else subscribeFrom s g t0 f (a.revoke gid tr) sent rest

/-- A subscription opened at node time `t0` under grant `g` with filter `f`. -/
def subscribe (s : QState) (g : Grant) (t0 : Time) (f : QFilter) (evs : List Ev) : List Out :=
  subscribeFrom s g t0 f s.authz [] evs

/-- Apply the revocations of a trace to an authorization state. -/
def applyRevokes (a : State) : List Ev → State
  | [] => a
  | .admit _ :: rest => applyRevokes a rest
  | .revoke gid tr :: rest => applyRevokes (a.revoke gid tr) rest

/-- The events of a trace before the first admission of `e`. -/
def beforeAdmit (evs : List Ev) (e : Entry) : List Ev := evs.takeWhile (· != .admit e)

/-- `e` is visible under `g` at its admission node time, in the state left by the revocations
that precede its (first) admission in the trace. -/
def visibleAfter (s : QState) (g : Grant) (evs : List Ev) (e : Entry) : Bool :=
  visible (applyRevokes s.authz (beforeAdmit evs e)) g e.record e.record.addedAt

/-- No revocation precedes the (first) admission of `e` in the trace. -/
def NoRevokeBefore (evs : List Ev) (e : Entry) : Prop :=
  ∀ gid tr, Ev.revoke gid tr ∉ beforeAdmit evs e

/-- Every delivered id comes from an admission that precedes the revocation of `gid` at `tr`
in the trace (for every occurrence of that revocation). -/
def noDeliverAfter (outs : List Out) (evs : List Ev) (gid : Hash) (tr : Time) : Prop :=
  ∀ pre post, evs = pre ++ Ev.revoke gid tr :: post →
    ∀ id, Out.deliver id ∈ outs → ∃ e, Ev.admit e ∈ pre ∧ e.record.id = id

end Credenza.Query
