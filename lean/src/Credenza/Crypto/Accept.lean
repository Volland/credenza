/-
Acceptance of composite signatures and inbound proof sets (m0-hybrid-crypto design D1,
openspec:hybrid-signatures). Cryptography appears only as verification results: a decoded
composite signature's two half checks, and each inbound proof's check.
-/

namespace Credenza.Crypto

/-- The verification results of the two halves of a decoded composite signature. -/
structure CompositeCheck where
  ed25519 : Bool
  mlDsa65 : Bool
  deriving DecidableEq, Repr

/-- A composite signature is accepted only when both halves verify. -/
def acceptComposite (c : CompositeCheck) : Bool := c.ed25519 && c.mlDsa65

/-- Whether a proof suite is classical or post-quantum. -/
inductive PqClass
  | classical
  | postQuantum
  deriving DecidableEq, Repr

/-- The check of one inbound proof: `unsupported` is a suite Credenza does not implement. -/
inductive Check
  | verified
  | failed
  | unsupported
  deriving DecidableEq, Repr

structure Proof where
  suite : String
  cls : PqClass
  check : Check
  deriving DecidableEq, Repr

/-- Classification of a proof set, in the strict order `classical < postQuantum < hybrid`. -/
inductive Strength
  | classical
  | postQuantum
  | hybrid
  deriving DecidableEq, Repr

def Strength.rank : Strength → Nat
  | .classical => 0
  | .postQuantum => 1
  | .hybrid => 2

instance : LE Strength := ⟨fun a b => a.rank ≤ b.rank⟩
instance : LT Strength := ⟨fun a b => a.rank < b.rank⟩
instance (a b : Strength) : Decidable (a ≤ b) := inferInstanceAs (Decidable (a.rank ≤ b.rank))
instance (a b : Strength) : Decidable (a < b) := inferInstanceAs (Decidable (a.rank < b.rank))

inductive Failure
  | signatureInvalid
  | noVerifiedProof
  | proofTooWeak
  deriving DecidableEq, Repr

/-- The classification over the verified proofs only; `none` when no proof verified. -/
def strength (ps : List Proof) : Option Strength :=
  let c := ps.any fun p => p.check == .verified && p.cls == .classical
  let q := ps.any fun p => p.check == .verified && p.cls == .postQuantum
  match c, q with
  | true, true => some .hybrid
  | false, true => some .postQuantum
  | true, false => some .classical
  | false, false => none

/-- Inbound acceptance under a required strength: any failed proof rejects the set, unsupported
proofs are ignored, at least one proof must verify, and the classification must reach `req`. -/
def acceptInbound (req : Strength) (ps : List Proof) : Except Failure Strength :=
  if ps.any (fun p => p.check == .failed) then .error .signatureInvalid
  else match strength ps with
    | none => .error .noVerifiedProof
    | some s => if req ≤ s then .ok s else .error .proofTooWeak

end Credenza.Crypto
