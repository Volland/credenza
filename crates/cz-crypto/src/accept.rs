//! Acceptance of composite signatures and inbound proof sets: a line-by-line refinement of
//! `lean/src/Credenza/Crypto/Accept.lean` (m0-hybrid-crypto design D1). The types are the
//! `cz-model` mirrors, serialized with the Lean field and constructor names, so `accept` oracle
//! cases compare one-to-one.

pub use cz_model::{Check, CompositeCheck, Failure, InboundResult, PqClass, Proof, Strength};

/// `acceptComposite`: a decoded composite signature is accepted only when both halves verify.
// @tg: implements:: [[openspec:hybrid-signatures#Both halves must verify]]
pub fn accept_composite(c: CompositeCheck) -> bool {
    c.ed25519 && c.ml_dsa_65
}

/// `strength`: the classification over the verified proofs only; `None` when none verified.
// @tg: implements:: [[openspec:hybrid-signatures#Proof strength of inbound proofs]]
pub fn strength(ps: &[Proof]) -> Option<Strength> {
    let c = ps
        .iter()
        .any(|p| p.check == Check::Verified && p.cls == PqClass::Classical);
    let q = ps
        .iter()
        .any(|p| p.check == Check::Verified && p.cls == PqClass::PostQuantum);
    match (c, q) {
        (true, true) => Some(Strength::Hybrid),
        (false, true) => Some(Strength::PostQuantum),
        (true, false) => Some(Strength::Classical),
        (false, false) => None,
    }
}

/// `acceptInbound`: any failed proof rejects the set, unsupported proofs are ignored, at least one
/// proof must verify, and the classification must reach `req`.
// @tg: implements:: [[openspec:hybrid-signatures#Failing proofs reject the set]]
pub fn accept_inbound(req: Strength, ps: &[Proof]) -> Result<Strength, Failure> {
    if ps.iter().any(|p| p.check == Check::Failed) {
        return Err(Failure::SignatureInvalid);
    }
    match strength(ps) {
        None => Err(Failure::NoVerifiedProof),
        Some(s) if req <= s => Ok(s),
        Some(_) => Err(Failure::ProofTooWeak),
    }
}

/// The oracle's result shape for [`accept_inbound`].
pub fn inbound_result(r: Result<Strength, Failure>) -> InboundResult {
    match r {
        Ok(s) => InboundResult::Ok(s),
        Err(f) => InboundResult::Error(f),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;

    fn proof(suite: &str, cls: PqClass, check: Check) -> Proof {
        Proof {
            suite: String::from(suite),
            cls,
            check,
        }
    }
    fn eddsa(check: Check) -> Proof {
        proof("eddsa-rdfc-2022", PqClass::Classical, check)
    }
    fn mldsa(check: Check) -> Proof {
        proof("ml-dsa-65", PqClass::PostQuantum, check)
    }
    fn unknown() -> Proof {
        proof("x-unknown-suite", PqClass::PostQuantum, Check::Unsupported)
    }
    const ALL: [Strength; 3] = [Strength::Classical, Strength::PostQuantum, Strength::Hybrid];

    // Acceptance of the half checks; the bit flip itself is in tests/composite.rs.

    // @tg: verifies:: [[openspec:hybrid-signatures#Both halves must verify#Corrupted classical half]]
    #[test]
    fn corrupted_classical_half() {
        assert!(!accept_composite(CompositeCheck {
            ed25519: false,
            ml_dsa_65: true
        }));
    }

    // Acceptance of the half checks; the bit flip itself is in tests/composite.rs.

    // @tg: verifies:: [[openspec:hybrid-signatures#Both halves must verify#Corrupted post-quantum half]]
    #[test]
    fn corrupted_post_quantum_half() {
        assert!(!accept_composite(CompositeCheck {
            ed25519: true,
            ml_dsa_65: false
        }));
        assert!(accept_composite(CompositeCheck {
            ed25519: true,
            ml_dsa_65: true
        }));
    }

    // @tg: verifies:: [[openspec:hybrid-signatures#Failing proofs reject the set#Broken post-quantum proof next to a valid classical one]]
    #[test]
    fn broken_post_quantum_next_to_valid_classical() {
        for req in ALL {
            assert_eq!(
                accept_inbound(req, &[eddsa(Check::Verified), mldsa(Check::Failed)]),
                Err(Failure::SignatureInvalid)
            );
        }
    }

    // @tg: verifies:: [[openspec:hybrid-signatures#Failing proofs reject the set#Unsupported suite ignored]]
    #[test]
    fn unsupported_suite_ignored() {
        for req in ALL {
            assert_eq!(
                accept_inbound(req, &[eddsa(Check::Verified), unknown()]),
                accept_inbound(req, &[eddsa(Check::Verified)])
            );
        }
    }

    // @tg: verifies:: [[openspec:hybrid-signatures#Failing proofs reject the set#Only unsupported proofs]]
    #[test]
    fn only_unsupported_proofs() {
        for req in ALL {
            assert_eq!(
                accept_inbound(req, &[unknown(), unknown()]),
                Err(Failure::NoVerifiedProof)
            );
        }
    }

    // @tg: verifies:: [[openspec:hybrid-signatures#Proof strength of inbound proofs#Classical credential under a hybrid requirement]]
    #[test]
    fn classical_under_hybrid() {
        let ps = vec![eddsa(Check::Verified)];
        assert_eq!(strength(&ps), Some(Strength::Classical));
        assert_eq!(
            accept_inbound(Strength::Hybrid, &ps),
            Err(Failure::ProofTooWeak)
        );
    }

    // @tg: verifies:: [[openspec:hybrid-signatures#Proof strength of inbound proofs#Post-quantum only under a hybrid requirement]]
    #[test]
    fn post_quantum_only_under_hybrid() {
        let ps = vec![mldsa(Check::Verified)];
        assert_eq!(
            accept_inbound(Strength::Hybrid, &ps),
            Err(Failure::ProofTooWeak)
        );
        assert_eq!(
            accept_inbound(Strength::PostQuantum, &ps),
            Ok(Strength::PostQuantum)
        );
    }

    #[test]
    fn both_classes_are_hybrid() {
        for req in ALL {
            assert_eq!(
                accept_inbound(req, &[mldsa(Check::Verified), eddsa(Check::Verified)]),
                Ok(Strength::Hybrid)
            );
        }
    }
}
