//! The refusal rule ids of the TSP layer (m2-tsp-identity design "Rust shape", `RefusalRule`
//! constants). Envelope rules refuse before decryption; admission rules after it, before or
//! beside ingest's own (`malformed-message`, `data-cid-mismatch`, `author-signature`, ...).

/// The envelope exceeds the inline limit plus 64 KiB (envelope stage, before decryption).
pub const ENVELOPE_TOO_LARGE: &str = "envelope-too-large";
/// `tsp_sdk` cannot parse or open the envelope (envelope stage).
pub const ENVELOPE_MALFORMED: &str = "envelope-malformed";
/// The envelope is sealed under a suite other than HPKE-Base with X-Wing (envelope stage).
pub const SEAL_SUITE: &str = "seal-suite";
/// The envelope is signed under a suite other than ML-DSA-65 (envelope stage).
pub const SIGNATURE_SUITE: &str = "signature-suite";
/// The route's next hop is not the receiving node, or the envelope is not addressed to it
/// (envelope stage).
pub const ROUTE_MISMATCH: &str = "route-mismatch";
/// The payload is not the JCS form, or its wrapper has unknown or missing keys (admission).
pub const PAYLOAD_MALFORMED: &str = "payload-malformed";
/// The decrypted `message` object exceeds 64 KiB (admission).
pub const PAYLOAD_TOO_LARGE: &str = "payload-too-large";
/// Inline or assembled data does not hash to `dataCid` (admission).
pub const DATA_CID_MISMATCH: &str = "data-cid-mismatch";
/// A chunked upload did not complete within the assembly window (admission).
pub const DATA_INCOMPLETE: &str = "data-incomplete";
/// The envelope's custody differs from the protocol type's custody (admission, owner core).
pub const CUSTODY_MISMATCH: &str = "custody-mismatch";
/// The sender's or author's keys cannot be resolved (admission).
pub const AUTHOR_UNRESOLVABLE: &str = "author-unresolvable";

/// Every rule id above.
pub const ALL: [&str; 11] = [
    ENVELOPE_TOO_LARGE,
    ENVELOPE_MALFORMED,
    SEAL_SUITE,
    SIGNATURE_SUITE,
    ROUTE_MISMATCH,
    PAYLOAD_MALFORMED,
    PAYLOAD_TOO_LARGE,
    DATA_CID_MISMATCH,
    DATA_INCOMPLETE,
    CUSTODY_MISMATCH,
    AUTHOR_UNRESOLVABLE,
];
