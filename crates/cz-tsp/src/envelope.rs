//! Envelopes before decryption (tsp-messaging "Envelopes are bounded", "Sealing follows custody"):
//! the size bound, the CESR parse and the suite checks, all from the bytes on the wire and the
//! keys this host holds, without opening anything.

use cz_model::{Custody, Stage, Time};
use tsp_sdk::cesr::{CryptoType, SignatureType};

use crate::keys::{Party, SealSuite, SignatureSuite};
use crate::rules;

/// The inline data limit by default: 1 MiB (tsp-messaging "Large data travels in CID-addressed
/// chunks").
pub const DEFAULT_INLINE_LIMIT: usize = 1 << 20;
/// The largest inline limit a relay may set: 4 MiB.
pub const MAX_INLINE_LIMIT: usize = 4 << 20;
/// The framing allowance above the inline limit: 64 KiB.
pub const FRAMING: usize = 64 << 10;
/// The X-Wing encapsulated key, which leads every X-Wing HPKE ciphertext.
pub const X_WING_ENC_LEN: usize = 1120;
/// The ChaCha20-Poly1305 tag that ends every HPKE ciphertext.
pub const AEAD_TAG_LEN: usize = 16;

/// What the envelope says before it is opened.
#[derive(Debug, Clone, PartialEq)]
pub struct Probed {
    pub sender: String,
    /// `None` for an anycast (no receiver), which Credenza never accepts.
    pub receiver: Option<String>,
    pub crypto: CryptoType,
    pub signature: SignatureType,
    pub size: usize,
    /// The ciphertext length (the payload position for a signed-only envelope).
    pub ciphertext_len: usize,
}

/// A refusal before or at the envelope: stage, rule and what the receipt records (sender VID,
/// envelope size and node time; never anything from the payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub stage: Stage,
    pub rule: String,
    pub receipt: RefusalReceipt,
}

/// The receipt of a refused envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusalReceipt {
    /// The sender VID as the envelope names it (`None` when the envelope does not parse).
    pub sender: Option<String>,
    pub size: u64,
    pub at: Time,
}

impl Refusal {
    pub(crate) fn envelope(rule: &str, sender: Option<&str>, size: usize, at: Time) -> Refusal {
        Refusal::at(Stage::Envelope, rule, sender, size, at)
    }

    pub(crate) fn at(
        stage: Stage,
        rule: &str,
        sender: Option<&str>,
        size: usize,
        at: Time,
    ) -> Refusal {
        Refusal {
            stage,
            rule: rule.to_string(),
            receipt: RefusalReceipt {
                sender: sender.map(str::to_string),
                size: u64::try_from(size).unwrap_or(u64::MAX),
                at,
            },
        }
    }
}

/// The receiver's size and assembly settings (a relay setting, design D10 and D17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The inline data limit (1 MiB by default, at most 4 MiB).
    pub inline: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            inline: DEFAULT_INLINE_LIMIT,
        }
    }
}

impl Limits {
    /// A limit, clamped to `1..=4 MiB`.
    pub fn with_inline(inline: usize) -> Limits {
        Limits {
            inline: inline.clamp(1, MAX_INLINE_LIMIT),
        }
    }

    /// The largest envelope accepted: the inline limit plus 64 KiB of framing.
    pub fn max_envelope(&self) -> usize {
        self.inline.saturating_add(FRAMING)
    }
}

/// Bounds and parses an envelope without decrypting it: `envelope-too-large` before anything
/// else, then `envelope-malformed` for bytes `tsp_sdk` cannot parse. No limit depends on the
/// payload.
///
/// # Errors
///
/// The refusal.
// @tg: implements:: [[openspec:tsp-messaging#Envelopes are bounded]]
pub fn probe(bytes: &[u8], limits: &Limits, at: Time) -> Result<Probed, Refusal> {
    if bytes.len() > limits.max_envelope() {
        return Err(Refusal::envelope(
            rules::ENVELOPE_TOO_LARGE,
            None,
            bytes.len(),
            at,
        ));
    }
    let malformed = || Refusal::envelope(rules::ENVELOPE_MALFORMED, None, bytes.len(), at);
    let (sender, receiver, crypto, signature) =
        tsp_sdk::cesr::decode_sender_receiver::<&[u8]>(bytes).map_err(|_| malformed())?;
    let sender = std::str::from_utf8(sender).map_err(|_| malformed())?;
    let receiver = receiver
        .map(std::str::from_utf8)
        .transpose()
        .map_err(|_| malformed())?;
    // The full frame, its payload position and the signature attachment must parse too (the
    // header alone does not prove the ciphertext is whole).
    let mut copy = bytes.to_vec();
    let view = tsp_sdk::cesr::decode_envelope(&mut copy).map_err(|_| malformed())?;
    let opened = view.into_opened::<&[u8]>().map_err(|_| malformed())?;
    let ciphertext_len = opened.payload_position.map_or(0, |p| p.len());
    Ok(Probed {
        sender: sender.to_string(),
        receiver: receiver.map(str::to_string),
        crypto,
        signature,
        size: bytes.len(),
        ciphertext_len,
    })
}

/// The suite checks, before any decryption (tsp-messaging "Sealing follows custody"): the
/// envelope signature must be ML-DSA-65 (`signature-suite`), and the seal HPKE-Base with the
/// X-Wing KEM (`seal-suite`).
///
/// TSP has no code point for the KEM: HPKE-Base follows the receiver key's type. A classical
/// seal is therefore recognized, without decrypting, by its crypto type (the sealed box, or a
/// signed-only envelope where a sealed one is due), by the receiver key this host holds, and by a
/// ciphertext too short to hold an X-Wing encapsulation. A longer X25519 seal cannot be told
/// apart from X-Wing by its bytes: it is refused with `seal-suite` when, its envelope signature
/// verified, it does not open with the receiver's X-Wing key ([`crate::receive`]).
///
/// # Errors
///
/// The refusal, recording only sender, size and node time.
// @tg: implements:: [[openspec:tsp-messaging#Sealing follows custody]] {note: "suite checks"}
pub fn check_suites(p: &Probed, receiver: Option<&Party>, at: Time) -> Result<(), Refusal> {
    let refuse = |rule: &str| Refusal::envelope(rule, Some(&p.sender), p.size, at);
    let seal_ok = match p.crypto {
        CryptoType::HpkeBase => {
            p.ciphertext_len >= X_WING_ENC_LEN.saturating_add(AEAD_TAG_LEN)
                && receiver.is_none_or(|r| r.public().seal == SealSuite::XWing)
        }
        CryptoType::SealedBox | CryptoType::Plaintext => false,
    };
    if !seal_ok {
        return Err(refuse(rules::SEAL_SUITE));
    }
    if p.signature != SignatureType::MlDsa65 {
        return Err(refuse(rules::SIGNATURE_SUITE));
    }
    Ok(())
}

/// Whether `inner`, probed as `p`, is the inner message of a nested relationship request or
/// accept: signed with ML-DSA-65 and not sealed, as TSP requires of these (spec 7.2.5), with a
/// `RelationProposal` or `RelationAffirm` payload. The relay holds such a message for the owner
/// like a sealed one; any other unsealed inner message is refused `seal-suite`. Its payload is
/// plaintext by the protocol, so reading its type opens nothing of the owner's.
// @tg: implements:: [[openspec:relay-host#Node acceptance forms a node-VID relationship]] {note: "the nested accept reaches the owner"}
pub fn nested_relationship_control(p: &Probed, inner: &[u8]) -> bool {
    if !matches!(p.crypto, CryptoType::Plaintext) || p.signature != SignatureType::MlDsa65 {
        return false;
    }
    let mut copy = inner.to_vec();
    let Ok(view) = tsp_sdk::cesr::decode_envelope(&mut copy) else {
        return false;
    };
    let Some(payload) = view
        .into_opened::<&[u8]>()
        .ok()
        .and_then(|o| o.payload_position)
    else {
        return false;
    };
    matches!(
        tsp_sdk::cesr::decode_payload(payload).map(|d| d.payload),
        Ok(tsp_sdk::cesr::Payload::RelationProposal { .. }
            | tsp_sdk::cesr::Payload::RelationAffirm { .. })
    )
}

/// The signature suite of a probed envelope, if it is signed.
pub fn signature_suite(p: &Probed) -> Option<SignatureSuite> {
    match p.signature {
        SignatureType::MlDsa65 => Some(SignatureSuite::MlDsa65),
        SignatureType::Ed25519 => Some(SignatureSuite::Ed25519),
        SignatureType::NoSignature => None,
    }
}

/// The per-sender relationship state stage-one policy sees (relationship control messages arrive
/// with `m2-relay-relationships`; until then fixtures pre-create relationships, design D19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelationshipState {
    None,
    Pending,
    Established,
}

/// Per-sender counters stage-one policy sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SenderCounters {
    /// Items from the sender within the policy's rate window, ending at the arrival time.
    pub recent: u64,
    /// Bytes the sender has stored with the owner (for the quota rule).
    pub stored_bytes: u64,
}

/// Exactly what envelope-stage policy and the relationship check receive (tsp-messaging
/// "Stage-one policy sees only envelope fields"): no field of the decrypted payload, so a relay
/// evaluates them identically for owner-custody and node-custody messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeView {
    pub sender: String,
    /// The innermost receiver VID the host can see.
    pub receiver: String,
    pub sealed_to: Custody,
    /// The size in bytes of the envelope as received.
    pub size: u64,
    /// Node arrival time.
    pub at: Time,
    pub relationship: RelationshipState,
    pub counters: SenderCounters,
}
