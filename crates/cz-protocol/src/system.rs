//! The built-in system protocols (protocol-definitions "System protocols are built in", design
//! D5): `credenza:protocols`, `credenza:grants`, `credenza:policy`, `credenza:relationships` and
//! `credenza:did`. Their documents are compiled into the release (`builtin/*.jsonld`) with fixed
//! hashes, every type `custody: node`, and no `$actions`: only the owner (witness `owner`) creates,
//! updates or deletes. They are installed in every store and can be neither uninstalled nor
//! superseded.

use std::sync::OnceLock;

use crate::compile::{Compiled, compile_full};
use crate::doc::parse_protocol_doc;

pub const PROTOCOLS_URI: &str = "credenza:protocols";
pub const GRANTS_URI: &str = "credenza:grants";
pub const POLICY_URI: &str = "credenza:policy";
pub const RELATIONSHIPS_URI: &str = "credenza:relationships";
pub const DID_URI: &str = "credenza:did";

/// Release-fixed hashes of the built-in documents (checked by the `system` tests).
pub const PROTOCOLS_HASH: &str = "zQmRAPLUUBHYDGUBqndoRLB86984aNVXiTcBfHUnQ9kbJFE";
pub const GRANTS_HASH: &str = "zQmeNXgSfpqY2KKEhgGz8XuKkaCQz55dzbW4aoSoSRK1Shc";
pub const POLICY_HASH: &str = "zQmenjw2bjzsjxFB69S4aepHZcMvmEuDjtHqyusai1vsA5v";
pub const RELATIONSHIPS_HASH: &str = "zQmWXorADQrcoYGUhakRcDqymRA5FVcHrCvBAxMFJPUWtaC";
pub const DID_HASH: &str = "zQmQ8F1X9PE8Lvb9stCeG9S3Kb9CotYgJ5DbDAqkFiascsT";

/// The path of protocol install records under `credenza:protocols`.
pub const PROTOCOL_PATH: &str = "protocol";
/// The path of named-query approval records under `credenza:protocols` (m3-named-queries D2).
pub const QUERY_APPROVAL_PATH: &str = "queryApproval";
/// The media type of protocol documents.
pub const PROTOCOL_MEDIA_TYPE: &str = "application/ld+json";

/// URI, release hash and document bytes of each system protocol.
pub const SYSTEM_DOCS: [(&str, &str, &[u8]); 5] = [
    (
        PROTOCOLS_URI,
        PROTOCOLS_HASH,
        include_bytes!("../builtin/protocols.jsonld"),
    ),
    (
        GRANTS_URI,
        GRANTS_HASH,
        include_bytes!("../builtin/grants.jsonld"),
    ),
    (
        POLICY_URI,
        POLICY_HASH,
        include_bytes!("../builtin/policy.jsonld"),
    ),
    (
        RELATIONSHIPS_URI,
        RELATIONSHIPS_HASH,
        include_bytes!("../builtin/relationships.jsonld"),
    ),
    (DID_URI, DID_HASH, include_bytes!("../builtin/did.jsonld")),
];

/// Whether `hash` is a system protocol's release hash.
pub fn is_system_hash(hash: &str) -> bool {
    SYSTEM_DOCS.iter().any(|(_, h, _)| *h == hash)
}

/// The compiled system protocols, in [`SYSTEM_DOCS`] order. A document that would not compile
/// (never, as the `system` tests check) is left out rather than panicking.
// @tg: implements:: [[openspec:protocol-definitions#System protocols are built in]]
pub fn system_protocols() -> &'static [Compiled] {
    static COMPILED: OnceLock<Vec<Compiled>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        SYSTEM_DOCS
            .iter()
            .filter_map(|(_, _, bytes)| parse_protocol_doc(bytes).ok())
            .filter_map(|d| compile_full(&d).ok())
            .collect()
    })
}
