//! The layers a protocol install record carries beside ingest's own (`cz_ingest::vocab`).

/// `(install record, installedProtocol, hash)`: the installed document's protocol hash.
pub const INSTALLED_PROTOCOL: &str = "urn:cz:p:installedProtocol";
/// `(install record, installedUri, uri)`.
pub const INSTALLED_URI: &str = "urn:cz:p:installedUri";
/// `(install record, compiledProtocol, JCS(Protocol))`: the compiled M0 `Protocol` (oracle JSON).
pub const COMPILED_PROTOCOL: &str = "urn:cz:p:compiledProtocol";
/// `(install record, protocolDocument, JCS(document − proof))`.
pub const PROTOCOL_DOCUMENT: &str = "urn:cz:p:protocolDocument";
/// `(install record, supersedesProtocol, hash)`: the version this install retired.
pub const SUPERSEDES_PROTOCOL: &str = "urn:cz:p:supersedesProtocol";
