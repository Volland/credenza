//! The refusal rule ids protocol definitions add to ingest's (all at stage `admission`).

/// A protocol install whose author is not the owner VID (agents and the node included).
pub const INSTALL_NOT_OWNER: &str = "install-not-owner";
/// A protocol install whose document fails validation (`InvalidProtocol`; the reason is recorded).
pub const INVALID_PROTOCOL: &str = "invalid-protocol";
/// A protocol install whose shapes use a feature outside the closed subset (`UnsupportedShape`).
pub const UNSUPPORTED_SHAPE: &str = "unsupported-shape";
/// A message naming a protocol hash that a newer version superseded.
pub const PROTOCOL_RETIRED: &str = "protocol-retired";
/// A projected graph violating one of its type's shapes (the shape id is recorded).
pub const SHAPE_VIOLATION: &str = "shape-violation";
/// Shape validation exceeding its step budget.
pub const SHAPE_BUDGET: &str = "shape-budget";
/// A reply arriving at or after its request's deadline (mailbox "Late and unmatched replies are
/// refused").
pub const REPLY_AFTER_TIMEOUT: &str = "reply-after-timeout";
/// A reply whose parent is not a request of the type declaring that reply.
pub const REPLY_UNKNOWN_REQUEST: &str = "reply-unknown-request";
