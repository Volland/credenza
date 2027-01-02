//! Serde types mirroring the Lean authorization model (`lean/src/Credenza/Authz/Types.lean`) and the
//! acceptance model (`lean/src/Credenza/Crypto/Accept.lean`), with the same JSON field names and
//! constructor tags, and the differential-oracle case format. No logic.
//!
//! Encoding (shared with `lean/tools/Oracle/Json.lean`): enumerations without data are the
//! constructor name as a string; other inductives carry the constructor name in `t`; structures use
//! the Lean field names; an absent option is `null` (a missing field reads as `null`); pairs are
//! two-element arrays.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod mailbox;
pub mod query;
pub mod relationship;
pub mod sync;
pub mod wire;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// A decentralized identifier.
pub type Vid = String;
/// A content hash: grant id, record id or protocol hash.
pub type Hash = String;
/// Node time: the node's receive time, never a client timestamp.
pub type Time = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Action {
    Create,
    Read,
    Update,
    Delete,
    Query,
    Subscribe,
    Process,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Custody {
    Node,
    Owner,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Who {
    Anyone,
    Author { anc: Vec<String> },
    Recipient { anc: Vec<String> },
    Role { path: Vec<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ActionRule {
    pub who: Who,
    pub can: Vec<Action>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TypeRule {
    pub path: Vec<String>,
    pub custody: Custody,
    pub actions: Vec<ActionRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Protocol {
    pub hash: Hash,
    pub rules: Vec<TypeRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Subject {
    Sender,
    Author,
}

/// The closed condition language of policy rules and grant conditions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Cond {
    Always,
    SenderIn { vs: Vec<Vid> },
    ProtocolIs { h: Hash },
    ActionIs { a: Action },
    Fact { pred: String, who: Subject },
    Not { c: Box<Cond> },
    And { a: Box<Cond>, b: Box<Cond> },
    Or { a: Box<Cond>, b: Box<Cond> },
}

/// The closed record filter of grants.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Filter {
    Any,
    AuthorIn { vs: Vec<Vid> },
    RecipientIn { vs: Vec<Vid> },
    PathUnder { p: Vec<String> },
    Not { f: Box<Filter> },
    And { a: Box<Filter>, b: Box<Filter> },
    Or { a: Box<Filter>, b: Box<Filter> },
}

/// The half-open interval `[start, stop)` of node time; `stop = None` is unbounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Window {
    pub start: Time,
    pub stop: Option<Time>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Scope {
    pub protocol: Hash,
    pub path: Vec<String>,
    pub actions: Vec<Action>,
    pub window: Window,
    pub depth: u64,
    pub history: bool,
    pub condition: Cond,
    pub filter: Filter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GrantKind {
    Delegation,
    Relay,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Grant {
    pub id: Hash,
    pub kind: GrantKind,
    pub issuer: Vid,
    pub grantee: Vid,
    pub scope: Scope,
    pub parent: Option<Hash>,
    pub proof_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub id: Hash,
    pub protocol: Hash,
    pub path: Vec<String>,
    pub author: Vid,
    pub recipient: Option<Vid>,
    pub parent: Option<Hash>,
    pub added_at: Time,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    pub author: Vid,
    /// From the TSP envelope.
    pub sender: Vid,
    /// The custody of the envelope's receiver VID.
    pub sealed_to: Custody,
    pub protocol: Hash,
    pub path: Vec<String>,
    pub action: Action,
    pub recipient: Option<Vid>,
    pub parent: Option<Hash>,
    pub grant: Option<Hash>,
    /// Node time of receipt.
    pub at: Time,
    /// The author's composite signature verified at ingest.
    pub author_sig_ok: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Stage {
    Envelope,
    Admission,
    Post,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub stage: Stage,
    /// The rule refuses when this condition holds.
    pub deny: Cond,
}

pub type Policy = Vec<Rule>;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct State {
    pub owner: Vid,
    pub protocols: Vec<Protocol>,
    pub grants: Vec<Grant>,
    /// Grant id and the node time the revocation was recorded.
    pub revoked: Vec<(Hash, Time)>,
    pub records: Vec<Record>,
    pub relationships: Vec<Vid>,
    /// Results of named predicates `(predicate, vid)`.
    pub facts: Vec<(String, Vid)>,
    pub max_depth: u64,
}

/// What conditions are evaluated against.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Ctx {
    pub sender: Vid,
    pub author: Vid,
    pub protocol: Hash,
    pub action: Action,
}

/// What filters are matched against.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct View {
    pub protocol: Hash,
    pub path: Vec<String>,
    pub author: Vid,
    pub recipient: Option<Vid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Witness {
    Owner,
    ProtocolAction { path: Vec<String>, ix: u64 },
    GrantChain { ids: Vec<Hash> },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Decision {
    Admit { w: Witness },
    Refuse { stage: Stage, rule: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Host {
    Relay,
    Core,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Outcome {
    ReceiptOnly,
    Projected { w: Witness },
    Refused { stage: Stage, rule: String },
}

/// The verification results of the two halves of a decoded composite signature
/// (`Credenza.Crypto.CompositeCheck`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CompositeCheck {
    pub ed25519: bool,
    #[serde(rename = "mlDsa65")]
    pub ml_dsa_65: bool,
}

/// Whether a proof suite is classical or post-quantum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PqClass {
    Classical,
    PostQuantum,
}

/// The check of one inbound proof; `Unsupported` is a suite Credenza does not implement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Check {
    Verified,
    Failed,
    Unsupported,
}

/// One inbound proof as acceptance sees it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Proof {
    pub suite: String,
    pub cls: PqClass,
    pub check: Check,
}

/// Classification of a proof set. The derived order is the model's strict order
/// `Classical < PostQuantum < Hybrid` (declaration order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Strength {
    Classical,
    PostQuantum,
    Hybrid,
}

/// Why an inbound proof set is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Failure {
    SignatureInvalid,
    NoVerifiedProof,
    ProofTooWeak,
}

/// The result of inbound acceptance: `{"ok": strength}` or `{"error": failure}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum InboundResult {
    Ok(Strength),
    Error(Failure),
}

/// The two shapes of an `accept` case: half checks of a composite signature, or an inbound proof
/// set under a required strength. A case with `composite` is the first, as in the Lean decoder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AcceptCase {
    Composite {
        composite: CompositeCheck,
    },
    Inbound {
        required: Strength,
        proofs: Vec<Proof>,
    },
}

/// The payload of an oracle case, by kind. A case is decoded once and run once, so the size
/// difference between kinds costs nothing worth boxing for.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum CaseBody {
    Decide {
        state: State,
        policy: Policy,
        message: Message,
    },
    Route {
        host: Host,
        state: State,
        policy: Policy,
        message: Message,
    },
    Visible {
        state: State,
        grant: Grant,
        record: Record,
        at: Time,
    },
    /// Kind `accept` (hybrid-signatures, m0-hybrid-crypto).
    Accept(AcceptCase),
    /// Kind `query-view` (record-queries, m1-records-api): one request answered over one state.
    #[serde(rename = "query-view")]
    QueryView {
        state: query::QState,
        principal: query::Principal,
        request: query::Wire,
        at: Time,
    },
    /// Kind `query-noninterference`: one request over two states whose views are equal.
    #[serde(rename = "query-noninterference")]
    QueryNoninterference {
        #[serde(rename = "stateA")]
        state_a: query::QState,
        #[serde(rename = "stateB")]
        state_b: query::QState,
        principal: query::Principal,
        request: query::Wire,
        at: Time,
    },
    /// Kind `query-named` (record-queries, m3-named-queries): one named-query request over a state,
    /// or over two states whose datasets are equal (`stateB` present).
    #[serde(rename = "query-named", rename_all = "camelCase")]
    QueryNamed {
        state: query::QState,
        #[serde(rename = "stateB", default)]
        state_b: Option<query::QState>,
        principal: query::Principal,
        protocol: Hash,
        query_id: Hash,
        args: Vec<(String, String)>,
        at: Time,
    },
    /// Kind `query-subscribe`: a subscription over a trace of admissions and revocations.
    #[serde(rename = "query-subscribe")]
    QuerySubscribe {
        state: query::QState,
        grant: Grant,
        t0: Time,
        filter: query::QFilter,
        events: Vec<query::Ev>,
    },
    /// Kind `relationship-step` (relationships, m2-relay-relationships): one event on a book on a
    /// host at node time `now`.
    #[serde(rename = "relationship-step")]
    RelationshipStep {
        book: relationship::Book,
        host: relationship::Actor,
        now: Time,
        event: relationship::Event,
    },
    /// Kind `relationship-trace`: events in order, each at its node time.
    #[serde(rename = "relationship-trace")]
    RelationshipTrace {
        book: relationship::Book,
        host: relationship::Actor,
        events: Vec<(Time, relationship::Event)>,
    },
    /// Kind `relationship-admission`: `decide` over `state` with the book's accepted peers.
    #[serde(rename = "relationship-admission")]
    RelationshipAdmission {
        book: relationship::Book,
        state: State,
        policy: Policy,
        message: Message,
    },
    /// Kind `mailbox-trace` (mailbox, m2-mailbox): operations on a box in order.
    #[serde(rename = "mailbox-trace")]
    MailboxTrace {
        state: State,
        #[serde(rename = "box")]
        mbox: mailbox::MailBox,
        ops: Vec<mailbox::Op>,
    },
    /// Kind `sync-export` (owner-sync, m3-sync): the export of one side after cursor `since`.
    #[serde(rename = "sync-export")]
    SyncExport { side: sync::Side, since: Time },
    /// Kind `sync-import`: one change set imported by one side at node time `at`.
    #[serde(rename = "sync-import")]
    SyncImport {
        side: sync::Side,
        #[serde(rename = "changeSet")]
        change_set: sync::ChangeSet,
        at: Time,
    },
    /// Kind `sync-trace`: steps on an owner side and a relay side, observed after each.
    #[serde(rename = "sync-trace")]
    SyncTrace {
        owner: sync::Side,
        relay: sync::Side,
        steps: Vec<sync::Step>,
    },
}

/// One oracle case line (differential-oracle "Shared case format").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Case {
    pub id: String,
    /// `"error"` when both sides must reject the case; for record-queries corpus cases, the
    /// expected result itself (a result object).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<serde_json::Value>,
    #[serde(flatten)]
    pub body: CaseBody,
}

/// The result of a case. A `decide` result carries `Policy.wf` of the case's policy too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
pub enum CaseResult {
    Decision {
        decision: Decision,
        wf: bool,
    },
    Outcome {
        outcome: Outcome,
    },
    Visible {
        visible: bool,
    },
    Accepted {
        accepted: bool,
    },
    Inbound {
        inbound: InboundResult,
    },
    /// `query-view`.
    Response {
        response: query::Response,
    },
    /// `query-noninterference`: both responses, whether they are equal, and whether the two views
    /// were equal (the case's construction promises they are).
    #[serde(rename_all = "camelCase")]
    Responses {
        response_a: query::Response,
        response_b: query::Response,
        equal: bool,
        view_equal: bool,
    },
    /// `query-subscribe`.
    Outs {
        outs: Vec<query::Out>,
    },
    /// `relationship-step`: the new book and the receipt.
    RelationshipStep {
        book: relationship::Book,
        receipt: relationship::Receipt,
    },
    /// `relationship-trace`: the final book, one receipt per event, and the accepted peers.
    RelationshipTrace {
        book: relationship::Book,
        receipts: Vec<relationship::Receipt>,
        accepted: Vec<Vid>,
    },
    /// `relationship-admission`: the decision alone.
    RelationshipDecision {
        decision: Decision,
    },
    /// `mailbox-trace`: the reply of each operation and the final box, leases included.
    MailboxTrace {
        replies: Vec<mailbox::Reply>,
        #[serde(rename = "box")]
        mbox: mailbox::MailBox,
    },
    /// `sync-import`: the outcome of the import.
    SyncImport {
        #[serde(rename = "import")]
        out: sync::ImportOut,
    },
    /// `sync-trace`: both sides as observed after every step.
    SyncTrace {
        observations: Vec<sync::Obs>,
    },
    /// `sync-export`: the range, statement ids and erasure requests of the export.
    SyncExport(sync::ExportOut),
}

/// Why a case line did not decode.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid oracle case: {0}")]
pub struct DecodeError(pub String);

/// Decode one oracle case line. Never panics, whatever the input.
// @tg: implements:: [[openspec:differential-oracle#Shared case format]]
pub fn decode_case(bytes: &[u8]) -> Result<Case, DecodeError> {
    serde_json::from_slice(bytes).map_err(|e| DecodeError(alloc::format!("{e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn builds_and_runs() {
        let two: u32 = core::hint::black_box(2);
        assert_eq!(two.checked_add(2), Some(4));
    }

    #[test]
    fn accept_case_shapes_match_lean() {
        let line = r#"{"composite":{"ed25519":false,"mlDsa65":true},"id":"x","kind":"accept"}"#;
        let c = decode_case(line.as_bytes()).unwrap();
        assert_eq!(
            c.body,
            CaseBody::Accept(AcceptCase::Composite {
                composite: CompositeCheck {
                    ed25519: false,
                    ml_dsa_65: true
                }
            })
        );
        let line = r#"{"id":"y","kind":"accept","proofs":[{"check":"unsupported","cls":"postQuantum","suite":"s"}],"required":"hybrid"}"#;
        let c = decode_case(line.as_bytes()).unwrap();
        assert!(matches!(
            c.body,
            CaseBody::Accept(AcceptCase::Inbound {
                required: Strength::Hybrid,
                ..
            })
        ));
        let back = serde_json::to_value(&c).unwrap();
        assert_eq!(
            back,
            serde_json::from_str::<serde_json::Value>(line).unwrap()
        );
        let r = CaseResult::Inbound {
            inbound: InboundResult::Error(Failure::ProofTooWeak),
        };
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"inbound":{"error":"proofTooWeak"}}"#
        );
        assert!(
            Strength::Classical < Strength::PostQuantum && Strength::PostQuantum < Strength::Hybrid
        );
    }

    #[test]
    fn enums_and_tags_match_lean() {
        let w = Witness::ProtocolAction {
            path: vec!["post".into()],
            ix: 0,
        };
        let d = Decision::Admit { w };
        assert_eq!(
            serde_json::to_string(&d).unwrap(),
            r#"{"t":"admit","w":{"t":"protocolAction","path":["post"],"ix":0}}"#
        );
        assert_eq!(
            serde_json::to_string(&Action::Process).unwrap(),
            r#""process""#
        );
        assert_eq!(
            serde_json::to_string(&Outcome::ReceiptOnly).unwrap(),
            r#"{"t":"receiptOnly"}"#
        );
    }

    #[test]
    fn missing_option_reads_as_none() {
        let w: Window = serde_json::from_str(r#"{"start":3}"#).unwrap();
        assert_eq!(
            w,
            Window {
                start: 3,
                stop: None
            }
        );
    }

    #[test]
    fn decode_case_rejects_unknown_kind() {
        assert!(decode_case(br#"{"id":"x","kind":"foo"}"#).is_err());
        assert!(decode_case(b"\xff").is_err());
    }
}
