//! Serde types mirroring the Lean relationship model (`lean/src/Credenza/Relationship/Types.lean`,
//! m2-relay-relationships design D10–D13), with the JSON of `lean/tools/Oracle/Json.lean`: states
//! and actors are strings, `Mode`, `Event` and `Result` carry their constructor in `t`, book entries
//! are `[vid, entry]` pairs. No logic: `cz-relationship` steps them.

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::{Time, Vid};

/// A peer's relationship state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RState {
    None,
    Requested,
    Pending,
    Accepted,
    Declined,
    Cancelled,
}

/// How a first inbound request is accepted (from the compiled policy).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Mode {
    Auto,
    /// Accepted only with a verified presentation satisfying the named predicate.
    VpGated {
        pred: String,
    },
    OwnerApproved,
}

/// Who processes an event: an owner device or the node (relay core).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Actor {
    Owner,
    Node,
}

/// One relationship event. `recv*` events are control messages from the peer; `auth_ok` is whether
/// its TSP envelope signature verified; `vp_ok` is the presentation check of a request (`None`: no
/// presentation); `outer` is the outer VID of a nested request.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Event {
    Request {
        peer: Vid,
    },
    RecvRequest {
        peer: Vid,
        auth_ok: bool,
        vp_ok: Option<bool>,
        outer: Option<Vid>,
    },
    RecvAccept {
        peer: Vid,
        auth_ok: bool,
    },
    Approve {
        peer: Vid,
        by: Actor,
    },
    Decline {
        peer: Vid,
    },
    RecvCancel {
        peer: Vid,
        auth_ok: bool,
    },
    Cancel {
        peer: Vid,
    },
    Block {
        peer: Vid,
    },
    Unblock {
        peer: Vid,
    },
}

/// A peer's entry: its state since a node time, the node time of its last decline, and the outer
/// VID of a nested relationship.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub state: RState,
    pub since: Time,
    pub declined_at: Option<Time>,
    pub outer: Option<Vid>,
}

/// The owner's relationship book. `mode`, `node_may_accept` and `cooldown` come from policy.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Book {
    pub owner: Vid,
    pub entries: Vec<(Vid, Entry)>,
    pub blocked: Vec<Vid>,
    pub mode: Mode,
    pub node_may_accept: bool,
    /// Milliseconds of node time.
    pub cooldown: Time,
}

/// What a step did.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Result {
    /// The book changed; `s` is the event's peer's state afterwards.
    Applied { s: RState },
    /// The book is unchanged, by the named rule.
    Ignored { rule: String },
}

/// One receipt per event, at node time.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Receipt {
    pub peer: Vid,
    pub at: Time,
    pub result: Result,
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn shapes_match_lean() {
        let e = Event::RecvRequest {
            peer: "bob".into(),
            auth_ok: true,
            vp_ok: None,
            outer: Some("carol".into()),
        };
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"t":"recvRequest","peer":"bob","authOk":true,"vpOk":null,"outer":"carol"}"#
        );
        let e = Event::Approve {
            peer: "bob".into(),
            by: Actor::Node,
        };
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"t":"approve","peer":"bob","by":"node"}"#
        );
        let r = Receipt {
            peer: "bob".into(),
            at: 5,
            result: Result::Ignored {
                rule: "relationship-self".to_string(),
            },
        };
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"peer":"bob","at":5,"result":{"t":"ignored","rule":"relationship-self"}}"#
        );
        let m: Mode = serde_json::from_str(r#"{"t":"vpGated","pred":"over-18"}"#).unwrap();
        assert_eq!(
            m,
            Mode::VpGated {
                pred: "over-18".into()
            }
        );
        let b = Book {
            owner: "o".into(),
            entries: alloc::vec![(
                "bob".into(),
                Entry {
                    state: RState::Accepted,
                    since: 1,
                    declined_at: None,
                    outer: None
                }
            )],
            blocked: alloc::vec![],
            mode: Mode::Auto,
            node_may_accept: false,
            cooldown: 10,
        };
        assert_eq!(
            serde_json::to_string(&b).unwrap(),
            r#"{"owner":"o","entries":[["bob",{"state":"accepted","since":1,"declinedAt":null,"outer":null}]],"blocked":[],"mode":{"t":"auto"},"nodeMayAccept":false,"cooldown":10}"#
        );
    }
}
