//! Mailbox operations as TSP payloads (tsp-messaging "Mailbox operations are typed TSP payloads"
//! and "Mailbox replies are sealed to the sender", m2-mailbox task 5.11).
//!
//! An operation is the JCS form of `{"type":"credenza/mailbox/v1","op":O,"grant"?:G}`. Its actor
//! is the TSP sender the envelope authenticated, so it carries no author signature, and it is
//! never stored: not a record, not an entry, not a receipt. Decoding is strict: unknown or missing
//! keys, nulls and any byte form other than the canonical one answer `payload-malformed`. The reply
//! is `{"type":"credenza/mailbox-reply/v1","reply":R}`, `R` being the mailbox reply or, for
//! `subscribe`, `{"t":"delivery","ended":..,"es":[..]}`; the host seals it to the sender.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use cz_model::mailbox::{AckTarget, Entry, Op, PullFilter, Reply};
use cz_model::{Grant, State, Time};
use serde::{Deserialize, Serialize};

use crate::store::{Mailbox, MailboxError};

/// The payload type of an operation.
pub const OP_TYPE: &str = "credenza/mailbox/v1";
/// The payload type of a reply.
pub const REPLY_TYPE: &str = "credenza/mailbox-reply/v1";
/// The rule of an operation that is not exactly the wire form.
pub const PAYLOAD_MALFORMED: &str = "payload-malformed";
/// The rule of an operation naming a grant the sender does not hold.
pub const NO_AUTHORITY: &str = "no-authority";

/// A pull filter on the wire: absent keys, never `null`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
}

impl From<Filter> for PullFilter {
    fn from(f: Filter) -> Self {
        PullFilter {
            protocol: f.protocol,
            sender: f.sender,
        }
    }
}

/// An ack target on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase", deny_unknown_fields)]
pub enum Target {
    One { h: String },
    UpTo { seq: u64 },
}

impl From<Target> for AckTarget {
    fn from(t: Target) -> Self {
        match t {
            Target::One { h } => AckTarget::One { h },
            Target::UpTo { seq } => AckTarget::UpTo { seq },
        }
    }
}

/// An operation on the wire: the caller's part of an [`Op`], without actor, grant or time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase", deny_unknown_fields)]
pub enum WireOp {
    Pull {
        cursor: u64,
        filter: Filter,
        limit: u64,
    },
    Ack {
        target: Target,
    },
    Claim {
        h: String,
        dur: u64,
    },
    Release {
        h: String,
    },
    Subscribe {
        cursor: u64,
        filter: Filter,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grant: Option<String>,
    op: WireOp,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct Typed {
    #[serde(rename = "type")]
    kind: Option<String>,
}

fn jcs<T: Serialize>(v: &T) -> Option<Vec<u8>> {
    let value = serde_json::to_value(v).ok()?;
    cz_crypto::jcs::canonicalize_value(&value).ok()
}

/// Whether `payload` claims to be a mailbox operation (its `type`), whatever else it holds.
pub fn is_op(payload: &[u8]) -> bool {
    serde_json::from_slice::<Typed>(payload)
        .ok()
        .and_then(|t| t.kind)
        .is_some_and(|k| k == OP_TYPE)
}

/// The operation `op`, naming `grant`, as a payload.
pub fn encode_op(op: &WireOp, grant: Option<&str>) -> Vec<u8> {
    let r = Request {
        grant: grant.map(ToString::to_string),
        op: op.clone(),
        kind: OP_TYPE.to_string(),
    };
    jcs(&r).unwrap_or_default()
}

/// The operation in `payload` and the grant it names, or `None` when `payload` is not exactly
/// the canonical wire form.
pub fn decode_op(payload: &[u8]) -> Option<(WireOp, Option<String>)> {
    let r: Request = serde_json::from_slice(payload).ok()?;
    if r.kind != OP_TYPE || jcs(&r)? != payload {
        return None;
    }
    Some((r.op, r.grant))
}

fn reply_payload(r: &serde_json::Value) -> Vec<u8> {
    let v = serde_json::json!({"type": REPLY_TYPE, "reply": r});
    cz_crypto::jcs::canonicalize_value(&v).unwrap_or_default()
}

/// The reply `r` as a payload.
pub fn encode_reply(r: &Reply) -> Vec<u8> {
    reply_payload(&serde_json::to_value(r).unwrap_or_default())
}

/// A subscription's delivery as a payload.
pub fn encode_delivery(es: &[Entry], ended: Option<&str>) -> Vec<u8> {
    reply_payload(&serde_json::json!({"t": "delivery", "es": es, "ended": ended}))
}

/// The reply `R` in a reply payload, or `None` when `payload` is not one.
pub fn decode_reply(payload: &[u8]) -> Option<serde_json::Value> {
    let mut v: serde_json::Value = serde_json::from_slice(payload).ok()?;
    let o = v.as_object_mut()?;
    if o.len() != 2 || o.get("type")?.as_str()? != REPLY_TYPE {
        return None;
    }
    o.remove("reply")
}

/// The error reply with `rule`.
pub fn error(rule: &str) -> Reply {
    Reply::Error {
        rule: rule.to_string(),
    }
}

/// What an operation asks once its actor and grant are known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolved {
    /// An operation for [`Mailbox::apply`].
    Apply(Op),
    /// A subscription step for [`Mailbox::subscribe_from`].
    Subscribe {
        who: String,
        g: Option<Grant>,
        cursor: u64,
        filter: PullFilter,
    },
}

/// `payload` from `sender` at node time `at` under `s`: the operation it asks, or the rule of the
/// error reply (`payload-malformed`, or `no-authority` for a grant whose grantee is not `sender`).
pub fn resolve(
    s: &State,
    sender: &str,
    payload: &[u8],
    at: Time,
) -> Result<Resolved, &'static str> {
    let (op, grant) = decode_op(payload).ok_or(PAYLOAD_MALFORMED)?;
    let g = match grant {
        None => None,
        Some(id) => Some(
            s.grants
                .iter()
                .find(|g| g.id == id && g.grantee == sender)
                .cloned()
                .ok_or(NO_AUTHORITY)?,
        ),
    };
    let who = sender.to_string();
    Ok(match op {
        WireOp::Pull {
            cursor,
            filter,
            limit,
        } => Resolved::Apply(Op::Pull {
            who,
            g,
            cursor,
            f: filter.into(),
            limit,
            at,
        }),
        WireOp::Ack { target } => Resolved::Apply(Op::Ack {
            who,
            g,
            target: target.into(),
            at,
        }),
        WireOp::Claim { h, dur } => Resolved::Apply(Op::Claim { who, g, h, dur, at }),
        WireOp::Release { h } => Resolved::Apply(Op::Release { who, h, at }),
        WireOp::Subscribe { cursor, filter } => Resolved::Subscribe {
            who,
            g,
            cursor,
            filter: filter.into(),
        },
    })
}

impl Mailbox<'_> {
    /// Answers the mailbox operation `payload` from the TSP sender `sender` at node time `at`
    /// under `s`: the reply payload to seal to `sender`. A malformed operation, or one naming a
    /// grant `sender` does not hold, answers an error and changes nothing.
    ///
    /// # Errors
    ///
    /// A store or graph failure.
    // @tg: implements:: [[openspec:tsp-messaging#Mailbox operations are typed TSP payloads]]
    // @tg: implements:: [[openspec:tsp-messaging#Mailbox replies are sealed to the sender]] {note: "reply payload"}
    pub fn handle_payload(
        &self,
        s: &State,
        sender: &str,
        payload: &[u8],
        at: Time,
    ) -> Result<Vec<u8>, MailboxError> {
        Ok(match resolve(s, sender, payload, at) {
            Err(rule) => encode_reply(&error(rule)),
            Ok(Resolved::Apply(op)) => encode_reply(&self.apply(s, &op)?),
            Ok(Resolved::Subscribe {
                who,
                g,
                cursor,
                filter,
            }) => {
                let d = self.subscribe_from(s, &who, g.as_ref(), cursor, &filter, at)?;
                encode_delivery(&d.entries, d.ended)
            }
        })
    }
}
