//! Coverage buckets of the mailbox kind (`lean/oracle/kinds.toml`, m2-mailbox task 4.1), as the
//! registry's comments define them, computed by replaying the trace with the Rust model (both
//! sides agreed on the result before buckets are counted).

use cz_mailbox::model::{apply, chain_revoked};
use cz_model::mailbox::{MailBox, Op, PullFilter, Reply};
use cz_model::{Host, State};

fn op_name(op: &Op) -> &'static str {
    match op {
        Op::Arrive { .. } => "arrive",
        Op::Pull { .. } => "pull",
        Op::Ack { .. } => "ack",
        Op::Claim { .. } => "claim",
        Op::Release { .. } => "release",
        Op::Tick { .. } => "tick",
    }
}

fn reply_name(r: &Reply) -> &'static str {
    match r {
        Reply::Appended { .. } => "appended",
        Reply::Existing { .. } => "existing",
        Reply::Refused { .. } => "refused",
        Reply::Entries { .. } => "entries",
        Reply::Acked { .. } => "acked",
        Reply::Leased { .. } => "leased",
        Reply::Released => "released",
        Reply::Idle => "idle",
        Reply::Error { .. } => "error",
    }
}

fn filter_name(f: &PullFilter) -> &'static str {
    match (&f.protocol, &f.sender) {
        (None, None) => "empty",
        (Some(_), None) => "protocol",
        (None, Some(_)) => "sender",
        (Some(_), Some(_)) => "both",
    }
}

/// The buckets of a `mailbox-trace` case.
pub fn trace(s: &State, b: &MailBox, ops: &[Op]) -> Vec<String> {
    let mut out = vec![format!(
        "host:{}",
        match b.host {
            Host::Relay => "relay",
            Host::Core => "core",
        }
    )];
    let mut cur = b.clone();
    for op in ops {
        let (next, r) = apply(s, &cur, op);
        out.push(format!("op:{}", op_name(op)));
        out.push(format!("reply:{}", reply_name(&r)));
        match &r {
            Reply::Error { rule } => out.push(format!("error:{rule}")),
            Reply::Refused { rule, .. } => out.push(match rule.as_str() {
                "reply-after-timeout" | "reply-unknown-request" => format!("refused:{rule}"),
                _ => "refused:other".to_string(),
            }),
            _ => {}
        }
        match op {
            Op::Pull {
                who, g, f, at: t, ..
            } => {
                out.push(format!("filter:{}", filter_name(f)));
                if let Some(g) = g
                    && *who != cur.owner
                    && chain_revoked(s, &g.id, *t)
                {
                    out.push("revoked:pull".to_string());
                }
            }
            Op::Claim { who, h, at: t, .. } => {
                let took_over = matches!(r, Reply::Leased { .. })
                    && cur.leases.iter().any(|l| {
                        l.hash == *h
                            && l.holder != *who
                            && *t < l.expires
                            && l.grant
                                .as_ref()
                                .is_some_and(|gid| chain_revoked(s, gid, *t))
                    });
                if took_over {
                    out.push("revoked:lease".to_string());
                }
            }
            _ => {}
        }
        cur = next;
    }
    out
}
