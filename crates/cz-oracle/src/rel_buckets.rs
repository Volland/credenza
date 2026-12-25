//! Coverage buckets of the relationship kinds (`lean/oracle/kinds.toml`, m2-relay-relationships
//! task 4.1), as the registry's comments define them, computed with the Rust machine on the case
//! (both sides agreed on the result before buckets are counted).

use cz_model::relationship::{Actor, Book, Event, Mode, RState};
use cz_model::{Decision, Message, Time};
use cz_relationship::machine::{
    entry_of, live, peer_of, rule_of, state_name, state_of, step as rstep,
};

fn mode_name(m: &Mode) -> &'static str {
    match m {
        Mode::Auto => "auto",
        Mode::VpGated { .. } => "vpGated",
        Mode::OwnerApproved => "ownerApproved",
    }
}

fn host_name(h: Actor) -> &'static str {
    match h {
        Actor::Owner => "owner",
        Actor::Node => "node",
    }
}

/// The buckets of one step of `e` on `b`.
pub fn step(b: &Book, h: Actor, t: Time, e: &Event) -> Vec<String> {
    let (after, r) = rstep(b, h, t, e);
    let p = peer_of(e);
    let prior = state_of(b, p);
    let mut out = vec![
        format!("mode:{}", mode_name(&b.mode)),
        format!("host:{}", host_name(h)),
    ];
    if let Some(rule) = rule_of(&r) {
        out.push(format!("ignore:{rule}"));
    } else {
        let row = match e {
            Event::Request { .. } => Some(format!("request:{}", state_name(prior))),
            Event::RecvRequest { outer: None, .. } => Some(if prior == RState::Requested {
                "recvRequest:crossed".to_string()
            } else {
                format!("recvRequest:fresh:{}", state_name(state_of(&after, p)))
            }),
            Event::RecvRequest { outer: Some(_), .. } => {
                Some(format!("recvRequest:nested:{}", state_name(prior)))
            }
            Event::RecvAccept { .. } => Some(format!("recvAccept:{}", state_name(prior))),
            Event::Approve { by, .. } => Some(format!("approve:{}", host_name(*by))),
            Event::Decline { .. } => Some(format!("decline:{}", state_name(prior))),
            Event::Cancel { .. } if live(prior) => Some(format!("cancel:{}", state_name(prior))),
            Event::RecvCancel { .. } if live(prior) => {
                Some(format!("recvCancel:{}", state_name(prior)))
            }
            Event::Block { .. } => Some(if live(prior) {
                format!("block:{}", state_name(prior))
            } else {
                "block:idle".to_string()
            }),
            Event::Unblock { .. } => Some("unblock:idle".to_string()),
            _ => None,
        };
        out.extend(row.map(|r| format!("row:{r}")));
        let cascade = matches!(
            e,
            Event::Cancel { .. } | Event::RecvCancel { .. } | Event::Block { .. }
        ) && b.entries.iter().any(|(w, _)| {
            w != p
                && entry_of(b, w).outer.as_deref() == Some(p.as_str())
                && state_of(b, w) != state_of(&after, w)
        });
        if cascade {
            out.push("row:cancel:cascade".to_string());
        }
    }
    if let Event::RecvRequest {
        vp_ok, outer: None, ..
    } = e
    {
        out.push(
            match vp_ok {
                None => "vp:none",
                Some(false) => "vp:false",
                Some(true) => "vp:true",
            }
            .to_string(),
        );
    }
    if matches!(
        e,
        Event::Request { .. } | Event::RecvRequest { outer: None, .. }
    ) && prior == RState::Declined
        && let Some(d) = entry_of(b, p).declined_at
    {
        let end = u128::from(d) + u128::from(b.cooldown);
        let t = u128::from(t);
        out.push(
            if t < end {
                "cooldown:inside"
            } else if t == end {
                "cooldown:boundary"
            } else {
                "cooldown:past"
            }
            .to_string(),
        );
    }
    out
}

/// The buckets of a trace: those of each step, its length, repeated events, nesting and the final
/// accepted set.
pub fn trace(b: &Book, h: Actor, events: &[(Time, Event)]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = b.clone();
    let mut nested = false;
    for (t, e) in events {
        nested |= cur.entries.iter().any(|(_, en)| en.outer.is_some());
        out.extend(step(&cur, h, *t, e));
        cur = rstep(&cur, h, *t, e).0;
    }
    nested |= cur.entries.iter().any(|(_, en)| en.outer.is_some());
    out.push(
        match events.len() {
            0 | 1 => "len:1",
            2..=5 => "len:short",
            _ => "len:long",
        }
        .to_string(),
    );
    if events.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
        out.push("dup:yes".to_string());
    }
    if nested {
        out.push("nested:yes".to_string());
    }
    out.push(
        if cz_relationship::accepted(&cur).is_empty() {
            "accepted:empty"
        } else {
            "accepted:some"
        }
        .to_string(),
    );
    out.sort();
    out.dedup();
    out
}

/// The buckets of an admission: the sender's state in the book and the decision.
pub fn admission(b: &Book, m: &Message, d: &Decision) -> Vec<String> {
    let sender = if m.sender == b.owner {
        "owner".to_string()
    } else {
        state_name(state_of(b, &m.sender)).to_string()
    };
    let decision = match d {
        Decision::Admit { .. } => "decision:admit".to_string(),
        Decision::Refuse { rule, .. } => format!("decision:refuse:{rule}"),
    };
    vec![format!("sender:{sender}"), decision]
}
