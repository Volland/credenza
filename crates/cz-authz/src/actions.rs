//! Protocol action rules (Lean `Credenza.Authz.Actions`).

use cz_model::{ActionRule, Message, Record, State, TypeRule, Who};

pub fn find_record<'a>(rs: &'a [Record], id: &str) -> Option<&'a Record> {
    rs.iter().find(|r| r.id == id)
}

/// `ancestorAt`: follow `parent` links with fuel `m.path.len()` and return the first ancestor at
/// path `anc`.
pub fn ancestor_at<'a>(
    s: &'a State,
    m: &Message,
    anc: &[alloc::string::String],
) -> Option<&'a Record> {
    let mut fuel = m.path.len();
    let mut cur = m.parent.as_deref();
    loop {
        if fuel == 0 {
            return None;
        }
        fuel -= 1;
        let pid = cur?;
        let r = find_record(&s.records, pid)?;
        if r.path == anc {
            return Some(r);
        }
        cur = r.parent.as_deref();
    }
}

/// `whoMatches`.
// @tg: implements:: [[openspec:authorization-model#Protocol action rules match]]
pub fn who_matches(s: &State, m: &Message, who: &Who) -> bool {
    match who {
        Who::Anyone => true,
        Who::Author { anc } => ancestor_at(s, m, anc).is_some_and(|r| r.author == m.author),
        Who::Recipient { anc } => {
            ancestor_at(s, m, anc).is_some_and(|r| r.recipient.as_ref() == Some(&m.author))
        }
        Who::Role { path } => s.records.iter().any(|r| {
            r.protocol == m.protocol && r.path == *path && r.recipient.as_ref() == Some(&m.author)
        }),
    }
}

/// `ruleMatches`.
pub fn rule_matches(s: &State, m: &Message, ar: &ActionRule) -> bool {
    ar.can.contains(&m.action) && who_matches(s, m, &ar.who)
}

/// `firstActionMatch`: the least index of a matching action rule.
pub fn first_action_match(s: &State, t: &TypeRule, m: &Message) -> Option<u64> {
    t.actions
        .iter()
        .position(|ar| rule_matches(s, m, ar))
        .and_then(|i| u64::try_from(i).ok())
}
