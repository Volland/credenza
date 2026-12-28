//! The mailbox through the facade (m2-mailbox task 7.1, design "Rust shape"): the owner's own
//! store runs `cz_mailbox::Mailbox` as host `core`, for the owner (`grant` `None`) or the grantee
//! of `grant`, under the store's grants and revocations composed over `inputs`.
//!
//! Like the records API, arguments and results are JSON in the `cz-model` mailbox encoding, in JCS
//! form: a filter `{"protocol"?, "sender"?}`, an ack target `{"t":"one","h":..}` or
//! `{"t":"upTo","seq":..}`, and a reply `{"t":"entries","es":[..]}`, `{"t":"acked","n":..}`,
//! `{"t":"leased","expires":..}`, `{"t":"released"}` or `{"t":"error","rule":..}`. A grant the
//! store does not hold answers `{"t":"error","rule":"no-authority"}`.

use cz_mailbox::{Mailbox, Settings};
use cz_model::mailbox::{AckTarget, Op, PullFilter, Reply};
use cz_model::{Grant, State};
use cz_protocol::Installed;

use crate::CredenzaError;
use crate::store::{Inputs, Store};

/// The rule of an operation under a grant the store does not hold.
pub const NO_AUTHORITY: &str = "no-authority";

fn node_ms(now_ms: i64) -> Result<u64, CredenzaError> {
    u64::try_from(now_ms)
        .map_err(|_| CredenzaError::DecodeError(format!("{now_ms} is not a node time")))
}

fn jcs<T: serde::Serialize>(v: &T) -> Result<String, CredenzaError> {
    let value = serde_json::to_value(v).map_err(|e| CredenzaError::InternalError(e.to_string()))?;
    let bytes = cz_crypto::jcs::canonicalize_value(&value)?;
    String::from_utf8(bytes).map_err(|e| CredenzaError::InternalError(e.to_string()))
}

fn filter_of(filter_json: &str) -> Result<PullFilter, CredenzaError> {
    match filter_json.trim() {
        "" | "null" => Ok(PullFilter::default()),
        f => {
            serde_json::from_str(f).map_err(|e| CredenzaError::DecodeError(format!("filter: {e}")))
        }
    }
}

fn no_authority() -> Reply {
    Reply::Error {
        rule: NO_AUTHORITY.to_string(),
    }
}

/// Who acts: the owner, or the grantee of `grant` with that grant.
enum Actor {
    Owner(String),
    Grantee(String, Box<Grant>),
    Unknown,
}

impl Actor {
    fn who(&self) -> &str {
        match self {
            Actor::Owner(v) | Actor::Grantee(v, _) => v,
            Actor::Unknown => "",
        }
    }

    fn grant(&self) -> Option<&Grant> {
        match self {
            Actor::Grantee(_, g) => Some(g.as_ref()),
            _ => None,
        }
    }
}

impl Store {
    /// Runs `f` on the store's mailbox (host `core`) with the decision state at `now_ms` and the
    /// actor `grant` names.
    fn with_mailbox<R>(
        &self,
        grant: Option<&str>,
        inputs: Option<&Inputs>,
        now_ms: i64,
        f: impl FnOnce(&Mailbox<'_>, &State, &Actor, u64) -> Result<R, CredenzaError>,
    ) -> Result<R, CredenzaError> {
        let at = node_ms(now_ms)?;
        let state = self.authz_state(inputs, now_ms)?;
        let actor = match grant {
            None => Actor::Owner(self.owner_vid()),
            Some(id) => match state.grants.iter().find(|g| g.id == id) {
                Some(g) => Actor::Grantee(g.grantee.clone(), Box::new(g.clone())),
                None => Actor::Unknown,
            },
        };
        let store = self.owner_store();
        let installed = Installed::load(store)?;
        let mb = Mailbox::new(store, &installed, Settings::core());
        f(&mb, &state, &actor, at)
    }

    /// Applies `op` (built for the actor) unless the actor's grant is unknown, as JCS.
    fn mailbox_op(
        &self,
        grant: Option<&str>,
        inputs: Option<&Inputs>,
        now_ms: i64,
        op: impl FnOnce(&Actor, u64) -> Op,
    ) -> Result<String, CredenzaError> {
        let reply = self.with_mailbox(grant, inputs, now_ms, |mb, s, actor, at| {
            if matches!(actor, Actor::Unknown) {
                return Ok(no_authority());
            }
            Ok(mb.apply(s, &op(actor, at))?)
        })?;
        jcs(&reply)
    }

    /// The mailbox entries after `cursor` that the owner (`grant` `None`) or the grantee of
    /// `grant` may pull and `filter_json` matches, at most `limit`, as `{"t":"entries","es":[..]}`.
    // @tg: implements:: [[openspec:language-bindings#Same API in every language]] {note: "mailbox_pull (m2-mailbox 7.1)"}
    pub fn mailbox_pull(
        &self,
        cursor: u64,
        filter_json: &str,
        limit: u64,
        grant: Option<&str>,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<String, CredenzaError> {
        let f = filter_of(filter_json)?;
        self.mailbox_op(grant, inputs, now_ms, |a, at| Op::Pull {
            who: a.who().to_string(),
            g: a.grant().cloned(),
            cursor,
            f,
            limit,
            at,
        })
    }

    /// Acks `target_json` (`{"t":"one","h":..}` or `{"t":"upTo","seq":..}`) as the owner or the
    /// grantee of `grant`: `{"t":"acked","n":..}` with how many entries it newly acked.
    // @tg: implements:: [[openspec:language-bindings#Same API in every language]] {note: "mailbox_ack (m2-mailbox 7.1)"}
    pub fn mailbox_ack(
        &self,
        target_json: &str,
        grant: Option<&str>,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<String, CredenzaError> {
        let target: AckTarget = serde_json::from_str(target_json)
            .map_err(|e| CredenzaError::DecodeError(format!("ack target: {e}")))?;
        self.mailbox_op(grant, inputs, now_ms, |a, at| Op::Ack {
            who: a.who().to_string(),
            g: a.grant().cloned(),
            target,
            at,
        })
    }

    /// Claims entry `hash` for `duration_ms` (capped at the mailbox's `maxLease`) as the owner or
    /// the grantee of `grant`: `{"t":"leased","expires":..}`, or an error such as `lease-held`.
    // @tg: implements:: [[openspec:language-bindings#Same API in every language]] {note: "mailbox_claim (m2-mailbox 7.1)"}
    pub fn mailbox_claim(
        &self,
        hash: &str,
        duration_ms: u64,
        grant: Option<&str>,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<String, CredenzaError> {
        self.mailbox_op(grant, inputs, now_ms, |a, at| Op::Claim {
            who: a.who().to_string(),
            g: a.grant().cloned(),
            h: hash.to_string(),
            dur: duration_ms,
            at,
        })
    }

    /// Releases the caller's lease on entry `hash`: `{"t":"released"}`.
    // @tg: implements:: [[openspec:language-bindings#Same API in every language]] {note: "mailbox_release (m2-mailbox 7.1)"}
    pub fn mailbox_release(
        &self,
        hash: &str,
        grant: Option<&str>,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<String, CredenzaError> {
        self.mailbox_op(grant, inputs, now_ms, |a, at| Op::Release {
            who: a.who().to_string(),
            h: hash.to_string(),
            at,
        })
    }

    /// What a subscription after `cursor` with `filter_json` delivers now to the owner or the
    /// grantee of `grant`: `{"entries":[..],"ended":null}`, or `"ended":"grant-revoked"` once the
    /// grant's chain is revoked. The host calls it again after each commit with the last sequence
    /// it delivered.
    // @tg: implements:: [[openspec:language-bindings#Same API in every language]] {note: "mailbox_subscribe (m2-mailbox 7.1)"}
    pub fn mailbox_subscribe(
        &self,
        cursor: u64,
        filter_json: &str,
        grant: Option<&str>,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<String, CredenzaError> {
        let f = filter_of(filter_json)?;
        self.with_mailbox(grant, inputs, now_ms, |mb, s, actor, at| {
            if matches!(actor, Actor::Unknown) {
                return jcs(&no_authority());
            }
            let d = mb.subscribe_from(s, actor.who(), actor.grant(), cursor, &f, at)?;
            jcs(&serde_json::json!({"entries": d.entries, "ended": d.ended}))
        })
    }

    /// The reply payload to the mailbox operation `payload` from the TSP sender `sender` at
    /// `now_ms`, under the store's state composed over `inputs` (host `core`).
    pub(crate) fn mailbox_reply(
        &self,
        sender: &str,
        payload: &[u8],
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<Vec<u8>, CredenzaError> {
        let at = node_ms(now_ms)?;
        let state = self.authz_state(inputs, now_ms)?;
        let store = self.owner_store();
        let installed = Installed::load(store)?;
        let mb = Mailbox::new(store, &installed, Settings::core());
        Ok(mb.handle_payload(&state, sender, payload, at)?)
    }
}
