//! Importing a change set (design D1–D3): the gate, the refusals in the Lean order, and the merge.
//! Mirrors `Credenza.Sync` ("Gate" and "Merge") definition by definition; pure, so a refusal
//! returns before anything changes and the merge is one step of the cursor and the statements.

use alloc::vec::Vec;
use cz_model::sync::{ChangeSet, ErasureReq, Merged, Origin, Part, Side, Stmt};
use cz_model::{Hash, Time};

use crate::partition::{allowed_from, peer_origin};

/// Why a change set was refused: the Lean `refused` rule ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyncRefusal {
    DelegationRevoked,
    UnknownPeer,
    UntrustedSigner,
    BundleSignature,
    CursorGap,
    OwnerCustody,
    ForbiddenPart,
    IngestCheck,
}

impl SyncRefusal {
    /// The rule id the model and the oracle use.
    #[must_use]
    pub const fn rule(self) -> &'static str {
        match self {
            Self::DelegationRevoked => "sync/delegation-revoked",
            Self::UnknownPeer => "sync/unknown-peer",
            Self::UntrustedSigner => "sync/untrusted-signer",
            Self::BundleSignature => "sync/bundle-signature",
            Self::CursorGap => "sync/cursor-gap",
            Self::OwnerCustody => "sync/owner-custody",
            Self::ForbiddenPart => "sync/forbidden-part",
            Self::IngestCheck => "sync/ingest-check",
        }
    }
}

/// `ingestOk`: the receiver's compiled ingest rules (D2) would not refuse the statement's graph.
#[must_use]
pub fn ingest_ok(sd: &Side, st: &Stmt) -> bool {
    !sd.bad_graphs.contains(&st.graph)
}

/// `gateOpen`: the owner's node delegation chain is valid at node time `t`, by the M0 chain rules.
// @tg: implements:: [[openspec:owner-sync#Revoked node delegation stops sync]]
#[must_use]
pub fn gate_open(sd: &Side, t: Time) -> bool {
    cz_authz::chain::resolve(&sd.authz, &sd.delegation)
        .is_some_and(|c| cz_authz::chain::links_ok(&sd.authz, t, &c))
}

/// `Side.revokeDelegation`: record the revocation of the delegation at node time `tr`.
#[must_use]
pub fn revoke_delegation(sd: &Side, tr: Time) -> Side {
    let mut out = sd.clone();
    out.authz.revoked.insert(0, (sd.delegation.clone(), tr));
    out
}

/// `freshStmts`: the statements whose sid is not in `known`, once each, in order.
#[must_use]
pub fn fresh_stmts(known: &[Hash], sts: &[Stmt]) -> Vec<Stmt> {
    let mut seen: Vec<&Hash> = known.iter().collect();
    let mut out = Vec::new();
    for st in sts {
        if !seen.contains(&&st.sid) {
            seen.push(&st.sid);
            out.push(st.clone());
        }
    }
    out
}

/// `mergeLog`: the log followed by the requests it does not hold.
#[must_use]
pub fn merge_log(log: &[ErasureReq], es: &[ErasureReq]) -> Vec<ErasureReq> {
    let mut out = log.to_vec();
    out.extend(es.iter().filter(|e| !log.contains(e)).cloned());
    out
}

// @tg: implements:: [[openspec:owner-sync#Merge preserves valid time and origin]]
// @tg: implements:: [[openspec:owner-sync#Sync replays are idempotent]]
/// `merge`: add the statements whose sid is new at the receiver's node time `t`, keep their valid
/// time, link them to the bundle, and advance the cursor, all in one step.
#[must_use]
pub fn merge(sd: &Side, cs: &ChangeSet, t: Time) -> Side {
    let known: Vec<Hash> = sd.stmts.iter().map(|m| m.stmt.sid.clone()).collect();
    let fresh = fresh_stmts(&known, &cs.stmts);
    let mut out = sd.clone();
    if !fresh.is_empty() {
        out.last = sd.last.max(t);
    }
    out.stmts.extend(fresh.into_iter().map(|stmt| Merged {
        stmt,
        local_tx: t,
        bundle: cs.bundle.clone(),
    }));
    out.cursor_in = sd.cursor_in.max(cs.upto);
    out.erasure_log = merge_log(&sd.erasure_log, &cs.erasures);
    out
}

/// `mergeAll`: merge a sequence of change sets, in order, at node time `t`.
#[must_use]
pub fn merge_all(sd: &Side, t: Time, css: &[ChangeSet]) -> Side {
    css.iter().fold(sd.clone(), |acc, c| merge(&acc, c, t))
}

// @tg: implements:: [[openspec:owner-sync#Import trusts exactly the peer's key]]
// @tg: implements:: [[openspec:owner-sync#Merged statements pass the ingest checks]]
/// `importCS`: the refusals in the design's order; the merge runs only when every check passes.
///
/// # Errors
/// The first failing check, as [`SyncRefusal`].
// @tg: implements:: [[openspec:owner-sync#Sync cursors advance only on committed merge]]
pub fn import_cs(sd: &Side, cs: &ChangeSet, t: Time) -> Result<Side, SyncRefusal> {
    if !gate_open(sd, t) {
        return Err(SyncRefusal::DelegationRevoked);
    }
    if cs.sender != sd.peer {
        return Err(SyncRefusal::UnknownPeer);
    }
    if cs.signer != sd.peer || cs.key_at != sd.peer_key {
        return Err(SyncRefusal::UntrustedSigner);
    }
    if !cs.sig_ok {
        return Err(SyncRefusal::BundleSignature);
    }
    if sd.cursor_in < cs.since {
        return Err(SyncRefusal::CursorGap);
    }
    if sd.role == Origin::Node && cs.stmts.iter().any(|s| s.part == Part::OwnerRecord) {
        return Err(SyncRefusal::OwnerCustody);
    }
    if cs
        .stmts
        .iter()
        .any(|s| !allowed_from(peer_origin(sd), s.part))
    {
        return Err(SyncRefusal::ForbiddenPart);
    }
    if cs.stmts.iter().any(|s| !ingest_ok(sd, s)) {
        return Err(SyncRefusal::IngestCheck);
    }
    Ok(merge(sd, cs, t))
}

/// `importCSState`: the side after the import, unchanged when refused.
#[must_use]
pub fn import_cs_state(sd: &Side, cs: &ChangeSet, t: Time) -> Side {
    import_cs(sd, cs, t).unwrap_or_else(|_| sd.clone())
}
