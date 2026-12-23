//! The policy compiler (design D18): a [`PolicyDocument`] to one M0 `Policy` (rules in document
//! order) plus the settings, post-admission effects and predicate parameters beside it.
//!
//! The language is deny-only: `envelope` and `admission` rules refuse when their `deny`
//! condition holds, `post` rules apply an effect when their `when` condition holds and never
//! refuse. Conditions mirror the Lean `Cond` constructors; predicates come from the [`Catalogue`].

use std::collections::BTreeSet;

use cz_model::{Action, Cond, Hash, Policy, Rule, Stage, Subject, Vid};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::catalogue::Catalogue;
use crate::document::PolicyDocument;
use crate::{POLICY_CONTEXT, POLICY_TYPE};

/// Why a policy did not compile (the `reason` of [`PolicyCompileError`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    /// Two rules share an id.
    DuplicateId,
    /// A condition names a predicate outside the catalogue.
    UnknownPredicate,
    /// A rule's stage is not `envelope`, `admission` or `post`.
    UnknownStage,
    /// An envelope rule looks inside the sealed payload (`Policy.wf` fails).
    NotEnvelopeObservable,
    /// An `allow`, `grant` or `override` construct.
    AllowNotSupported,
    /// A post effect other than a retention override or a notification (e.g. `forward`).
    UnsupportedEffect,
    /// A retention override that lengthens the protocol's retention.
    RetentionLengthened,
    /// Anything else that is not a policy document: wrong context or type, unknown field, wrong
    /// value type, empty id, missing condition, bad duration.
    Malformed,
}

impl Reason {
    /// The reason as policy refusals and the spec name it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Reason::DuplicateId => "duplicate-id",
            Reason::UnknownPredicate => "unknown-predicate",
            Reason::UnknownStage => "unknown-stage",
            Reason::NotEnvelopeObservable => "not-envelope-observable",
            Reason::AllowNotSupported => "allow-not-supported",
            Reason::UnsupportedEffect => "unsupported-effect",
            Reason::RetentionLengthened => "retention-lengthened",
            Reason::Malformed => "malformed",
        }
    }
}

impl core::fmt::Display for Reason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A policy that did not compile: the rule (empty for the document itself) and the reason. A
/// record carrying it is refused with rule `policy-invalid`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("policy rule `{rule}`: {reason} ({detail})")]
pub struct PolicyCompileError {
    pub rule: String,
    pub reason: Reason,
    pub detail: String,
}

impl PolicyCompileError {
    pub(crate) fn new(rule: &str, reason: Reason, detail: impl Into<String>) -> Self {
        PolicyCompileError {
            rule: rule.to_string(),
            reason,
            detail: detail.into(),
        }
    }

    pub(crate) fn document(reason: Reason, detail: impl Into<String>) -> Self {
        PolicyCompileError::new("", reason, detail)
    }
}

/// How relationship requests are accepted (design D24).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Mode {
    /// Every request is accepted.
    Auto,
    /// A request is accepted when it presents a VP for which the predicate does not hold.
    VpGated { predicate: String },
    /// The owner approves each request.
    OwnerApproved,
}

/// The relationship and delegation settings of a compiled policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub mode: Mode,
    /// Takes effect only when the node delegation grant includes `process` on
    /// `credenza:relationships`.
    pub node_may_accept: bool,
    /// Milliseconds of node time.
    pub cooldown: u64,
    /// The chain-depth bound, `State.maxDepth`.
    pub max_depth: u64,
}

/// The empty policy's relationship cooldown: 24 h of node time.
pub const DEFAULT_COOLDOWN_MS: u64 = 86_400_000;
/// The empty policy's chain-depth bound.
pub const DEFAULT_MAX_DEPTH: u64 = 3;

impl Default for Settings {
    /// The empty policy's settings: `ownerApproved`, `nodeMayAccept false`, 24 h, depth 3.
    // @tg: implements:: [[openspec:policy-records#Policy sets relationship and delegation settings]] {note: "defaults"}
    fn default() -> Self {
        Settings {
            mode: Mode::OwnerApproved,
            node_may_accept: false,
            cooldown: DEFAULT_COOLDOWN_MS,
            max_depth: DEFAULT_MAX_DEPTH,
        }
    }
}

/// A sliding per-sender rate window (design D22).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rate {
    pub count: u64,
    pub window_ms: u64,
}

/// The parameters of the envelope predicates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Limits {
    pub max_envelope_bytes: Option<u64>,
    pub rate: Option<Rate>,
    pub quota_bytes: Option<u64>,
}

/// What a retention override keeps: always shorter than `forever`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Keep {
    /// Expires this many milliseconds of node time after receipt.
    Ttl { ms: u64 },
    /// Expires when acknowledged.
    UntilAck,
}

/// A protocol type's retention, as the compiler compares overrides with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum TypeRetention {
    Forever,
    Ttl { ms: u64 },
    UntilAck,
}

impl Keep {
    /// Whether keeping `self` never keeps content longer than `base` (design D21): `forever` →
    /// anything, a TTL → a TTL no longer, `until-ack` → `until-ack`.
    pub fn shortens(self, base: TypeRetention) -> bool {
        match (base, self) {
            (TypeRetention::Forever, _) | (TypeRetention::UntilAck, Keep::UntilAck) => true,
            (TypeRetention::Ttl { ms: b }, Keep::Ttl { ms: a }) => a <= b,
            (TypeRetention::Ttl { .. }, Keep::UntilAck)
            | (TypeRetention::UntilAck, Keep::Ttl { .. }) => false,
        }
    }
}

/// A post-stage retention override for the matching records of one protocol (or one type).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionOverride {
    pub protocol: Hash,
    /// One type; `None` means every type of the protocol.
    pub path: Option<Vec<String>>,
    pub keep: Keep,
}

/// What a post rule does: the only two effects of v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Effect {
    Retention(RetentionOverride),
    /// A content-free wake token to the owner (adr:0020 push exemption).
    Notify,
}

/// A compiled post rule: its id, when it applies, and its effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostRule {
    pub id: String,
    pub when: Cond,
    pub effect: Effect,
}

/// A compiled policy: the M0 `Policy` `decide` takes, and what the core needs beside it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompiledPolicy {
    /// Every rule in document order; a post rule's `deny` is its `when` (it never refuses).
    pub policy: Policy,
    pub post: Vec<PostRule>,
    pub settings: Settings,
    pub trusted_issuers: Vec<Vid>,
    pub blocked: Vec<Vid>,
    pub limits: Limits,
}

impl CompiledPolicy {
    /// The empty policy (design D24): no rule, default settings.
    // @tg: implements:: [[openspec:policy-records#Absent policy is the empty policy]]
    pub fn empty() -> CompiledPolicy {
        CompiledPolicy {
            policy: Vec::new(),
            post: Vec::new(),
            settings: Settings::default(),
            trusted_issuers: Vec::new(),
            blocked: Vec::new(),
            limits: Limits::default(),
        }
    }

    /// M0 rules as they are, with the default settings (corpus replays).
    pub fn from_model(policy: Policy) -> CompiledPolicy {
        CompiledPolicy {
            policy,
            ..CompiledPolicy::empty()
        }
    }

    /// Every `(predicate, subject)` the policy's conditions name, de-duplicated, in order.
    pub fn facts_used(&self) -> Vec<(String, Subject)> {
        let mut out: Vec<(String, Subject)> = Vec::new();
        for r in &self.policy {
            collect_facts(&r.deny, &mut out);
        }
        out
    }

    /// The `(predicate, subject)` pairs named by rules of stage `st`.
    pub fn facts_used_at(&self, st: Stage) -> Vec<(String, Subject)> {
        let mut out: Vec<(String, Subject)> = Vec::new();
        for r in self.policy.iter().filter(|r| r.stage == st) {
            collect_facts(&r.deny, &mut out);
        }
        out
    }

    /// The first rule, in document order, whose condition names `predicate`.
    pub fn rule_using(&self, predicate: &str) -> Option<&Rule> {
        self.policy.iter().find(|r| {
            let mut v = Vec::new();
            collect_facts(&r.deny, &mut v);
            v.iter().any(|(p, _)| p == predicate)
        })
    }
}

/// Appends the facts `c` names to `out`, skipping duplicates.
pub fn collect_facts(c: &Cond, out: &mut Vec<(String, Subject)>) {
    match c {
        Cond::Fact { pred, who } => {
            if !out.iter().any(|(p, w)| p == pred && w == who) {
                out.push((pred.clone(), *who));
            }
        }
        Cond::Not { c } => collect_facts(c, out),
        Cond::And { a, b } | Cond::Or { a, b } => {
            collect_facts(a, out);
            collect_facts(b, out);
        }
        Cond::Always | Cond::SenderIn { .. } | Cond::ProtocolIs { .. } | Cond::ActionIs { .. } => {}
    }
}

/// The retention of protocol types, for checking that overrides only shorten.
pub trait RetentionLookup {
    /// The retentions of the types an override of `protocol` (and `path`, if given) matches;
    /// empty when the protocol is unknown.
    fn retentions(&self, protocol: &str, path: Option<&[String]>) -> Vec<TypeRetention>;
}

/// No protocol known: overrides are accepted here and applied only where they shorten.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoProtocols;

impl RetentionLookup for NoProtocols {
    fn retentions(&self, _protocol: &str, _path: Option<&[String]>) -> Vec<TypeRetention> {
        Vec::new()
    }
}

/// `wf` with the built-in catalogue.
pub fn wf(p: &[Rule]) -> bool {
    wf_in(p, &Catalogue::builtin())
}

/// The Rust refinement of the Lean `Policy.wf` (design D26): `Policy.wf` holds (every envelope
/// rule is envelope-observable) and every predicate an envelope rule names is an envelope
/// predicate of the catalogue. `wf_in p c` implies `cz_authz::cond::policy_wf p`.
// @tg: implements:: [[openspec:policy-records#Envelope rules must be envelope-observable]]
pub fn wf_in(p: &[Rule], cat: &Catalogue) -> bool {
    cz_authz::cond::policy_wf(p)
        && p.iter().filter(|r| r.stage == Stage::Envelope).all(|r| {
            let mut v = Vec::new();
            collect_facts(&r.deny, &mut v);
            v.iter().all(|(pred, _)| cat.is_envelope(pred))
        })
}

/// Compiles a policy document with no protocol retentions known (see [`compile_with`]).
///
/// # Errors
///
/// [`PolicyCompileError`] naming the first offending rule and its reason.
pub fn compile(
    doc: &PolicyDocument,
    cat: &Catalogue,
) -> Result<CompiledPolicy, PolicyCompileError> {
    compile_with(doc, cat, &NoProtocols)
}

/// The M0 rules of a document before the envelope-observability check (seeded non-wf documents
/// and the Lean comparison of `Policy.wf` use it).
///
/// # Errors
///
/// Every compile error except `not-envelope-observable`.
pub fn lower(doc: &PolicyDocument, cat: &Catalogue) -> Result<Policy, PolicyCompileError> {
    Ok(compile_inner(doc, cat, &NoProtocols, false)?.policy)
}

/// Compiles a policy document: rules in document order, each with a unique id, a stage and a
/// condition over catalogue predicates; envelope rules envelope-observable; post effects limited
/// to retention overrides that shorten (`lookup` gives each protocol type's retention) and
/// notifications; settings at their defaults unless written.
///
/// # Errors
///
/// [`PolicyCompileError`] naming the first offending rule (document order) and its reason.
// @tg: implements:: [[openspec:policy-records#Policy compiles to the model policy]]
// @tg: implements:: [[openspec:policy-records#Policy has no allow rules]]
pub fn compile_with(
    doc: &PolicyDocument,
    cat: &Catalogue,
    lookup: &dyn RetentionLookup,
) -> Result<CompiledPolicy, PolicyCompileError> {
    let c = compile_inner(doc, cat, lookup, true)?;
    if !wf_in(&c.policy, cat) {
        return Err(PolicyCompileError::document(
            Reason::NotEnvelopeObservable,
            "policy is not well-formed",
        ));
    }
    Ok(c)
}

fn compile_inner(
    doc: &PolicyDocument,
    cat: &Catalogue,
    lookup: &dyn RetentionLookup,
    check_wf: bool,
) -> Result<CompiledPolicy, PolicyCompileError> {
    if !doc.context_ok() {
        return Err(PolicyCompileError::document(
            Reason::Malformed,
            format!("@context must be {POLICY_CONTEXT}"),
        ));
    }
    if doc.type_ != POLICY_TYPE {
        return Err(PolicyCompileError::document(
            Reason::Malformed,
            format!("type must be {POLICY_TYPE}"),
        ));
    }
    if doc.allow.is_some() || doc.grant.is_some() || doc.override_.is_some() {
        return Err(PolicyCompileError::document(
            Reason::AllowNotSupported,
            "the policy language has only deny rules",
        ));
    }
    let mut ids: BTreeSet<&str> = BTreeSet::new();
    let mut policy: Policy = Vec::new();
    let mut post: Vec<PostRule> = Vec::new();
    for r in &doc.rules {
        let id = r.id.as_str();
        let err = |reason, detail: &str| PolicyCompileError::new(id, reason, detail);
        if r.allow.is_some() || r.grant.is_some() || r.override_.is_some() {
            return Err(err(
                Reason::AllowNotSupported,
                "the policy language has only deny rules",
            ));
        }
        if id.is_empty() {
            return Err(err(Reason::Malformed, "empty rule id"));
        }
        if !ids.insert(id) {
            return Err(err(Reason::DuplicateId, "rule id used twice"));
        }
        let stage = match r.stage.as_str() {
            "envelope" => Stage::Envelope,
            "admission" => Stage::Admission,
            "post" => Stage::Post,
            other => return Err(err(Reason::UnknownStage, other)),
        };
        if stage == Stage::Post {
            if r.deny.is_some() {
                return Err(err(
                    Reason::Malformed,
                    "a post rule never refuses: use `when`",
                ));
            }
            let when = r
                .when
                .as_ref()
                .ok_or_else(|| err(Reason::Malformed, "a post rule needs `when`"))?;
            let when = parse_cond(id, when, cat, 0)?;
            let effect = r
                .effect
                .as_ref()
                .ok_or_else(|| err(Reason::Malformed, "a post rule needs `effect`"))?;
            let effect = parse_effect(id, effect, lookup)?;
            policy.push(Rule {
                id: id.to_string(),
                stage,
                deny: when.clone(),
            });
            post.push(PostRule {
                id: id.to_string(),
                when,
                effect,
            });
        } else {
            if r.effect.is_some() {
                return Err(err(
                    Reason::UnsupportedEffect,
                    "only post rules have effects",
                ));
            }
            if r.when.is_some() {
                return Err(err(
                    Reason::Malformed,
                    "a deny rule uses `deny`, not `when`",
                ));
            }
            let deny = r
                .deny
                .as_ref()
                .ok_or_else(|| err(Reason::Malformed, "a deny rule needs `deny`"))?;
            let deny = parse_cond(id, deny, cat, 0)?;
            let rule = Rule {
                id: id.to_string(),
                stage,
                deny,
            };
            if check_wf && stage == Stage::Envelope && !wf_in(core::slice::from_ref(&rule), cat) {
                return Err(err(
                    Reason::NotEnvelopeObservable,
                    "an envelope rule may use only always, senderIn, envelope facts about the sender, not, and, or",
                ));
            }
            policy.push(rule);
        }
    }
    let settings = settings(doc, cat)?;
    let limits = limits(doc)?;
    Ok(CompiledPolicy {
        policy,
        post,
        settings,
        trusted_issuers: doc.trusted_issuers.clone(),
        blocked: doc.blocked.clone(),
        limits,
    })
}

/// Conditions nest at most this deep.
pub const MAX_COND_DEPTH: usize = 32;

fn one_key(m: &Map<String, Value>) -> Option<(&str, &Value)> {
    let mut it = m.iter();
    match (it.next(), it.next()) {
        (Some((k, v)), None) => Some((k.as_str(), v)),
        _ => None,
    }
}

fn strings(v: &Value) -> Option<Vec<String>> {
    v.as_array()?
        .iter()
        .map(|x| x.as_str().map(str::to_string))
        .collect()
}

/// A condition as written, to the model's `Cond`:
/// `"always"`, `{"senderIn": [vid]}`, `{"protocolIs": hash}`, `{"actionIs": action}`,
/// `{"fact": {"pred": name, "who": "sender"|"author"}}`, `{"not": c}`, `{"and": [c, ...]}`,
/// `{"or": [c, ...]}` (n-ary, folded to the right).
fn parse_cond(
    rule: &str,
    v: &Value,
    cat: &Catalogue,
    depth: usize,
) -> Result<Cond, PolicyCompileError> {
    let bad = |detail: &str| PolicyCompileError::new(rule, Reason::Malformed, detail);
    if depth > MAX_COND_DEPTH {
        return Err(bad("condition nests too deep"));
    }
    if v.as_str() == Some("always") {
        return Ok(Cond::Always);
    }
    let Some((k, x)) = v.as_object().and_then(one_key) else {
        return Err(bad(
            "a condition is \"always\" or an object with one constructor",
        ));
    };
    match k {
        "always" if x == &Value::Bool(true) => Ok(Cond::Always),
        "senderIn" => Ok(Cond::SenderIn {
            vs: strings(x).ok_or_else(|| bad("senderIn takes an array of VIDs"))?,
        }),
        "protocolIs" => Ok(Cond::ProtocolIs {
            h: x.as_str()
                .ok_or_else(|| bad("protocolIs takes a protocol hash"))?
                .to_string(),
        }),
        "actionIs" => Ok(Cond::ActionIs {
            a: Action::deserialize(x).map_err(|_| bad("actionIs takes an action"))?,
        }),
        "fact" => {
            let f = x.as_object().ok_or_else(|| bad("fact takes {pred, who}"))?;
            if f.len() != 2 {
                return Err(bad("fact takes {pred, who}"));
            }
            let pred = f
                .get("pred")
                .and_then(Value::as_str)
                .ok_or_else(|| bad("fact takes {pred, who}"))?;
            let who = f
                .get("who")
                .map(Subject::deserialize)
                .and_then(Result::ok)
                .ok_or_else(|| bad("fact's who is sender or author"))?;
            if cat.get(pred).is_none() {
                return Err(PolicyCompileError::new(
                    rule,
                    Reason::UnknownPredicate,
                    pred,
                ));
            }
            Ok(Cond::Fact {
                pred: pred.to_string(),
                who,
            })
        }
        "not" => Ok(Cond::Not {
            c: Box::new(parse_cond(rule, x, cat, depth + 1)?),
        }),
        "and" | "or" => {
            let items = x
                .as_array()
                .filter(|a| !a.is_empty())
                .ok_or_else(|| bad("and/or take a non-empty array"))?;
            let mut cs = items
                .iter()
                .map(|i| parse_cond(rule, i, cat, depth + 1))
                .collect::<Result<Vec<_>, _>>()?;
            let mut acc = cs
                .pop()
                .ok_or_else(|| bad("and/or take a non-empty array"))?;
            while let Some(c) = cs.pop() {
                acc = if k == "and" {
                    Cond::And {
                        a: Box::new(c),
                        b: Box::new(acc),
                    }
                } else {
                    Cond::Or {
                        a: Box::new(c),
                        b: Box::new(acc),
                    }
                };
            }
            Ok(acc)
        }
        "allow" | "grant" | "override" => Err(PolicyCompileError::new(
            rule,
            Reason::AllowNotSupported,
            "the policy language has only deny rules",
        )),
        other => Err(bad(&format!("unknown condition constructor `{other}`"))),
    }
}

/// An effect as written: `{"retention": {"protocol": h, "path"?: [..], "ttl": "P7D"}}`,
/// `{"retention": {"protocol": h, "path"?: [..], "untilAck": true}}` or `{"notify": {}}`.
fn parse_effect(
    rule: &str,
    v: &Value,
    lookup: &dyn RetentionLookup,
) -> Result<Effect, PolicyCompileError> {
    let bad = |detail: &str| PolicyCompileError::new(rule, Reason::Malformed, detail);
    let Some((k, x)) = v.as_object().and_then(one_key) else {
        return Err(bad("an effect is an object with one kind"));
    };
    match k {
        "notify" => match x.as_object() {
            Some(m) if m.is_empty() => Ok(Effect::Notify),
            _ => Err(bad("a notification carries no content: {\"notify\": {}}")),
        },
        "retention" => {
            let m = x
                .as_object()
                .ok_or_else(|| bad("retention takes an object"))?;
            if m.keys()
                .any(|k| !matches!(k.as_str(), "protocol" | "path" | "ttl" | "untilAck"))
            {
                return Err(bad("retention takes protocol, path, ttl or untilAck"));
            }
            let protocol = m
                .get("protocol")
                .and_then(Value::as_str)
                .ok_or_else(|| bad("retention names a protocol hash"))?
                .to_string();
            let path = match m.get("path") {
                None => None,
                Some(p) => Some(strings(p).ok_or_else(|| bad("path is an array of segments"))?),
            };
            let keep = match (m.get("ttl"), m.get("untilAck")) {
                (Some(Value::String(d)), None) => Keep::Ttl {
                    ms: parse_duration(d).ok_or_else(|| bad("ttl is an ISO 8601 duration"))?,
                },
                (None, Some(Value::Bool(true))) => Keep::UntilAck,
                _ => return Err(bad("retention takes exactly one of ttl or untilAck: true")),
            };
            for base in lookup.retentions(&protocol, path.as_deref()) {
                if !keep.shortens(base) {
                    return Err(PolicyCompileError::new(
                        rule,
                        Reason::RetentionLengthened,
                        format!("{keep:?} is longer than {base:?}"),
                    ));
                }
            }
            Ok(Effect::Retention(RetentionOverride {
                protocol,
                path,
                keep,
            }))
        }
        _ => Err(PolicyCompileError::new(
            rule,
            Reason::UnsupportedEffect,
            format!("`{k}`: v1 has only retention overrides and notifications"),
        )),
    }
}

/// An ISO 8601 duration of fixed length (`PnW`, `PnD`, `PTnH`, `PTnM`, `PTnS` and their
/// combinations, integers only) in milliseconds; years and months, which have no fixed length,
/// zero and overflow are refused.
pub fn parse_duration(s: &str) -> Option<u64> {
    let rest = s.strip_prefix('P')?;
    let (date, time) = match rest.split_once('T') {
        Some((d, t)) if !t.is_empty() => (d, Some(t)),
        Some(_) => return None,
        None => (rest, None),
    };
    fn fields(part: &str, units: &[(char, u64)]) -> Option<(u64, usize)> {
        let mut total: u64 = 0;
        let mut n = 0;
        let mut num = String::new();
        let mut next_unit = 0;
        for ch in part.chars() {
            if ch.is_ascii_digit() {
                num.push(ch);
                continue;
            }
            let pos = units.iter().position(|(u, _)| *u == ch)?;
            if pos < next_unit || num.is_empty() {
                return None;
            }
            next_unit = pos + 1;
            let v: u64 = num.parse().ok()?;
            let (_, scale) = units.get(pos)?;
            total = total.checked_add(v.checked_mul(*scale)?)?;
            num.clear();
            n += 1;
        }
        num.is_empty().then_some((total, n))
    }
    const DAY: u64 = 86_400_000;
    let (d, nd) = fields(date, &[('W', 7 * DAY), ('D', DAY)])?;
    let (t, nt) = match time {
        Some(t) => fields(t, &[('H', 3_600_000), ('M', 60_000), ('S', 1_000)])?,
        None => (0, 0),
    };
    let total = d.checked_add(t)?;
    (nd + nt > 0 && total > 0).then_some(total)
}

fn settings(doc: &PolicyDocument, cat: &Catalogue) -> Result<Settings, PolicyCompileError> {
    let mut s = Settings::default();
    let bad = |detail: &str| PolicyCompileError::document(Reason::Malformed, detail);
    if let Some(r) = &doc.relationships {
        if let Some(m) = &r.mode {
            s.mode = match m {
                Value::String(x) if x == "auto" => Mode::Auto,
                Value::String(x) if x == "ownerApproved" => Mode::OwnerApproved,
                Value::Object(o) => match one_key(o) {
                    Some(("vpGated", Value::String(p))) => {
                        if cat.get(p).is_none() {
                            return Err(PolicyCompileError::document(
                                Reason::UnknownPredicate,
                                p.as_str(),
                            ));
                        }
                        Mode::VpGated {
                            predicate: p.clone(),
                        }
                    }
                    _ => {
                        return Err(bad(
                            "mode is auto, ownerApproved or {\"vpGated\": predicate}",
                        ));
                    }
                },
                _ => {
                    return Err(bad(
                        "mode is auto, ownerApproved or {\"vpGated\": predicate}",
                    ));
                }
            };
        }
        if let Some(n) = r.node_may_accept {
            s.node_may_accept = n;
        }
        if let Some(c) = r.cooldown {
            s.cooldown = c;
        }
    }
    if let Some(d) = doc.delegation.and_then(|d| d.max_depth) {
        s.max_depth = d;
    }
    Ok(s)
}

fn limits(doc: &PolicyDocument) -> Result<Limits, PolicyCompileError> {
    let Some(l) = &doc.limits else {
        return Ok(Limits::default());
    };
    let rate = match l.rate {
        Some(r) if r.count == 0 || r.window == 0 => {
            return Err(PolicyCompileError::document(
                Reason::Malformed,
                "rate count and window must be positive",
            ));
        }
        Some(r) => Some(Rate {
            count: r.count,
            window_ms: r.window,
        }),
        None => None,
    };
    Ok(Limits {
        max_envelope_bytes: l.max_envelope_bytes,
        rate,
        quota_bytes: l.quota_bytes,
    })
}
