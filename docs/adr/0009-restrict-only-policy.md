---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# Owner policy is a signed, restrict-only record evaluated at three stages; TSP handshake before first contact

## Context and Problem Statement

Protocols say what may be written where, and grants say who may do what. Neither covers owner-wide rules: admitting strangers, rate limits, quotas, block lists, trusted issuers, routing and notifications.

## Considered Options

<option id="static-config" outcome="rejected">

YAML on the relay. It's invisible to agents, unversioned, and differs between the relay and the core.

</option>

<option id="merged" outcome="rejected">

Fold policy into protocols and grants. Owner-wide rules get duplicated into every protocol.

</option>

<option id="policy-record" outcome="chosen">

Policy is a signed record under `credenza:policy`, versioned by `supersede` and compiled with the protocol predicate engine. It's evaluated at three stages:
1. Envelope, before decryption: relationship state, rate, size, quota, block list.
2. Admission, after protocol actions and grants: for example trusted issuers, or a VC required from strangers.
3. After admission: retention overrides, forwarding, notifications.

</option>

## Decision Outcome

Chosen option: "policy-record", with these invariants:

- **Policy can only restrict.** Adding policy rules never turns a refusal into an admission.
- **Every refusal is recorded.** It writes a receipt with the stage and the rule id.
- **First contact needs a TSP relationship.** A stranger must complete the relationship handshake (auto-accepted, VP-gated or owner-approved by policy) before any write, including to `inbox: open` paths.

### Consequences

<consequence kind="good">

"Why was this allowed?" has one answer (a grant or a protocol action). "Why was this refused?" always names a stage and a rule.

</consequence>

<consequence kind="bad">

There's no anonymous drop-box. Contact always costs a handshake.

</consequence>
