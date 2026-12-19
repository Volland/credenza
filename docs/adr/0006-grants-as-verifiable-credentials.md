---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# Grants are VCs with attenuation-only chains and local, cascading revocation

## Context and Problem Statement

Protocol `$actions` cover structural rights. Agents also need ad-hoc, delegable, time-bounded grants, for example "agent X may read `calendar/*` for 7 days and may sub-delegate once".

## Considered Options

<option id="dwn-grant-records" outcome="rejected">

DWN-style grant records. They can't be presented to third parties, and there's no delegation standard.

</option>

<option id="zcap-ucan" outcome="rejected">

ZCAP-LD or UCAN chains. They introduce a second credential system next to VCs.

</option>

<option id="grant-vc" outcome="chosen">

A `CredenzaGrant` VC. The issuer is the owner VID or a delegatee, and the subject is the grantee VID. Its scope is `{protocol, protocolPath, actions, filter, validFrom, validUntil, conditions → named predicate, mayDelegate: depth}`. It's stored as a record under the built-in `credenza:grants` protocol.

</option>

## Decision Outcome

Chosen option: "grant-vc". The rules:

- Each link in a chain is a subset of its parent's scope. This is checked when the grant is written, with a maximum depth set by policy.
- A message carries a grant reference (hash), plus an inline VP of the chain on first contact.
- Revocation retracts the grant record, and sub-grants fall through derived-belief support in the same transaction.
- Every admitted record gets the layer `admittedUnder → grant | protocol action`.
- Writes made under a grant that is later revoked are kept and flagged, never retracted.
- A revoked grantee loses read access immediately.
- The node delegation (ADR 0003) is just a grant.

### Consequences

<consequence kind="good">

"Who let this in, and is that still valid?" is one query. Revoking one agent takes out its whole sub-tree.

</consequence>

<consequence kind="bad">

Status lists are needed only when a grant is presented to *other* stores. That's deferred.

</consequence>
