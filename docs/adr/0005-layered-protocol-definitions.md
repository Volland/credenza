---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# Layered protocol definitions compiled to commit-time constraints

## Context and Problem Statement

DWN protocols are JSON with `types`, a nested `structure` tree and `$actions` per node. Tiramemsu runs Datalog and ELPI constraints at commit, which invites far more expressive protocols. That costs authorability, interoperability and static analysis.

## Considered Options

<option id="dwn-json" outcome="rejected">

Copy DWN's format exactly. Rules are limited to the ancestry of the record tree.

</option>

<option id="logic-native" outcome="rejected">

A protocol is a Datalog/ELPI program. It's maximally expressive but opaque: senders can't tell what they're allowed to send.

</option>

<option id="layered" outcome="chosen">

A JSON-LD protocol document, signed and stored as a record, with:
- `types`: media type, pinned contexts, an optional SHACL shape over the projected graph, `custody`, `retention`, and optional `inbox: open`
- `structure` with `$actions`, as in DWN
- named, typed Datalog predicates as the only escape hatch
- named queries (ADR 0008)

A compiler lowers all of it to one enforcement path: tiramemsu commit-time constraints.

</option>

## Decision Outcome

Chosen option: "layered". Further rules:

- A protocol's identity is its URI plus a content hash. Each record pins the protocol hash it was admitted under.
- A new protocol version applies to new messages only. Existing records are never re-validated.
- Moving DWN protocols over is done by a converter tool, not wire compatibility.

### Consequences

<consequence kind="good">

Protocols are inspectable by agents. "Which protocol version admitted this record?" is a layer query.

</consequence>

<consequence kind="risk">

The SHACL subset and the Datalog escape hatch must stay small enough to model in Lean (ADR 0017). Anything the Lean model can't express is out of scope for v1.

</consequence>
