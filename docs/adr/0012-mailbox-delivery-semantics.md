---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# Mailbox delivery: cursor, pull/subscribe/push, at-least-once with hash dedup, volatile leases

## Context and Problem Statement

Agents come and go (serverless, MCP sessions, daemons) and do request/response. The mailbox needs explicit delivery guarantees.

## Considered Options

<option id="at-least-once" outcome="chosen">

- **Cursor.** Each owner has one monotonic mailbox sequence, backed by the tiramemsu transaction number.
- **Delivery.** `pull(after, filter, limit)`, `subscribe`, and optional push as a stage-3 policy rule.
- **Guarantees.** At-least-once delivery, idempotent by message hash (tiramemsu idempotent assert). FIFO per sender only. Explicit ack per message or up to a cursor, which drives `until-ack` retention.
- **Request/response.** Pairs are declared in `structure`, and a reply is a child record. The request TTL writes `timedOut`.
- **Competing consumers.** Agents `claim(message, lease)` through leases held in the tiramemsu volatile table.

</option>

<option id="exactly-once" outcome="rejected">

Exactly-once processing or global ordering. It needs coordination across agents that the use cases don't justify.

</option>

## Decision Outcome

Chosen option: "at-least-once". A subscription ends when its grant is revoked.

### Consequences

<consequence kind="good">

Duplicates are free (`Existing`), and leases leave no history.

</consequence>

<consequence kind="bad">

Agents must be idempotent consumers.

</consequence>
