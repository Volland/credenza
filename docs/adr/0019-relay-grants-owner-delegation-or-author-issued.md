---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# A relay grant is either an owner-rooted delegation or an author-issued relay grant

## Context and Problem Statement

ADR 0013 lets a sender submit a message authored by someone else when the sender "holds a relay grant from the author". ADR 0006 says every grant chain is rooted at the owner. Read together they cannot both hold: a grant from a third-party author is not rooted at the owner and is not in the owner's grant set. The common case does not fit either reading on its own: the relay forwards or syncs third-party messages under the owner's node delegation (ADR 0003), while an author's own agent or an outbound relay forwards under the author's consent.

## Considered Options

<option id="owner-rooted" outcome="rejected">

Only an owner-rooted delegation chain to the sender with action `process` on the protocol counts. It fits the node delegation, but an author can never let another party carry its messages.

</option>

<option id="author-issued" outcome="rejected">

Only a grant issued by the author to the sender counts. It matches ADR 0013's wording, but the relay would need a grant from every third party whose messages it carries.

</option>

<option id="both" outcome="chosen">

Either form satisfies author binding:
1. **Owner delegation.** A valid, owner-rooted delegation chain whose leaf grantee is the sender, with action `process` on the message's protocol.
2. **Author relay grant.** A single grant of kind `relay`, issued by the message's author to the sender, with action `process` on the message's protocol, no parent and depth 0. Its proof must verify, it must be unrevoked at the message's node time, and the message time must fall in its window.

A relay grant only binds the author to the sender. It never authorizes the write: the admission witness still comes from the owner, a protocol action or an owner-rooted delegation chain to the author.

</option>

## Decision Outcome

Chosen option: "both". The node delegation of ADR 0003 covers relay forwarding and sync. Author relay grants let an author's own agents or forwarders carry its messages without the owner delegating anything to them. The admission authority stays owner-rooted.

### Consequences

<consequence kind="good">

The ADR 0006 rule "every authorizing chain is rooted at the owner" is kept, and it is proven: a relay grant never appears in an admission witness.

</consequence>

<consequence kind="bad">

The model gains a grant kind (`delegation | relay`). Each author relay grant has to reach the owner's store before the message it covers, as an inline VP on first contact (ADR 0006).

</consequence>

<consequence kind="risk">

An author relay grant with a long window lets the forwarder resubmit the author's signed messages. Replay protection by message hash (ADR 0012) still applies.

</consequence>

## More Information

Amends [0013. Author-signed inner message](0013-author-signed-inner-message.md) (the meaning of "relay grant") and [0006. Grants as verifiable credentials](0006-grants-as-verifiable-credentials.md) (adds the `relay` grant kind, which is not part of any delegation chain). Specified by `[[openspec:authorization-model#Author bound to sender]]` in the change `m0-authz-model`.

Reviewed by Volodymyr Pavlyshyn on 2026-12-20 and accepted as written: the model, the proofs and the differential oracle of `m0-authz-model` implement exactly these two forms of author binding.
