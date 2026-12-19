---
status: accepted
date: 2026-12-19
decision-makers: [Volodymyr Pavlyshyn]
---
# Every Credenza message is author-signed independently of TSP

## Context and Problem Statement

TSP authenticates the envelope for one hop. Once decrypted, the plaintext carries no signature of its own, so stored, synced or re-shared records would only be hearsay ("the node says Bob wrote this").

## Considered Options

<option id="trust-transport" outcome="rejected">

Record `receivedVia` and sign nothing inside. Authorship isn't portable.

</option>

<option id="keep-envelope" outcome="rejected">

Keep the whole TSP envelope. The signature is over ciphertext sealed to the receiver, so it isn't transferable.

</option>

<option id="inner-signature" outcome="chosen">

The message `{op, protocol: {uri, hash}, path, parent, grant, dataCid, dataFormat, dateCreated}` is canonicalized with JCS and signed with a detached composite signature by the author VID (ADR 0016). The data is covered by CID. A VC inside keeps its own issuer proof. The message signature proves who *submitted* it, and the two are stored as different layers.

</option>

## Decision Outcome

Chosen option: "inner-signature". The author must equal the TSP sender unless the sender holds a relay grant from the author. Encoding is JSON plus JCS, matching tiramemsu signed bundles, rather than CBOR or CESR.

### Consequences

<consequence kind="good">

Synced and re-shared records stay verifiable. Signer evidence flows into tiramemsu's `sys:source`, `confirmedBy` and conflict review.

</consequence>

<consequence kind="bad">

Two signatures per message (about 7 KB with ML-DSA-65).

</consequence>
