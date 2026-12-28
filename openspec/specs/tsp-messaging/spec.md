# tsp-messaging Specification

## Purpose

How Credenza parties exchange messages: TSP as the only party-to-party protocol, with DID resolution and content-free push as the two exceptions; a canonical Credenza payload with a detached composite author signature and data referenced by CID or sent in chunks; sealing by custody, nested delivery through the relay and routes from the owner's DID document; bounded envelopes, idempotent replays, resumable browser carriers, and stage-one policy that sees only envelope fields.

## Requirements

### Requirement: TSP is the only party-to-party protocol
Every exchange of Credenza data or control between two parties (owner, node, agent, correspondent) SHALL be a TSP message between their VIDs, sent and received through the pinned `tsp_sdk`. No Credenza crate or binary SHALL expose an HTTP, REST, gRPC, WebSocket or raw-socket API that reads, writes, queries or administers a store. Local adapters (the MCP server, apps on the bindings) SHALL act as agent VIDs over TSP. Milestone: M2.

#### Scenario: No store API outside TSP
- **WHEN** the dependency-feature check runs over `credenza-relay`, `credenza-mcp` and every `cz-*` crate
- **THEN** no crate other than `cz-tsp` (TSP transports), `cz-resolve` (DID resolution) and `cz-push` (push wake tokens, used only by `credenza-relay`) depends on an HTTP server, HTTP client, gRPC or socket crate
- **AND** the check fails on a seeded fixture that adds `axum` to `cz-store`

#### Scenario: Listening sockets belong to TSP transports
- **WHEN** `credenza-relay` starts with its default configuration and the listening sockets of the process are enumerated
- **THEN** every listening socket is a TSP transport endpoint declared in the relay's node DID document, and a plain HTTP request to it receives no store data

#### Scenario: A local app is an agent VID
- **WHEN** an app built on the bindings writes a record to its owner's store on the relay
- **THEN** the write arrives as a TSP message whose sender is the app's agent VID and is admitted under that VID's grant, never as an in-process call on the relay

### Requirement: Only two exceptions use other transports
Credenza SHALL use a non-TSP transport for exactly two purposes: resolving DID documents and `did:webvh` logs over HTTPS (identity-resolution), and sending content-free push wake tokens through APNs or FCM. Any other outbound network use SHALL be a build-time error caught by the dependency-feature deny list, and the two exceptions SHALL be confined to the crates named in the design. Milestone: M2.

#### Scenario: DID resolution uses HTTPS
- **WHEN** the relay resolves `did:web:relay.example.org` for the first time
- **THEN** it fetches `https://relay.example.org/.well-known/did.json` over HTTPS from `cz-resolve` and no other component opens a connection

#### Scenario: Plain HTTP resolution is refused
- **WHEN** a `did:web` document would have to be fetched over `http://`
- **THEN** resolution fails with `ResolutionFailed { reason: "insecure-transport" }` and the message that needed the key is refused with `(admission, "author-unresolvable")`

### Requirement: Push wake tokens carry no content
A push notification sent to wake an owner's device SHALL carry only an opaque, random, single-use wake token of 16 bytes and the push provider's mandatory fields. It SHALL NOT carry a sender VID, protocol, path, CID, size, count or any bytes derived from a message. The woken device SHALL fetch its mail over TSP. Milestone: M2.

#### Scenario: Push payload is opaque
- **WHEN** an owner-custody message for an owner with a registered APNs device arrives at the relay
- **THEN** the APNs request body contains exactly `{"aps":{"content-available":1},"w":"<22-char base64url token>"}` and nothing else

#### Scenario: Tokens are not reused
- **WHEN** two messages arrive for the same owner one second apart
- **THEN** the two pushes carry different wake tokens, and a wake token presented twice in a TSP pull is ignored the second time

### Requirement: Payload is a canonical Credenza message
The payload of a Credenza TSP message SHALL be the UTF-8 JCS form of `{"type":"credenza/message/v1","message":M,"authorSig":S}` with optional `"data"` (base64url), where `M` is the inner message of record-ingest, or a `credenza/mailbox/v1` operation. A non-canonical payload, or a wrapper with unknown or missing keys, SHALL be refused with `(admission, "payload-malformed")`; the fields of `M` SHALL be judged by record-ingest's rule `malformed-message`. Milestone: M2.

#### Scenario: Canonical payload round-trips
- **WHEN** a payload is decoded and re-encoded with JCS
- **THEN** the bytes are identical to the received bytes

#### Scenario: Non-canonical payload is refused
- **WHEN** a payload arrives whose keys are not in JCS order (for example `"protocol"` before `"path"`)
- **THEN** it is refused with `(admission, "payload-malformed")` and a refusal receipt records the sender VID, payload size and node time

#### Scenario: Unknown field is refused
- **WHEN** the wrapper contains an extra key `"priority": 1` beside `message`
- **THEN** it is refused with `(admission, "payload-malformed")`; unknown keys are never ignored

#### Scenario: Unknown message field is refused
- **WHEN** `message` contains an extra field `"priority": 1`
- **THEN** it is refused with `(admission, "malformed-message")`, the same rule as a message submitted without TSP

#### Scenario: Client date is informational
- **WHEN** a message carries `dateCreated` of 2030-01-01 and arrives at node time `t`
- **THEN** every grant window, revocation and view check uses `t`, and `dateCreated` is stored only as a provenance statement

### Requirement: Messages carry a detached composite author signature
`authorSig` SHALL be a composite Ed25519 + ML-DSA-65 signature by the `author` VID over `"credenza/message/v1\0" ‖ JCS(M)`, encoded as in hybrid-signatures, verified against the author key valid at the message's node time (identity-resolution) before `decide` runs. The result SHALL be the model's `authorSigOk`. Milestone: M2.

#### Scenario: Valid composite signature
- **WHEN** a message signed by both halves of the author's current composite key arrives
- **THEN** `authorSigOk = true` is passed to `decide`

#### Scenario: One half stripped
- **WHEN** the ML-DSA-65 half of `authorSig` is removed and the frame is re-encoded
- **THEN** decoding fails with `MalformedSignature` and the message is refused with `(admission, "author-signature")`

#### Scenario: Signature by a rotated-out key
- **WHEN** the author rotated its key at node time 100 and a message signed with the old key arrives at node time 150
- **THEN** `authorSigOk = false` and the message is refused with `(admission, "author-signature")`

### Requirement: Payload data is referenced by CID
Message data SHALL be bound to the message only through `dataCid`, a CIDv1 with codec `raw` and multihash `sha2-256`. Inline `data` and assembled chunks SHALL hash to `dataCid`, otherwise the message SHALL be refused with `(admission, "data-cid-mismatch")`. A VC inside the data keeps its own issuer proof, checked by record-ingest, not by this signature. Milestone: M2.

#### Scenario: Data matches its CID
- **WHEN** a message with inline data `{"name":"Alice"}` and the CID of those exact bytes arrives
- **THEN** the data is accepted and stored once under that CID

#### Scenario: Tampered data
- **WHEN** one byte of inline data is changed after signing
- **THEN** the message is refused with `(admission, "data-cid-mismatch")` and no blob is written

#### Scenario: Message without data
- **WHEN** `op` is `delete` and `dataCid` is `null`
- **THEN** no `data` field is accepted; a `data` field present with `dataCid: null` is refused with `(admission, "payload-malformed")`

### Requirement: Large data travels in CID-addressed chunks
Data larger than the inline limit (default 1 MiB, set per relay up to 4 MiB) SHALL be sent as `credenza/chunk/v1` TSP messages from the same sender, each naming `dataCid`, its index and the chunk count, each at most the inline limit. The receiver SHALL assemble chunks only within the relay's assembly window (default 10 minutes of node time from the first chunk, set per relay from 1 to 60 minutes), and SHALL run admission only after the assembled bytes hash to `dataCid`. Milestone: M2.

#### Scenario: Chunked upload assembles
- **WHEN** a 5 MiB document is sent as 5 chunks of 1 MiB and then the message
- **THEN** the message is admitted once and the blob equals the original 5 MiB

#### Scenario: Incomplete upload expires
- **WHEN** only 3 of 5 chunks arrive within the 10-minute default window from the first
- **THEN** the partial chunks are discarded, nothing is projected, and a receipt records `(admission, "data-incomplete")`

#### Scenario: Chunks from another sender are not mixed
- **WHEN** a second sender sends a chunk naming the same `dataCid`
- **THEN** it is held in a separate assembly keyed by sender and CID, and does not complete the first sender's upload

### Requirement: Sealing follows custody
A sender SHALL seal a message to the node VID when the protocol type's custody is `node`, and to the owner VID when it is `owner`, using the X-Wing seal of hybrid-signatures as the TSP sealing suite, and SHALL sign the TSP envelope with ML-DSA-65 through `tsp_sdk`'s post-quantum suite (adr:0022). A message sealed under any other suite SHALL be refused with `(envelope, "seal-suite")`, and one whose envelope is signed under any other suite with `(envelope, "signature-suite")`. Milestone: M2.

#### Scenario: Node-custody message
- **WHEN** an agent writes to a protocol path with `custody: node`
- **THEN** the TSP envelope is sealed to the node VID published in the owner's DID document routes

#### Scenario: Owner-custody message
- **WHEN** a correspondent writes to a protocol path with `custody: owner`
- **THEN** the inner envelope is sealed to the owner VID and the relay cannot open it

#### Scenario: Classical-only seal refused
- **WHEN** a message arrives sealed with a TSP suite using X25519 alone
- **THEN** it is refused with `(envelope, "seal-suite")` before any decryption is attempted

#### Scenario: Classical envelope signature refused
- **WHEN** a correctly sealed message arrives whose TSP envelope is signed with Ed25519 alone
- **THEN** it is refused with `(envelope, "signature-suite")` and a refusal receipt records the sender VID

### Requirement: sealedTo comes from the envelope
The `sealedTo` input of `decide` and `route` SHALL be derived only from the receiver VID of the innermost envelope the host can see: the node VID gives `node`, the owner VID gives `owner`. No payload field SHALL influence it. A payload that names a custody different from its protocol type's custody SHALL be refused by admission as `(admission, "custody-mismatch")`. Milestone: M2.

#### Scenario: Envelope decides routing
- **WHEN** a message sealed to the owner VID arrives at the relay
- **THEN** `sealedTo = owner` and the relay routes it as `receiptOnly`, whatever its (unreadable) payload says

#### Scenario: Owner-custody type sealed to node
- **WHEN** a sender seals to the node VID a message whose protocol type has `custody: owner`
- **THEN** the relay's `route` returns `receiptOnly` and the owner's core, on receiving it, refuses it with `(admission, "custody-mismatch")`

### Requirement: Owner-custody messages travel nested through the relay
A message for an owner-custody path SHALL be sent in TSP nested mode: an inner message sealed end-to-end to the owner VID, wrapped in an outer message sealed to the node VID. The relay SHALL open only the outer layer, record a receipt and hold the opaque inner message for the owner's mailbox. Milestone: M2.

#### Scenario: Relay sees only the outer layer
- **WHEN** a nested owner-custody message passes through the relay
- **THEN** the relay's receipt records sender VID, inner receiver VID, size, CID of the opaque inner bytes and node time, and nothing from the inner payload

#### Scenario: Owner opens the inner message
- **WHEN** the owner's core pulls the held message
- **THEN** it opens the inner layer with the owner's X-Wing key and runs `decide` with `sealedTo = owner`

### Requirement: Routes come from the owner's DID document
A sender SHALL find the path to an owner in the `CredenzaTSPRoute` service entries of the owner's DID document at the node time of sending, resolved by identity-resolution, and send in routed mode through the listed intermediaries in order. A message with a route whose next hop is not the receiving node SHALL be refused with `(envelope, "route-mismatch")`. Milestone: M2.

#### Scenario: Route through the owner's relay
- **WHEN** the owner's DID document lists route `[did:web:relay.example.org]`
- **THEN** the sender delivers to that relay's TSP endpoint, and the relay forwards or holds as custody requires

#### Scenario: Stale route
- **WHEN** the owner moved to a new relay and a sender still uses the old one
- **THEN** the old relay, which no longer hosts the owner, answers as for an unknown owner (relay-host) and the sender re-resolves the DID document

### Requirement: Browser carriers resume from a stored cursor
In wasm32 the host carrier SHALL receive with a streaming `fetch` that sends the last acknowledged cursor as the `Last-Event-ID` request header, on the first connect after a page load and on every reconnect, reading the cursor from the store's persisted carrier state. A relay SHALL accept the cursor only in that header, never in the URL. Milestone: M2.

#### Scenario: Resume after reload
- **WHEN** a browser owner acknowledged cursor 41, reloads the page and connects again
- **THEN** the carrier's first request carries `Last-Event-ID: 41` and the relay delivers from entry 42

#### Scenario: Cursor in the URL is ignored
- **WHEN** a client sends `?cursor=41` with no `Last-Event-ID` header
- **THEN** the relay delivers from the start of the unacknowledged entries and logs no cursor

### Requirement: Envelopes are bounded
The receiver SHALL refuse, before decryption, an envelope larger than the inline limit plus 64 KiB of framing with `(envelope, "envelope-too-large")`, and an envelope that `tsp_sdk` cannot parse with `(envelope, "envelope-malformed")`. After decryption, a `message` object larger than 64 KiB SHALL be refused with `(admission, "payload-too-large")`. No limit SHALL depend on the content of the payload. Milestone: M2.

#### Scenario: Oversized envelope
- **WHEN** a 6 MiB envelope arrives at a relay whose inline limit is 4 MiB
- **THEN** it is refused with `(envelope, "envelope-too-large")` without being decrypted, and the refusal receipt records only sender VID, size and node time

#### Scenario: Truncated envelope
- **WHEN** an envelope is cut off half-way through its ciphertext
- **THEN** it is refused with `(envelope, "envelope-malformed")` and no panic or partial state results

#### Scenario: Fuzzed envelopes
- **WHEN** the envelope parser fuzz target runs for its CI budget
- **THEN** no input causes a panic, unbounded allocation or a timeout

### Requirement: Replays are idempotent
The receiver SHALL identify a message by `messageHash = sha2-256(JCS(M))` as a multihash. A message whose hash is already recorded in the owner file SHALL create no new record, blob, projection or statement, and SHALL leave the owner file's last transaction number unchanged; it SHALL return the original outcome (duplicates are free, adr:0012). Milestone: M2.

#### Scenario: Same message twice
- **WHEN** the same signed message is delivered twice, at node times 10 and 20
- **THEN** one record exists, the second delivery returns the outcome of the first, and nothing is written at time 20

#### Scenario: Replay after revocation
- **WHEN** a message admitted at time 10 under a grant is replayed at time 30 after the grant was revoked at time 20
- **THEN** it is recognized as a duplicate and returns the original admission; it is not re-evaluated

#### Scenario: Different signature, same message
- **WHEN** the same `M` arrives with a fresh composite signature (ML-DSA signing is randomized)
- **THEN** it has the same `messageHash` and is treated as a duplicate

### Requirement: Stage-one policy sees only envelope fields
Envelope-stage policy and the relationship check SHALL receive exactly: sender VID, receiver VID, `sealedTo`, envelope size in bytes, node arrival time, the sender's relationship state and per-sender rate counters. They SHALL NOT receive any field from the decrypted payload, so that the relay evaluates them identically for owner-custody and node-custody messages. Milestone: M2.

#### Scenario: Size rule before decryption
- **WHEN** an envelope policy rule denies envelopes over 256 KiB from non-relationship senders
- **THEN** the relay applies it to an owner-custody message without opening the inner layer

#### Scenario: Payload fields are not available
- **WHEN** a policy rule at envelope stage refers to the protocol hash
- **THEN** the policy compiler rejects it as not well formed (`Policy.wf` fails), and it never reaches the relay

### Requirement: Mailbox operations are typed TSP payloads
A mailbox operation SHALL travel as the UTF-8 JCS form of `{"type":"credenza/mailbox/v1","op":O}` with optional `"grant"`, `O` being a `pull`, `ack`, `claim`, `release` or `subscribe` in the mailbox encoding. The actor SHALL be the innermost TSP sender VID, with the named grant only if its grantee is that VID. An operation SHALL carry no author signature and SHALL never be stored as a record, an entry or a receipt. Milestone: M2.

#### Scenario: Operation shapes
- **WHEN** an operation is encoded
- **THEN** `O` is `{"t":"pull","cursor":n,"filter":F,"limit":n}`, `{"t":"ack","target":A}`, `{"t":"claim","dur":ms,"h":h}`, `{"t":"release","h":h}` or `{"t":"subscribe","cursor":n,"filter":F}`, with `F` = `{"protocol"?,"sender"?}` and `A` = `{"h":h,"t":"one"}` or `{"seq":n,"t":"upTo"}`, all in JCS form

#### Scenario: Operations write no entry
- **WHEN** an agent pulls, claims, releases and acks over TSP
- **THEN** the mailbox sequence is unchanged by the operations themselves, and no receipt names them

#### Scenario: Grant of another grantee
- **WHEN** a VID sends an operation naming a grant whose grantee is a different VID
- **THEN** the reply is `error "no-authority"` and nothing changes

#### Scenario: Malformed operation
- **WHEN** an operation carries an extra key `"priority": 1`, or its keys are not in JCS order
- **THEN** the reply is `error "payload-malformed"` and nothing changes

### Requirement: Mailbox replies are sealed to the sender
The reply to a mailbox operation SHALL be the JCS form of `{"type":"credenza/mailbox-reply/v1","reply":R}`, sealed to the operation's sender, where `R` is the mailbox reply, or for `subscribe` `{"t":"delivery","ended":null|"grant-revoked","es":[..]}`. Milestone: M2.

#### Scenario: Agent pulls over TSP
- **WHEN** an agent whose grant gives `read` on protocol `P` sends `pull` naming that grant, sealed to the owner's store
- **THEN** the reply sealed back to the agent carries the entries of `P` after the cursor, exactly as a local pull by that grantee returns them

#### Scenario: Subscribe over TSP
- **WHEN** an agent sends `subscribe` with a cursor
- **THEN** the reply is a delivery of the entries a pull would return, with `ended` set once the grant's chain is revoked
