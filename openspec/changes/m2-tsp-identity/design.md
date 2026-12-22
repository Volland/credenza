# Design

## Context

This change makes Credenza speak TSP. Owners, nodes, agents and correspondents exchange messages between VIDs with `tsp_sdk`, and DID documents are resolved over HTTPS: the one network exception, besides content-free push. Its 24 requirements (9 identity-resolution, 15 tsp-messaging) were carved unchanged from `product-spec`. Its decisions are the product-spec decisions of the two capabilities (D1–D17), including the six settled with the owner on 2026-12-22, plus three the carve needed (D18–D20). It is the first M2 change.

## Goals / Non-Goals

**Goals:**
- Every party-to-party exchange is a TSP message, sealed by custody, with an ML-DSA-65 envelope signature and a detached composite author signature.
- Keys are resolved bitemporally: messages at receipt, grants and credentials at their proof's `created` time.
- Native and wasm32 share every byte of TSP and admission logic; only the carrier differs.
- No crate outside `cz-tsp`, `cz-resolve` and `cz-push` can open a connection.

**Non-Goals:**
- Relationships and the relay host: `m2-relay-relationships`.
- Mailbox delivery and remote subscriptions: `m2-mailbox`.
- New Lean theorems: `sealedTo` and `authorSigOk` feed the proven M0 `decide`, checked through the oracle.

## Decisions

### D1. Per-role DID methods, enforced

Owner `did:webvh`, node `did:web`/`did:webvh`, agents and pairwise `did:peer:2`; anything else fails with `UnsupportedDidMethod`.

- motivated_by:: [[decisions#VID methods and TSP stack]] {weight: primary}
- motivated_by:: [[constraints#did:webvh]]

<option id="per-role-enforced" outcome="chosen">

A role table in `cz-identity`; checked at onboarding, at relationship formation and at grant ingest.

</option>

<option id="any-resolvable" outcome="rejected">

Accept any DID a universal resolver handles. Many methods lack verifiable history, so bitemporal key resolution would not hold.

</option>

### D2. HTTPS resolution is the single network exception

One resolver crate holds the only HTTP client; GET only, no credentials, bounded size and time.

- motivated_by:: [[decisions#TSP only]] {weight: primary}

<option id="single-resolver-crate" outcome="chosen">

`cz-resolve` behind a trait `Fetch` so tests and wasm hosts inject their own fetcher; the dependency check allows an HTTP client only there and in the transport crate.

</option>

<option id="resolve-over-tsp" outcome="rejected">

Resolve DIDs through TSP peers. Circular: TSP needs keys before it can talk.

</option>

### D3. Two verification clocks: receipt time for messages, proof creation time for credentials

Messages and bundles are verified against the key valid at node time of receipt, so a stolen rotated-out key cannot backdate them. Grants and third-party credentials are long-lived and often outlive the issuer key, so their proofs are checked at the proof's `created` time within the issuer's verified history, bounded by receipt time, and flagged with `issuer-key-rotated` for policy. Grants moved to the credential clock on 2026-12-22, settled with the owner: a sub-grant signed before its issuer rotated stays valid, and adr:0011 holds as written. A thief of a rotated-out key can backdate a grant only to before that key's rotation; pre-rotation and revoking that key's grants close the gap.

- motivated_by:: [[decisions#VID methods and TSP stack]]
- motivated_by:: [[decisions#Author-signed messages]]
- motivated_by:: [[constraints#W3C Verifiable Credentials and Data Integrity]]

<option id="receipt-time-and-created-time" outcome="chosen">

As above; both results stored as layers with the time used.

</option>

<option id="created-time-everywhere" outcome="rejected">

Use the signer's claimed time for everything. A thief of a rotated-out key could backdate messages and grants.

</option>

<option id="receipt-time-everywhere" outcome="rejected">

Use receipt time for credentials too. Every credential would fail after a routine issuer rotation.

</option>

### D4. Resolved versions are records with valid time

Each verified `did:webvh` entry becomes a record under `credenza:dids` with valid time from `versionTime`; key lookup is a `valid_at` view.

- motivated_by:: [[decisions#Record plus projection]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="dids-as-records" outcome="chosen">

Bitemporal key resolution is a plain query, and history survives the DID host going away.

</option>

<option id="cache-only" outcome="rejected">

An expiring cache. Past signatures could not be explained after the host disappears.

</option>

### D5. Logs only grow

A shorter or divergent log is a fork: fail, keep stored versions, notify.

- motivated_by:: [[constraints#did:webvh]]

<option id="append-only-check" outcome="chosen">

Compare the stored prefix entry by entry before accepting new entries.

</option>

<option id="latest-wins" outcome="rejected">

Replace with whatever the host serves. A compromised host could rewrite history.

</option>

### D6. Witnesses are optional and off by default

An owner may declare did:webvh witnesses and a threshold in its log parameters, and the resolver enforces whatever a log declares; a new owner DID has pre-rotation (required) and no witnesses. No Credenza-aware witness network exists for composite proofs (adr:0023), so requiring one would block M2. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#Composite did:webvh extension]] {weight: primary}
- motivated_by:: [[constraints#did:webvh]]

<option id="optional-witnesses" outcome="chosen">

Enforce what the log declares; default to none.

</option>

<option id="relay-witness" outcome="rejected">

The relay's node VID witnesses every entry. It makes the relay operator a party to identity updates, against adr:0010.

</option>

<option id="two-of-three" outcome="rejected">

Require three witnesses with threshold two. No witness network exists, so M2 would be blocked.

</option>

### D7. Route entries use a Credenza-defined service type

The owner's DID document publishes its route as a `CredenzaTSPRoute` service, which `cz-tsp` maps to `tsp_sdk` routes. This keeps the published shape independent of `tsp_sdk` releases; other TSP implementations do not find the route by themselves. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#VID methods and TSP stack]]

<option id="credenza-type" outcome="chosen">

`CredenzaTSPRoute`, mapped inside `cz-tsp`.

</option>

<option id="sdk-type" outcome="rejected">

Whatever service type the pinned `tsp_sdk` resolves. Interoperable by construction, but the published shape would change whenever the SDK does.

</option>

### D8. Payload is JCS JSON with a type tag

The TSP payload is the JCS form of `{"type":"credenza/message/v1","message":M,"authorSig":S,"data"?}`. Strict decoding refuses non-canonical bytes and unknown fields, so a payload has exactly one byte form and `messageHash` is stable.

- motivated_by:: [[decisions#Author-signed messages]] {weight: primary}
- motivated_by:: [[constraints#JSON canonicalization]]

<option id="jcs-typed-payload" outcome="chosen">

JCS JSON, the same encoding as tiramemsu signed bundles and the oracle case format. One canonicalizer serves the whole product.

</option>

<option id="cbor-payload" outcome="rejected">

Deterministic CBOR. Smaller, but adds a second canonical encoding next to JCS, and ADR 0013 already chose JSON.

</option>

<option id="lenient-decoding" outcome="rejected">

Ignore unknown fields for forward compatibility. A field the receiver ignores but a signer relied on is a classic confusion bug; versioning goes through `type` instead.

</option>

### D9. Custody decides sealing; the envelope decides `sealedTo`

Senders seal node-custody messages to the node VID and owner-custody messages end-to-end to the owner VID, nested inside an outer message to the node. Hosts derive `sealedTo` from the innermost receiver VID they can see, never from the payload.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}
- motivated_by:: [[constraints#TSP wire protocol]]

<option id="nested-owner-custody" outcome="chosen">

TSP nested mode. The relay sees the inner receiver VID (enough to route and to apply envelope policy) and nothing else.

</option>

<option id="payload-custody-flag" outcome="rejected">

A custody field in the payload. The relay could not read it for owner-custody messages, and a sender could lie about it.

</option>

### D10. Data by CID, chunked above the inline limit

Data travels inline up to 1 MiB by default (4 MiB maximum), otherwise as `credenza/chunk/v1` TSP messages assembled per (sender, CID) within 10 minutes of node time.

- motivated_by:: [[decisions#Receipts and blobs]]
- motivated_by:: [[decisions#TSP only]]

<option id="tsp-chunks" outcome="chosen">

Chunks are ordinary TSP messages, so envelope policy, quotas and relationship checks apply to every byte.

</option>

<option id="side-channel-upload" outcome="rejected">

Upload large blobs over HTTPS to a pre-signed URL. That is a second store API, forbidden by ADR 0020.

</option>

### D11. Envelopes use `tsp_sdk`'s post-quantum suites

`tsp_sdk =0.16.0` with its `pq` feature seals with X-Wing and signs with ML-DSA-65, so no custom suite is needed (M0 spike S2, adr:0022); the composite author signature stays on the inner message.

### D12. Replay protection is idempotency by message hash

`messageHash = sha2-256(JCS(M))`; the signature is excluded because ML-DSA signing is randomized. A duplicate returns the original outcome and is never re-evaluated.

- motivated_by:: [[decisions#Mailbox delivery]] {weight: primary}

<option id="hash-idempotency" outcome="chosen">

tiramemsu's idempotent assert gives this for free, and it makes at-least-once delivery safe.

</option>

<option id="nonce-window" outcome="rejected">

Nonces with a time window. Needs synchronized clocks, which Credenza does not trust.

</option>

### D13. Transport is a byte carrier the host can supply

`cz-tsp` seals, opens, routes and admits; a `Transport` only moves CESR bytes to and from an endpoint. Native hosts use the `tsp_sdk` transports; a wasm32 host injects its own carrier (in a browser, `fetch` and `EventSource` in the `tsp_sdk` HTTP intermediary shape), because the SDK's `async` transports do not build for `wasm32-unknown-unknown`. Browser packages stay deferred past v1; M2 fixes only the trait shape. Every relay lists an `https` TSP endpoint in its node DID document.

- motivated_by:: [[decisions-transport#Browser TSP carrier]] {weight: primary}
- motivated_by:: [[decisions-transport#Relays publish an HTTPS TSP endpoint]]

### D14. Two non-TSP exceptions, each confined to one crate

HTTPS for DID resolution lives only in `cz-resolve`; APNs/FCM push lives only in `cz-push`, used only by `credenza-relay`, and carries a 16-byte random wake token.

- motivated_by:: [[decisions#TSP only]] {weight: primary}

### D15. Browser carriers resume with a streaming `fetch`

The wasm32 host carrier receives with a streaming `fetch` and always sends `Last-Event-ID` as a request header, from a cursor persisted with the store, so a reload resumes where it stopped. Relays take the cursor only from that header, which keeps cursors (and with them, message counts) out of URLs and access logs. Settled with the owner on 2026-12-22.

- motivated_by:: [[constraints#WebAssembly host limits]] {weight: primary}

<option id="streaming-fetch" outcome="chosen">

One mechanism on every host; the cursor never appears in a URL.

</option>

<option id="query-parameter" outcome="rejected">

Keep `EventSource` and pass `?cursor=` on a fresh connect. Cursors would land in proxy and access logs.

</option>

### D16. Push lives in `cz-push`

The APNs/FCM sender is its own crate, `cz-push`, used only by `credenza-relay` and allowlisted beside `cz-tsp` and `cz-resolve` in the dependency check. Its API takes only an opaque wake token and a device token, so no message content can reach it by type. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#TSP only]] {weight: primary}

<option id="cz-push" outcome="chosen">

A third allowlisted crate with a content-free API.

</option>

<option id="in-cz-tsp" outcome="rejected">

Push as one more transport in `cz-tsp`. It mixes a non-TSP protocol into the TSP crate.

</option>

<option id="in-relay" outcome="rejected">

Let `credenza-relay` depend on HTTP clients. It opens the whole relay binary to non-TSP egress.

</option>

### D17. Chunk assembly window is set per relay

The window is a relay setting (default 10 minutes, from 1 to 60), like the inline size limit, because partial assemblies are relay resources. Protocols do not declare it. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#TSP only]]

### D18. Builds on `cz-identity` from M1

`m1-storage-ingest` built `cz-identity` with full log verification, pre-rotation and owner-seeded documents (its D17). This change adds network resolution (`cz-resolve`), the two verification clocks (D3), hybrid verification methods, routes and pairwise `did:peer:2` identifiers from the TSP handshake. Owner-seeded documents keep working, and resolution only adds versions.

- motivated_by:: [[decisions#VID methods and TSP stack]] {weight: primary}

### D19. Relationship control messages are not in this change

Pin `tsp_sdk` with relationship support (P10) here, because sealing and routing need it. The relationship machine and its control messages belong to `m2-relay-relationships`. Until then, test fixtures pre-create relationships.

- motivated_by:: [[decisions#Milestone plan]]

### D20. The transport decisions are accepted with this change

`tg.md/decisions-transport.md` (Browser TSP carrier, status proposed) becomes accepted when this change is archived; its reload risk is settled by D15.

- motivated_by:: [[decisions#TSP only]]

## Rust shape

- Crate `cz-identity` (pure; created by `m1-storage-ingest`, extended here): `Vid`, `Role`, `DidMethod`, `DidDocument`, `WebvhLog::verify(&[u8]) -> Result<VerifiedLog, IdentityError>`, `key_at(&VerifiedLog, Time) -> Option<VerificationMethod>`, `PeerDid::generate(&Keystore)`.
- Crate `cz-resolve` (effects): `trait Fetch { fn get(&self, url: &Url, limit: usize, timeout: Duration) -> Result<Vec<u8>, FetchError>; }`, `Resolver` with TTL and stale limit in node time.
- Built-in protocol `credenza:dids`.
- `IdentityError`: `UnsupportedDidMethod`, `NotFound`, `ResolutionFailed`, `LogInvalid`, `LogForked`, `DocumentTooLarge`, `Timeout`, `KeyNotValidAtTime`, `ProofCreatedInFuture`, `NoHybridKeys`.

- `cz-tsp`: wraps the pinned `tsp_sdk`.
  - `Transport` trait, a byte carrier: `send(endpoint, bytes)`, `receive(endpoint, cursor)` yielding `(cursor, bytes)`, `ack(endpoint, cursor)`. Native implementations wrap the SDK's `tcp`, `tls`, `quic` and `http(s)` transports; wasm32 hosts inject theirs.
  - `Envelope { sender, receiver, inner_receiver: Option<Vid>, size, suite }`: the only type stage-1 policy receives (`EnvelopeView`).
  - `seal_for(custody, owner, node, payload)` and `open(envelope, keystore)`.
  - `Chunker` and `Assembler` (keyed by sender and CID, with a node-time deadline).
- `cz-model::wire`:
  - `Payload` and `MessageBody` with `#[serde(deny_unknown_fields)]`, decoded strictly and re-encoded with JCS for comparison.
  - `message_hash`.
- `RefusalRule` constants: `envelope-too-large`, `envelope-malformed`, `seal-suite`, `signature-suite`, `route-mismatch`, `payload-malformed`, `payload-too-large`, `data-cid-mismatch`, `data-incomplete`, `custody-mismatch`, `author-unresolvable`.
- Crate `cz-push` (effects, used only by `credenza-relay`): `send(device: &DeviceToken, wake: WakeToken)`; `WakeToken` is 16 random bytes, and no other type is accepted.

## Evidence

### identity-resolution

- **did:webvh conformance:** the did:webvh specification test vectors at a pinned commit (prerequisite P12), valid and invalid logs; plus hand-made fixtures for pre-rotation, fork, shrink.
- **Bitemporal keys:** fixture log with three versions and messages at node times before, at and after rotation; credentials with `created` before rotation and after receipt.
- **Network surface:** `cargo metadata` dependency check (HTTP client only in `cz-resolve`, `cz-tsp` and `cz-push`); a `Fetch` mock records every request and asserts GET, no body, no auth headers.
- **Bounds:** fuzz target `webvh_log` registered in `fuzz/parsers.toml`; size and timeout tests with a throttled mock.
- **Feeds M0 oracle kinds:** none directly; `proofOk` and `authorSigOk` inputs of `decide` come from these results.

### tsp-messaging

- **Payload and signature tests:** golden payload vectors (`tests/vectors/payload/*.json`) for round trip, non-canonical, unknown-field and stripped-half cases. The signature cases reuse the hybrid-signatures known-answer vectors.
- **Envelope parser:** a fuzz target `fuzz_envelope`, registered in `fuzz/parsers.toml`.
- **Integration tests on two in-process cores and a relay:**
  - direct, nested and routed delivery;
  - a stale route;
  - chunk assembly, timeout and mixing;
  - replay before and after revocation.
- **Transport isolation:** the dependency-feature deny list, plus a socket-enumeration test of `credenza-relay`.
- **wasm32 carrier:** `cz-tsp` builds for `wasm32-unknown-unknown` without the SDK's `async` feature, and a direct and a nested round trip pass under `wasm-bindgen-test` over an in-memory carrier.
- **Push:** a test that records an APNs payload against a mock provider and asserts its exact JSON.
- **Oracle:** the authorization-model oracle receives `sealedTo` and `authorSigOk` from this layer. A differential test runs corpus messages through `cz-tsp` decode and then `decide`, and compares the result with the Lean model.
- **Browser resume:** a `wasm-bindgen-test` that acks cursor 41, drops the carrier, reconnects and asserts `Last-Event-ID: 41` on the first request; a relay test that ignores `?cursor=`.

## Pins

- **P10:** `tsp_sdk =0.16.0` with the `pq` feature, exact version in `Cargo.toml`; relationship control, nested and routed modes confirmed by spike S2.
- **P12:** the in-repo did:webvh implementation of `m1-storage-ingest`, with the did:webvh test vectors at the commit recorded there.
- **TSP specification** at the revision `tsp_sdk 0.16.0` implements, recorded in `crates/cz-tsp/PINS`.
- **APNs and FCM** HTTP/2 APIs, at the versions recorded in `crates/cz-push/PINS`.

## Risks / Trade-offs

- **`CredenzaTSPRoute` is not found by other TSP implementations** (D7). Interop with non-Credenza peers needs them to read our route type; revisit if the TSP specification standardizes one.
- **Grants verify at `created` time** (D3): a thief of a rotated-out key can backdate a grant to before that key's rotation. Mitigation: pre-rotation, and revoking the grants that key issued.
- **`tsp_sdk` moves:** a new release is a new pin and a new carving delta, never an edit in place.
- **No witnesses by default** (D6): a stolen update key can rewrite an owner DID until the owner notices; pre-rotation bounds it to one rotation.

## Migration Plan

Owner DIDs created in M1 gain a `CredenzaTSPRoute` service in a new log version when the owner onboards to a relay. Records admitted in M1 keep their stored verification layers (I4: results never change).

## Open Questions

None. The six questions of this change were settled on 2026-12-22.
