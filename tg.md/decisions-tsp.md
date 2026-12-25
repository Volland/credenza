---
type: Decision
status: accepted
date: 2026-12-24
openspec: [identity-resolution, tsp-messaging]
---
# M2 TSP and identity decisions

Design decisions D1–D20 of the `m2-tsp-identity` change, and two made while building it: per-role DID methods, HTTPS resolution, verification clocks, the Credenza payload, sealing by custody, chunking, replay and carriers.

## Per-role DID methods, enforced

Owner `did:webvh`, node `did:web`/`did:webvh`, agents and pairwise `did:peer:2`; anything else fails with `UnsupportedDidMethod`.

- motivated_by:: [[decisions#VID methods and TSP stack]] {weight: primary}
- motivated_by:: [[constraints#did:webvh]]

<option id="per-role-enforced" outcome="chosen">

A role table in `cz-identity`; checked at onboarding, at relationship formation and at grant ingest.

</option>

<option id="any-resolvable" outcome="rejected">

Accept any DID a universal resolver handles. Many methods lack verifiable history, so bitemporal key resolution would not hold.

</option>

## HTTPS resolution is the single network exception

One resolver crate holds the only HTTP client; GET only, no credentials, bounded size and time.

- motivated_by:: [[decisions#TSP only]] {weight: primary}

<option id="single-resolver-crate" outcome="chosen">

`cz-resolve` behind a trait `Fetch` so tests and wasm hosts inject their own fetcher; the dependency check allows an HTTP client only there and in the transport crate.

</option>

<option id="resolve-over-tsp" outcome="rejected">

Resolve DIDs through TSP peers. Circular: TSP needs keys before it can talk.

</option>

## Two verification clocks: receipt time for messages, proof creation time for credentials

Messages and bundles are verified against the key valid at node time of receipt, so a stolen rotated-out key cannot backdate them.

- motivated_by:: [[decisions#VID methods and TSP stack]]
- motivated_by:: [[decisions#Author-signed messages]]
- motivated_by:: [[constraints#W3C Verifiable Credentials and Data Integrity]]

Grants and third-party credentials are long-lived and often outlive the issuer key, so their proofs are checked at the proof's `created` time within the issuer's verified history, bounded by receipt time, and flagged with `issuer-key-rotated` for policy. Grants moved to the credential clock on 2026-12-22, settled with the owner: a sub-grant signed before its issuer rotated stays valid, and adr:0011 holds as written. A thief of a rotated-out key can backdate a grant only to before that key's rotation; pre-rotation and revoking that key's grants close the gap.

<option id="receipt-time-and-created-time" outcome="chosen">

As above; both results stored as layers with the time used.

</option>

<option id="created-time-everywhere" outcome="rejected">

Use the signer's claimed time for everything. A thief of a rotated-out key could backdate messages and grants.

</option>

<option id="receipt-time-everywhere" outcome="rejected">

Use receipt time for credentials too. Every credential would fail after a routine issuer rotation.

</option>

## Resolved versions are records with valid time

Each verified `did:webvh` entry becomes a record under `credenza:dids` with valid time from `versionTime`; key lookup is a `valid_at` view.

- motivated_by:: [[decisions#Record plus projection]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="dids-as-records" outcome="chosen">

Bitemporal key resolution is a plain query, and history survives the DID host going away.

</option>

<option id="cache-only" outcome="rejected">

An expiring cache. Past signatures could not be explained after the host disappears.

</option>

## Logs only grow

A shorter or divergent log is a fork: fail, keep stored versions, notify.

- motivated_by:: [[constraints#did:webvh]]

<option id="append-only-check" outcome="chosen">

Compare the stored prefix entry by entry before accepting new entries.

</option>

<option id="latest-wins" outcome="rejected">

Replace with whatever the host serves. A compromised host could rewrite history.

</option>

## Witnesses are optional and off by default

An owner may declare did:webvh witnesses and a threshold in its log parameters, and the resolver enforces whatever a log declares; a new owner DID has pre-rotation (required) and no witnesses.

- motivated_by:: [[decisions#Composite did:webvh extension]] {weight: primary}
- motivated_by:: [[constraints#did:webvh]]

No Credenza-aware witness network exists for composite proofs (adr:0023), so requiring one would block M2. Settled with the owner on 2026-12-22.

<option id="optional-witnesses" outcome="chosen">

Enforce what the log declares; default to none.

</option>

<option id="relay-witness" outcome="rejected">

The relay's node VID witnesses every entry. It makes the relay operator a party to identity updates, against adr:0010.

</option>

<option id="two-of-three" outcome="rejected">

Require three witnesses with threshold two. No witness network exists, so M2 would be blocked.

</option>

## Route entries use a Credenza-defined service type

The owner's DID document publishes its route as a `CredenzaTSPRoute` service, which `cz-tsp` maps to `tsp_sdk` routes.

- motivated_by:: [[decisions#VID methods and TSP stack]]

This keeps the published shape independent of `tsp_sdk` releases; other TSP implementations do not find the route by themselves. Settled with the owner on 2026-12-22.

<option id="credenza-type" outcome="chosen">

`CredenzaTSPRoute`, mapped inside `cz-tsp`.

</option>

<option id="sdk-type" outcome="rejected">

Whatever service type the pinned `tsp_sdk` resolves. Interoperable by construction, but the published shape would change whenever the SDK does.

</option>

## Payload is JCS JSON with a type tag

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

## Custody decides sealing; the envelope decides sealedTo

Senders seal node-custody messages to the node VID and owner-custody messages end-to-end to the owner VID, nested inside an outer message to the node.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}
- motivated_by:: [[constraints#TSP wire protocol]]

Hosts derive `sealedTo` from the innermost receiver VID they can see, never from the payload.

<option id="nested-owner-custody" outcome="chosen">

TSP nested mode. The relay sees the inner receiver VID (enough to route and to apply envelope policy) and nothing else.

</option>

<option id="payload-custody-flag" outcome="rejected">

A custody field in the payload. The relay could not read it for owner-custody messages, and a sender could lie about it.

</option>

## Data by CID, chunked above the inline limit

Data travels inline up to 1 MiB by default (4 MiB maximum), otherwise as `credenza/chunk/v1` TSP messages assembled per (sender, CID) within 10 minutes of node time.

- motivated_by:: [[decisions#Receipts and blobs]]
- motivated_by:: [[decisions#TSP only]]

<option id="tsp-chunks" outcome="chosen">

Chunks are ordinary TSP messages, so envelope policy, quotas and relationship checks apply to every byte.

</option>

<option id="side-channel-upload" outcome="rejected">

Upload large blobs over HTTPS to a pre-signed URL. That is a second store API, forbidden by ADR 0020.

</option>

## Envelopes use tsp_sdk's post-quantum suites

`tsp_sdk =0.16.0` with its `pq` feature seals with X-Wing and signs with ML-DSA-65, so no custom suite is needed (M0 spike S2, adr:0022); the composite author signature stays on the inner message.

## TSP envelope keys sit beside the hybrid keys

A document lists the SDK's X-Wing key as `#key-2` under `keyAgreement`, its ML-DSA-65 envelope key as `#key-3` under `authentication`, and a `TSPTransport` endpoint.

- motivated_by:: [[decisions-tsp#Envelopes use tsp_sdk's post-quantum suites]] {weight: primary}
- motivated_by:: [[adr:0014]]

The SDK holds envelope keys in its own secure area and `cz-crypto` never hands it private key bytes, so the envelope keys cannot be the composite keys; `#key-1` stays the composite author key. A TSP `did:peer:2` is `V<composite>.E<X-Wing>.V<ML-DSA-65>.S<TSPTransport>`. `DidResolver` in `cz-tsp` reads these methods through `cz-resolve` (m2-tsp-identity notes N8). Settled with the owner on 2026-12-24.

<option id="reuse-key-2" outcome="chosen">

The SDK's X-Wing key is the one sealing key, `#key-2`; `#key-3` is the envelope key.

</option>

<option id="separate-pair" outcome="rejected">

A separate TSP pair referenced from the service rather than from `authentication` and `keyAgreement`: M1 documents stay as they are, but each VID has two X-Wing keys.

</option>

<option id="sdk-jwk" outcome="rejected">

The SDK's own JsonWebKey2020 layout beside the Multikeys: the SDK's parser refuses documents that also hold Multikey methods, so other TSP implementations would gain little.

</option>

## tsp_sdk is patched to keep the clock optional

`third_party/tsp_sdk` is the crates.io 0.16.0 source with `chrono/clock` enabled only by the SDK's `resolve` feature, used through `[patch.crates-io]`.

- motivated_by:: [[decisions-tsp#Envelopes use tsp_sdk's post-quantum suites]]
- motivated_by:: [[decisions-jsonld#Patched json-ld dependencies]] {note: "same fork pattern"}

The published crate turns the clock on unconditionally, and `scripts/feature-check` forbids it in the facade and binding crates, which take time from the host. The source is identical to 0.16.0; only `Cargo.toml` and one lint line differ (`PATCHES.md`). Approved by the owner on 2026-12-24 (m2-tsp-identity notes N10). It ends when an upstream release makes the clock optional; the issue draft is in `openspec/changes/archive/2026-12-25-m2-tsp-identity/upstream/`.

<option id="vendor" outcome="chosen">

A patched copy with a manifest-only diff; the dependency gate stays strict.

</option>

<option id="gate-exception" outcome="rejected">

An expiring feature-check exception for `chrono/clock` through `tsp_sdk`: no fork, but it loosens a gate.

</option>

<option id="defer-bindings" outcome="rejected">

Keep TSP out of the bindings until upstream changes: the change could not be completed.

</option>

## Replay protection is idempotency by message hash

`messageHash = sha2-256(JCS(M))`; the signature is excluded because ML-DSA signing is randomized. A duplicate returns the original outcome and is never re-evaluated.

- motivated_by:: [[decisions#Mailbox delivery]] {weight: primary}

<option id="hash-idempotency" outcome="chosen">

tiramemsu's idempotent assert gives this for free, and it makes at-least-once delivery safe.

</option>

<option id="nonce-window" outcome="rejected">

Nonces with a time window. Needs synchronized clocks, which Credenza does not trust.

</option>

## Transport is a byte carrier the host can supply

`cz-tsp` seals, opens, routes and admits; a `Transport` only moves CESR bytes to and from an endpoint.

- motivated_by:: [[decisions-transport#Browser TSP carrier]] {weight: primary}
- motivated_by:: [[decisions-transport#Relays publish an HTTPS TSP endpoint]]

Native hosts use the `tsp_sdk` transports; a wasm32 host injects its own carrier (in a browser, `fetch` and `EventSource` in the `tsp_sdk` HTTP intermediary shape), because the SDK's `async` transports do not build for `wasm32-unknown-unknown`. Browser packages stay deferred past v1; M2 fixes only the trait shape. Every relay lists an `https` TSP endpoint in its node DID document.

## Two non-TSP exceptions, each confined to one crate

HTTPS for DID resolution lives only in `cz-resolve`; APNs/FCM push lives only in `cz-push`, used only by `credenza-relay`, and carries a 16-byte random wake token.

- motivated_by:: [[decisions#TSP only]] {weight: primary}

## Browser carriers resume with a streaming fetch

The wasm32 host carrier receives with a streaming `fetch` and always sends `Last-Event-ID` as a request header, from a cursor persisted with the store, so a reload resumes where it stopped.

- motivated_by:: [[constraints#WebAssembly host limits]] {weight: primary}

Relays take the cursor only from that header, which keeps cursors (and with them, message counts) out of URLs and access logs. Settled with the owner on 2026-12-22.

<option id="streaming-fetch" outcome="chosen">

One mechanism on every host; the cursor never appears in a URL.

</option>

<option id="query-parameter" outcome="rejected">

Keep `EventSource` and pass `?cursor=` on a fresh connect. Cursors would land in proxy and access logs.

</option>

## Push lives in cz-push

The APNs/FCM sender is its own crate, `cz-push`, used only by `credenza-relay` and allowlisted beside `cz-tsp` and `cz-resolve` in the dependency check.

- motivated_by:: [[decisions#TSP only]] {weight: primary}

Its API takes only an opaque wake token and a device token, so no message content can reach it by type. Settled with the owner on 2026-12-22.

The dependency check counts normal and build edges only, so a test may use `cz-push` as a dev-dependency: the `exceptions` socket test in `cz-tsp` does, standing in for the relay (`network_check` in `scripts/feature-check`).

<option id="cz-push" outcome="chosen">

A third allowlisted crate with a content-free API.

</option>

<option id="in-cz-tsp" outcome="rejected">

Push as one more transport in `cz-tsp`. It mixes a non-TSP protocol into the TSP crate.

</option>

<option id="in-relay" outcome="rejected">

Let `credenza-relay` depend on HTTP clients. It opens the whole relay binary to non-TSP egress.

</option>

## Chunk assembly window is set per relay

The window is a relay setting (default 10 minutes, from 1 to 60), like the inline size limit, because partial assemblies are relay resources. Protocols do not declare it. Settled with the owner on 2026-12-22.

- motivated_by:: [[decisions#TSP only]]

## Builds on cz-identity from M1

`m1-storage-ingest` built `cz-identity` with full log verification, pre-rotation and owner-seeded documents (its D17).

- motivated_by:: [[decisions#VID methods and TSP stack]] {weight: primary}

This change adds network resolution (`cz-resolve`), the two verification clocks (D3), hybrid verification methods, routes and pairwise `did:peer:2` identifiers from the TSP handshake. Owner-seeded documents keep working, and resolution only adds versions.

## Relationship control messages are not in this change

Pin `tsp_sdk` with relationship support (P10) here, because sealing and routing need it. The relationship machine and its control messages belong to `m2-relay-relationships`. Until then, test fixtures pre-create relationships.

- motivated_by:: [[decisions#Milestone plan]]

## The transport decisions are accepted with this change

`tg.md/decisions-transport.md` (Browser TSP carrier, status proposed) becomes accepted when this change is archived; its reload risk is settled by D15.

- motivated_by:: [[decisions#TSP only]]
