# m2-tsp-identity notes

Decisions made while implementing this change, and deviations from its design.

## N1. Started after the M1 queue (task 1.1)

`m1-storage-ingest`, `m1-protocols-grants-policy` and `m1-records-api` are archived
(`openspec/changes/archive/2026-12-23-*`), so this change builds on the owner store, ingest, the
composed inputs, `cz-identity` and `cz-query` as they are on main. It was appended to
`openspec/queue.txt` after the M1 chain finished; `m0-tiramemsu-contract` stays blocked on its
tiramemsu prerequisites P1 and P2 and is not started.

## N2. Prerequisite P10 is met by the published tsp_sdk 0.16.0

`tsp_sdk` 0.16.0 is on crates.io (Apache-2.0 OR MIT) with the `pq` feature, relationship request
and accept control messages (`make_nested_relationship_request`, `make_nested_relationship_accept`),
nested mode and routed forwarding (`forward_routed_message`), so task 1.2 pins it rather than
waiting on the TSP maintainers.

## N3. ADR 0022 accepted (task 7.2)

The owner, as ADR 0022's decision-maker, accepted it on 2026-12-24: TSP envelopes are sealed with
X-Wing and signed with ML-DSA-65 alone, because `tsp_sdk` 0.16.0 signs an envelope with one key;
the composite signature stays on the author-signed inner message, and a composite envelope type is
proposed upstream for later.

## N4. Identity resolution as built (tasks 1.3 resolver part, 1.4, 2.1–2.9)

- HTTP client for `cz-resolve`: `ureq =3.5.1` (no default features, `rustls-no-provider`) over
  `rustls =0.23.49` with the ring provider and OS roots (`rustls-native-certs =0.8.5`). It is
  blocking, so it brings no tokio or hyper, and passes the license allowlist. `webpki-roots`
  (CDLA-Permissive-2.0), `aws-lc-rs` (OpenSSL licence) and reqwest/hyper (tokio) were rejected.
  rustls deprecates the ring provider because it has no post-quantum key exchange; it is allowed
  with a justification, because the fetched did:webvh logs are public and their authenticity comes
  from the verified log, not from TLS. The client sits behind `cz-resolve`'s default `https`
  feature and is not built for wasm32, where a `fetch`-based `Fetch` is needed.
- `cz-resolve`: `Fetch` (GET only, no cookies, credentials or proxy; size and time bounded;
  `read_bounded` times out when elapsed time reaches the bound), `HttpsFetch`, `Resolver` with a
  node-time cache (TTL 5 min, stale limit 24 h, 1 MiB, 10 s), `resolve_sender`, `check_route`,
  `verify_author_at_receipt`. Redirects are followed by the resolver, at most 3, https only.
- The resolver does not write to the store: the caller persists new versions and first use through
  `cz_ingest::import_did`.
- Per-role method enforcement runs in the resolver and the onboarding helpers, not yet in
  `cz-ingest`/`cz-grants`, because existing tests use did:peer:2 owners.
- Two clocks: ingest stores `signatureVerifiedAt`; issuer proofs resolve the key at proof
  `created` and carry `issuerKeyValidAt` and `issuerKeyRotated` in the proof result (not a named
  protocol predicate); a future `created` fails the proof, and cz-grants refuses it as
  `grant-malformed` (`ProofCreatedInFuture`).
- No suite is retired yet; the "retired draft suite" scenario uses a synthetic retired pin in
  `SuiteRegistry`. The X-Wing multikey code 0x120e (`mlkem-768-x25519-pub`) is still a draft entry
  in the multicodec table.
- `did:peer:2` pairwise identifiers (2.9) are `PeerDid::generate`, which the TSP handshake calls.
- The feature check reads `scripts/network-denylist.txt`; crates below `cz-tsp`, `cz-resolve` and
  `cz-push` are allowed, and any member but `credenza-relay` that depends on `cz-push` fails.

## N5. TSP messaging as built (tasks 1.2, 1.3 push part, 3.1–3.15)

- `tsp_sdk =0.16.0` with `pq` only (no default features, no `async`). `crates/cz-tsp/PINS` records
  the wire version it implements, TSP 1.0 (`YTSP-BAA`, CESR genus AAA 2.00); the SDK's README still
  says "Revision 3", and PINS explains the mismatch. Seal: HPKE-Base with X-Wing (0x647a);
  envelope signature ML-DSA-65 (ADR 0022).
- The SDK's `async` feature cannot be used: aries-askar's `libsqlite3-sys` 0.30 clashes with
  tiramemsu's 0.38. `cz-tsp`'s `native` carriers are its own, matching the SDK's wire for tcp/tls
  (length frames), quic (uni-stream, ALPN `hq-29`) and http(s) (POST plus SSE).
- Push client (`cz-push`): hyper 1.13.1 over tokio-rustls 0.26.6 and rustls 0.23.49 (ring), ALPN
  h2, platform roots, all licenses already allowed. APNs `/3/device/<token>`, FCM
  `/v1/projects/<p>/messages:send`, recorded in `crates/cz-push/PINS`.
- rustls' ring provider is deprecated (no post-quantum TLS groups). It is allowed in `cz-tsp`,
  `cz-push` and `cz-resolve` with a justification: TLS is only a carrier, the envelope is X-Wing and
  ML-DSA-65, and did:webvh logs are authenticated by the log. A hybrid TLS group is a follow-up.
- Seal suite is inferred, because TSP has no KEM code point: a non-HPKE crypto type, a non-X-Wing
  receiver key or a ciphertext shorter than 1136 bytes is `seal-suite` before decryption, as is an
  HPKE open failure after the signature verifies; any other open failure, a bad outer signature
  included, is `envelope-malformed`; an unresolvable sender is `author-unresolvable`.
- cz-ingest: the replay check by message hash runs only after the author signature verifies, so the
  same message under a new signature is `Existing`; `hold_opaque` (`HeldEnvelope`, vocab
  `INNER_RECEIVER`, `HELD`) keeps the held-receipt write inside cz-ingest, as the single-write-path
  test requires.
- There is no `credenza-relay` crate yet; task 3.2 enumerates the sockets of a relay fixture in its
  own test binary (`lsof` on macOS, `/proc` on Linux, loopback only), with resolution and push
  through their seams. `cz_tsp::admit` is native-only, because cz-core's compose and ingest are
  gated off wasm.
- Chunks are binary: a JCS header, `\n`, then the raw bytes, so a 1 MiB chunk fits the envelope
  bound (inline limit 1 MiB by default, 4 MiB at most, plus 64 KiB framing).
- In the tests the relay and the core share one store fixture.
- A `fuzz_payload` target joins `fuzz_envelope` for the new `cz-model::wire` parsers (60 s and 30 s
  runs, no crash).

## N6. Advisory RUSTSEC-2026-0620 ignored until 2027-06-30 (task 1.3)

`cargo deny` reports RUSTSEC-2026-0620 (curve25519-dalek AVX-512 scalar multiplication) for
curve25519-dalek 4.1.3, which reaches the build only through `tsp_sdk` 0.16.0 (ed25519-dalek 2,
x25519-dalek 2, crypto_box 0.9). Credenza's own crates use the fixed 5.1.0. In 4.1.3 the affected
backend is selected only under a nightly compiler on x86_64 CPUs with AVX-512, and the toolchain is
pinned to stable. The owner approved an ignore on 2026-12-24, expiring 2027-06-30 (pin-checked).
Drop it when `tsp_sdk` moves to curve25519-dalek 5.

## N7. The cz-push rule counts shipped edges only

`scripts/feature-check` allows only `credenza-relay` to depend on `cz-push` (D16). Until now it
counted every dependency kind. The network check counts only normal and build edges
(`-e features,normal,build`). `cz-tsp` uses `cz-push` only as a dev-dependency, for the
`exceptions` socket-enumeration test (3.2), which stands in for the relay until `credenza-relay`
exists in m2-relay-relationships. The push rule now counts the same edges as the network check, so
that test passes and a shipped dependency on `cz-push` from any other crate still fails.

## N8. TSP envelope keys sit beside the hybrid keys; the resolver seam is filled

`tsp_sdk` makes and holds a party's envelope keys in its own secure area: ML-DSA-65 for the
envelope signature and X-Wing for the seal (adr:0022). `cz-crypto` never hands private key bytes to
another library (adr:0014). So these keys cannot be the M1 composite or X-Wing keys, and the design
did not say where a document publishes them. The owner chose on 2026-12-24:

- `#key-1`, the composite author key, stays under `authentication` and `assertionMethod`.
- `#key-2`, under `keyAgreement`, is the SDK's X-Wing key: the one key messages to the VID are
  sealed to.
- `#key-3`, a new ML-DSA-65 Multikey (multicodec `mldsa-65-pub`, 0x1211, already pinned for the
  composite frame), goes under `authentication` as the envelope key.
- A `TSPTransport` service, `#tsp-transport`, gives the TSP endpoint (the SDK's service type).
- A TSP `did:peer:2` is `V<composite>.E<X-Wing>.V<ML-DSA-65>.S<TSPTransport>`, so its keys number
  the same way.

The rejected options: a separate TSP key pair outside `authentication` and `keyAgreement`, which
gives two X-Wing keys per VID; and the SDK's JsonWebKey2020 layout, which the SDK's own parser
refuses beside Multikey methods.

As built:
- `cz-identity`:
  - `tsp_methods` reads the three methods by type, so a `did:peer:2` and a `did:web` or
    `did:webvh` document read alike; when any is missing it returns `NoTspMethods`.
  - `with_tsp` adds them to a document; `peer_did_tsp` builds the identifier.
  - `peer_document` now decodes `S` services (base64url JSON with the numalgo 2 abbreviations) and
    lists them as `#service` and `#service-1`. Before, it only checked their encoding. A service
    element that is not a service object is refused with `DidInvalid`.
- `cz-tsp`:
  - `Party::generate_peer` creates both keys in a `SoftwareSecureArea` and binds them to the
    computed `did:peer:2` with `OwnedVid::in_area`.
  - `Pairwise::generate` adds a fresh composite author key. It is what the relationship handshake
    of m2-relay-relationships calls (D19 keeps the handshake out of this change). It is used here
    in place of `PeerDid::generate`, whose X-Wing key `cz-crypto` holds and the SDK could not open
    with.
  - `Party::document` publishes a party's document.
  - `ResolvedVid::from_document` maps the methods to `TspKeys`.
  - `DidResolver` implements the `Resolver` seam over `cz_resolve::Resolver`, with the document
    version in force at the node time asked.
- `cz-resolve`:
  - `refresh` fetches inside the TTL, for the seam's `refresh` flag. The stale fallback and
    `did:peer:2` still apply.
  - The workspace now depends on it without default features. `cz-tsp` takes the resolver logic
    without the HTTPS client, and the host injects the `Fetch`, so the HTTPS exception stays in
    `cz-resolve` (D14), and `cz-tsp` still builds for wasm32.
- A TSP counterparty may hold any role, so `DidResolver` resolves a VID in the role its method
  implies:
  - `did:webvh` as an owner;
  - `did:web` as a node;
  - `did:peer:2` as pairwise.

  The role a relationship requires is checked where it is known, when the relationship is formed.
