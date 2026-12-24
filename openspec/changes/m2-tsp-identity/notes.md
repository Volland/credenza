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
