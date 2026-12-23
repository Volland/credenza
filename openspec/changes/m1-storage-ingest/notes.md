# Implementation notes: m1-storage-ingest

Decisions taken while implementing, where the design left a choice open or reality differed from it.

## N1. did:webvh vectors come from the companion test-suite repository (task 1.2)

The design pins the did:webvh specification at `decentralized-identity/didwebvh` commit `b471e09b`
and says its vectors are vendored from that commit. That commit carries no test vectors: the
repository holds the specification only. The vectors live in
`decentralized-identity/didwebvh-test-suite`, vendored at commit
`435139032d93903859fc090cbf2ee2100a2e45ff` (2026-11-04) under `crates/cz-identity/tests/vectors/`
with its Apache-2.0 licence. `PINS` names both commits. Each scenario has a `script.yaml` and, per
implementation, a `did.jsonl` and that implementation's `resolutionResult.json`; negative scenarios
are marked `negative: true`.

## N2. tiramemsu pin (task 1.1)

`tiramemsu` is pinned in the workspace `Cargo.toml` by git revision
`360167bdefeef4e3ec09ac24ab767bf859dca5dd` (main on 2026-12-23), which contains
`dc6914b914c5d00cc3ba921093bdafd96e55e24b` (the archived crypto-shredding change).

## N3. The blob key is a sealed literal of the record (design D2)

tiramemsu's crypto-shredding keeps its per-subject keys inside the file (AES-SIV, `seal_key`
table) and exposes no key material, so `cz-store` cannot encrypt blobs "under the record's
data-subject key" directly. Instead each record gets a random 256-bit ChaCha20-Poly1305 content
key, stored as the literal of the `sys:sensitive` predicate `cz:contentKey` on the record node.
tiramemsu seals that literal under the record's data-subject key, and `Tx::erase_subject(record)`
destroys it. After erasure the key reads as `Value::Erased` and the blob cannot be decrypted, which
is the property D2 asks for. The CID stays the associated data.

## N4. cz-identity API differs from the design's sketch (group 4)

- `WebvhLog::verify(log, &VerifyOptions { now, witness_proofs, did })`, not `verify(&[u8])`: the
  future-`versionTime` rule (5-minute tolerance) needs a clock, witnessed logs need the witness
  file, and the did-match rule needs the requested DID.
- `IdentityError` adds `DidInvalid { reason }` (DID parsing, the spec's `invalidDid`) and
  `CreateFailed { reason }` (owner-log creation and fixture writing).
- `OwnerLog::create(&OwnerLogInput, rng)` takes the update and assertion keys directly; a pure crate
  has no keystore. The fresh pre-rotation key is returned as `NextKeys`, and the log holds only its
  hash.
- A method-version change in the middle of a log is refused (`method`): the only two methods are
  standard 1.0 and the composite extension, so any change is a downgrade or a key-type switch.
- Extension witness proofs sign `{"proof": cfg, "entry": {"versionId": vid}}` with
  `credenza-composite-jcs-v1`; adr:0023 spells out the payload only for entry proofs.
- Pre-rotation is checked before the entry proof, so a stolen-key entry reports `pre-rotation`.
- IDNA is partial: domains are lowercased and non-ASCII labels Punycode-encoded (RFC 3492), but no
  UTS 46 / IDNA2008 tables (NFC, CONTEXTJ, bidi). Raw Unicode is still refused by the DID ABNF.
- Limits: log 1 MiB, 10,000 entries, witness file 1 MiB. A composite entry is about 13 KB, so an
  owner log holds roughly 80 entries.

## N5. did:webvh vector results

All 106 vendored `did.jsonl` files pass, none excluded. Positive logs verify and their DID document
and core metadata match each implementation's `resolutionResult.json`. Comparisons ignore fields the
implementations write differently: `witness`, `watchers` and `ttl` metadata; relative versus
absolute implicit-service ids; the bare `state` of deactivated DIDs. Python's
`multi-update/resolutionResult.{1,2}.json` actually hold version 3 (a bug in that implementation),
on an explicit allowlist. The twelve negative log scenarios fail with named `LogInvalid` reasons.
The seven DID-string scenarios ship an empty log; their content is checked through
`WebvhDid::from_did_url`. The `webvh_log` fuzz target ran for 60 s (1.8 M runs) and again seeded with
the vectors, with no crash.
