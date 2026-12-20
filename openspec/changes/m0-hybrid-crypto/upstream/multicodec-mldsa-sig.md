# Draft: multicodec pull request for ML-DSA signature codes

Status: **draft, not submitted; no longer needed by Credenza.** Written 2026-12-20 for the own
composite framing; the same day D2 switched to RFC 10073, whose signatures carry no multicodec
codes. Kept for the maintainer to submit or drop: the codes would still serve stand-alone
ML-DSA signatures in varsig.

Base: `table.csv` at commit `7765808ce7d3c6a3d1eb11e549a579a506dafe0a` (2026-12-17). The three
codes below are unassigned there.

## Title

Add ML-DSA (FIPS 204) varsig signature codes

## Rows to add (after `bip340`)

```csv
mldsa-44-sig,                   varsig,         0xd01210,       draft,      ML-DSA-44 signature; as specified by FIPS 204
mldsa-65-sig,                   varsig,         0xd01211,       draft,      ML-DSA-65 signature; as specified by FIPS 204
mldsa-87-sig,                   varsig,         0xd01212,       draft,      ML-DSA-87 signature; as specified by FIPS 204
```

## Description

The table registers ML-DSA public keys (`mldsa-44-pub` 0x1210, `mldsa-65-pub` 0x1211,
`mldsa-87-pub` 0x1212) and private keys, but no ML-DSA signature algorithm, so a self-describing
ML-DSA signature cannot be tagged today.

The codes follow the existing varsig convention of `0xd0` followed by the key code: `es256`
0xd01200 ↔ `p256-pub` 0x1200, `rs256` 0xd01205 ↔ `rsa-pub` 0x1205. The names follow
`bls12_381-g1-sig`. Signatures are the pure FIPS 204 encodings (2420, 3309 and 4627 bytes).

Use: hybrid (composite) Ed25519 + ML-DSA-65 signatures, where each half is framed as
`uvarint(code) ‖ uvarint(length) ‖ signature`, with `eddsa` 0xd0ed for the Ed25519 half.

## After merge

1. Set `CODES.ml_dsa_65_sig = 0xd01211` in `crates/cz-crypto/src/composite.rs` and record the
   merge commit in design.md "Pinned code table".
2. Freeze `crates/cz-crypto/tests/vectors/composite/v1.json` (task 5.10).
