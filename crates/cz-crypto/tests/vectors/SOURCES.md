# Known-answer vector sources

Every file under `tests/vectors/` comes from a published source or from a pinned program; none is
edited by hand.

| Directory | Source | Version |
|---|---|---|
| `rfc8785/input/`, `rfc8785/output/` | The six sample documents of the RFC 8785 reference implementation, `github.com/cyberphone/json-canonicalization`, `testdata/input` and `testdata/output` | commit `32a48195b9b20fe67b1795e39e4509f14d860b45` (fetched 2026-12-20) |
| `rfc8785/numbers.txt` | RFC 8785 Appendix B, "Number Serialization Samples": IEEE-754 bit pattern and expected text (empty for NaN and Infinity) | RFC 8785 (June 2020), `rfc-editor.org/rfc/rfc8785.txt` |
| `tiramemsu/signed-bundles.jsonl` | Bundles signed by tiramemsu's `SignedBundle::sign` (Ed25519 over its RFC 8785 canonical JSON of `{alg, bundle, keyId, signedAt}`), keys `[k; 32]` for k = 1..9; each line holds `SignedBundle::to_json()` and the key and signature in hex | tiramemsu commit `360167bdefeef4e3ec09ac24ab767bf859dca5dd`, feature `signing` |
| `acvp/mldsa65-keygen.json` | NIST ACVP-Server `gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json`, group `ML-DSA-65` (25 cases; `sk` stored as SHA-256) | ACVP-Server commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01) |
| `acvp/mldsa65-siggen.json` | same, `ML-DSA-sigGen-FIPS204`, group ML-DSA-65 / deterministic / external / pure (15 cases) | same commit |
| `acvp/mldsa65-sigver.json` | same, `ML-DSA-sigVer-FIPS204`, group ML-DSA-65 / external / pure (15 cases, valid and invalid) | same commit |
| `acvp/mlkem768-keygen.json` | same, `ML-KEM-keyGen-FIPS203`, group `ML-KEM-768` (25 cases; `dk` stored as SHA-256) | same commit |
| `acvp/mlkem768-encap.json`, `acvp/mlkem768-decap.json` | same, `ML-KEM-encapDecap-FIPS203`, ML-KEM-768 encapsulation (25) and decapsulation (10, valid and modified ciphertexts) | same commit |
| `xwing/draft-06.json` | `draft-connolly-cfrg-xwing-kem-06`, Appendix C (3 vectors); identical to the `test-vectors.json` shipped with RustCrypto `x-wing` 0.1.1 | `ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-06.txt` |
| `rfc8032/ed25519.json` | RFC 8032 section 7.1 (TEST 1, 2, 3, 1024, SHA(abc)) | `rfc-editor.org/rfc/rfc8032.txt` |

`extract.py` produces every file above except `rfc8785/` and `tiramemsu/` from the downloaded sources:
`python3 -I extract.py <download dir> .` (the X-Wing draft saved as `draft-connolly-cfrg-xwing-kem-06.txt`).
