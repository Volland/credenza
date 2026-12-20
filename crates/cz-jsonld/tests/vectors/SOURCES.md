# Test vector sources

| Path | Source |
|---|---|
| `eddsa-rdfc-2022/*` | W3C *Data Integrity EdDSA Cryptosuites v1.0*, Recommendation 15 May 2025 (`https://www.w3.org/TR/2025/REC-vc-di-eddsa-20250515/`), appendix "Representation: eddsa-rdfc-2022"; files as published in `w3c/vc-di-eddsa` `TestVectors/eddsa-rdfc-2022/` (commit `07cb4c563ede1ab4bbffeaeb3d233f9845beae11`), whose values are the Recommendation's |
| `contexts/credentials-examples-v2.jsonld` | `https://www.w3.org/ns/credentials/examples/v2`, fetched 2026-12-20, SHA-256 `57393fbc69d6efb9b9b5dc9cb6b9880b0944360abfe2eaf459c9e58cf2279d7c`; pinned by the tests only, not built in |
| `suites/json-ld-api`, `suites/rdf-canon` | git submodules at the commits in `suites/PINS` |
