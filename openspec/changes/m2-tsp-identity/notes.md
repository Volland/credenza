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
