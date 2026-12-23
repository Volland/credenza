# m1-records-api notes

Decisions made while implementing this change, and deviations from its design.

## N1. Built on the two archived M1 changes (task 1.2)

`m1-storage-ingest` and `m1-protocols-grants-policy` are archived
(`openspec/changes/archive/2026-12-23-*`), so `cz-query` builds on the owner store, the composed
production inputs (`cz_core::with_inputs`) and cz-grants' `visible`-based reads as they are on main.
This change also carries the `Open subscription` scenario of `grant-lifecycle` (task 5.4a), deferred
from `m1-protocols-grants-policy` (its notes N8) because subscriptions are built here.
