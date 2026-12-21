# Design

Seeded fixture for scripts/spec-lean-consistency: one critical-path capability, `widgets`.

## Cross-cutting invariants

| Invariant | ADRs | Carried by |
|---|---|---|
| Widgets behave | 0000 | `widgets#Widgets are ok`, `widgets#Widgets are fine` |

## Capability designs

### widgets

#### Lean model

```lean
theorem widget_ok : True
theorem widget_total : True
```

#### Oracle

Kind `widget-trace`, registered in `lean/oracle/kinds.toml`, compared with `hybrid-signatures` style JCS.
