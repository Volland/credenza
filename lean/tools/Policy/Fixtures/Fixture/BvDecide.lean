/- Seeded violation `no-native-decide`: `bv_decide` (Credenza keeps no allowlist). -/
import Std.Tactic.BVDecide
example (x : BitVec 8) : x &&& x = x := by bv_decide
