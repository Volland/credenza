/- Model unit tests (Scope). -/
import CredenzaTests.Authz.Check

open Credenza.Authz

#guard inWindow ⟨20, some 30⟩ 30 = false
#guard inWindow ⟨20, some 30⟩ 29 = true
#guard inWindow ⟨20, none⟩ 19 = false
#guard Window.inside ⟨20, some 90⟩ ⟨0, some 100⟩ = true
#guard Window.inside ⟨20, none⟩ ⟨0, some 100⟩ = false
