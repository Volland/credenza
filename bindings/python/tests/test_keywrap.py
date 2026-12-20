"""Keys leave the core only sealed under the host's key-encryption key (task 6.6)."""
import pytest

import credenza as c
from conftest import Kek


# @tg: verifies:: [[openspec:language-bindings#Secret key bytes never cross the boundary#Wrapped key round trip]]
def test_wrapped_round_trip():
    kek = Kek()
    key = c.CompositeKey.generate()
    public = key.public_multikey()
    blob = key.export_wrapped(kek)
    assert blob[:4] == b"CZKW"
    del key
    again = c.CompositeKey.import_wrapped(blob, kek)
    c.verify_composite(public, '{"n":1}', again.sign('{"n":1}'))
    with pytest.raises(c.CredenzaError.KeyUnwrapFailed) as e:
        c.CompositeKey.import_wrapped(blob, Kek())
    assert e.value.code == "KeyUnwrapFailed"


def test_wrong_kek_fails_typed_for_xwing():
    blob = c.XWingKey.generate().export_wrapped(Kek())
    with pytest.raises(c.CredenzaError.KeyUnwrapFailed):
        c.XWingKey.import_wrapped(blob, Kek())
