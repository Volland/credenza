"""`python -m credenza.smoke`: one call of each kind through the installed wheel (task 7.3)."""
import os

from . import credenza_ffi as c


class _Kek(c.KeyEncryptionKey):
    """A test key-encryption key (XOR with a random pad); a real host uses the OS keychain."""

    def __init__(self):
        self._pad = os.urandom(32)

    def wrap(self, dek):
        return bytes(a ^ b for a, b in zip(dek, self._pad))

    def unwrap(self, wrapped):
        return bytes(a ^ b for a, b in zip(wrapped, self._pad))


def main():
    key = c.CompositeKey.generate()
    sig = key.sign('{"hello":"world"}')
    c.verify_composite(key.public_multikey(), '{"hello":"world"}', sig)
    kek = _Kek()
    again = c.CompositeKey.import_wrapped(key.export_wrapped(kek), kek)
    assert again.public_multikey() == key.public_multikey()
    xw = c.XWingKey.generate()
    assert xw.open(b"aad", c.seal(xw.public_key(), b"aad", b"hi")) == b"hi"
    assert c.jcs('{"b":1,"a":2}') == '{"a":2,"b":1}'
    print("smoke ok")


if __name__ == "__main__":
    main()
