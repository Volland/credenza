"""`python -m credenza.smoke`: one call of each kind through the installed wheel (task 7.3)."""
import json
import os
import tempfile

from . import credenza_ffi as c

NOW = 1_800_000_000_000
"""2027-01-15T08:00:00Z."""

NOTES = json.dumps({
    "protocols": [{"hash": "P1", "rules": [{"path": ["note"], "custody": "node",
                                             "actions": [{"who": {"t": "anyone"}, "can": ["create"]}]}]}]
})
"""Compiled inputs with protocol `P1`, whose type `note` anyone may create."""


class _Kek(c.KeyEncryptionKey):
    """A test key-encryption key (XOR with a random pad); a real host uses the OS keychain."""

    def __init__(self):
        self._pad = os.urandom(32)

    def wrap(self, dek):
        return bytes(a ^ b for a, b in zip(dek, self._pad))

    def unwrap(self, wrapped):
        return bytes(a ^ b for a, b in zip(wrapped, self._pad))


def owner_store_case(root):
    """The owner-store case (m1-storage-ingest task 5.17): a fresh composite key's did:peer:2 opens a
    store under `root`, imports its own DID, ingests one owner message twice and a malformed payload."""
    key = c.CompositeKey.generate()
    did = c.peer_did(key.public_multikey())
    store = c.Store.open(root, did, c.OpenMode.CREATE)
    source = c.DidSource.peer(did)
    imported = store.import_did(source, c.OwnerSignature(signer=did, signature=key.sign(source.import_request())), NOW)
    message = json.dumps({
        "op": "create",
        "author": did,
        "protocol": {"uri": "https://example.com/protocols/notes", "hash": "P1"},
        "path": ["note"],
        "dateCreated": "2027-01-15T08:00:00Z",
    })
    signed = c.signed_message(message, key.sign_message(message), None)
    inputs = c.Inputs.from_json(NOTES)
    admitted = store.ingest(signed, inputs, NOW)
    existing = store.ingest(signed, inputs, NOW + 1)
    refused = store.ingest(b"not a message", inputs, NOW)
    return {"imported": imported, "admitted": admitted, "existing": existing, "refused": refused}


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
    with tempfile.TemporaryDirectory() as root:
        r = owner_store_case(root)
        assert r["admitted"].outcome == c.IngestOutcome.ADMITTED, r
        assert r["existing"].outcome == c.IngestOutcome.EXISTING, r
        assert r["refused"].rule == "malformed-message", r
    print("smoke ok")


if __name__ == "__main__":
    main()
