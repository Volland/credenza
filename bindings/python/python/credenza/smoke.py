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


PROTOCOL = json.dumps({
    "@context": "urn:credenza:context:protocol:v1",
    "type": "CredenzaProtocol",
    "uri": "https://example.org/notes",
    "structure": {
        "note": {"$actions": [{"who": "anyone", "can": ["create"]}], "dataFormats": ["application/json"]},
        "private": {"$actions": [], "dataFormats": ["application/json"]},
    },
})
"""A protocol whose type `note` anyone related may create and `private` only grants open."""


def protocol_grant_case(root):
    """Protocols, grants and policy (m1-protocols-grants-policy task 5.14): the owner installs
    `PROTOCOL` and a related agent writes under it; the owner issues a grant the agent writes under,
    then revokes it; the owner's policy refuses the agent's next note."""
    owner, agent = c.CompositeKey.generate(), c.CompositeKey.generate()
    owner_did, agent_did = c.peer_did(owner.public_multikey()), c.peer_did(agent.public_multikey())
    store = c.Store.open(root, owner_did, c.OpenMode.CREATE)
    for did in (owner_did, agent_did):
        source = c.DidSource.peer(did)
        store.import_did(source, c.OwnerSignature(signer=owner_did, signature=owner.sign(source.import_request())), NOW)
    related = c.Inputs.from_json(json.dumps({"relationships": [agent_did]}))
    phash = c.protocol_hash(PROTOCOL)

    def note(path, grant, n):
        data = json.dumps({"n": n}).encode()
        m = {"op": "create", "author": agent_did, "protocol": {"uri": "https://example.org/notes", "hash": phash},
             "path": [path], "dateCreated": "2027-01-15T08:00:00Z", "dataCid": c.data_cid(data),
             "dataFormat": "application/json"}
        if grant:
            m["grant"] = grant
        m = json.dumps(m)
        return c.signed_message(m, agent.sign_message(m), data)

    r = {"installed": store.install_protocol(owner, PROTOCOL, NOW + 1)}
    r["note"] = store.ingest(note("note", None, 1), related, NOW + 2)
    r["unrelated"] = store.ingest(note("note", None, 2), None, NOW + 3)
    scope = json.dumps({"protocol": phash, "protocolPath": ["private"], "actions": ["create"],
                        "validFrom": "2027-01-01T00:00:00Z"})
    r["grant"] = store.issue_grant(owner, c.GrantSpec(issuer=owner_did, grantee=agent_did, scope_json=scope,
                                                      parent=None), None, NOW + 4)
    r["granted"] = store.ingest(note("private", r["grant"].grant_id, 3), related, NOW + 5)
    r["revoked"] = store.revoke_grant(owner_did, owner, r["grant"].grant_id, None, NOW + 6)
    r["after_revoke"] = store.ingest(note("private", r["grant"].grant_id, 4), related, NOW + 7)
    policy = json.dumps({"@context": "urn:credenza:context:policy:v1", "type": "PolicyDocument",
                         "rules": [{"id": "no-agent", "stage": "admission", "deny": {"senderIn": [agent_did]}}]})
    r["policy"] = store.write_policy(owner, policy, NOW + 8)
    r["denied"] = store.ingest(note("note", None, 5), related, NOW + 9)
    return r


RECORDS = json.dumps({
    "@context": "urn:credenza:context:protocol:v1",
    "type": "CredenzaProtocol",
    "uri": "https://example.org/records",
    "structure": {
        "note": {"$actions": [], "dataFormats": ["application/json"]},
        "private": {"$actions": [], "dataFormats": ["application/json"]},
    },
})
"""A protocol whose types only the owner writes; grants open `note` to readers."""


def records_case(root):
    """The records API (m1-records-api task 7.1): the owner installs `RECORDS`, grants an agent read
    access to `note` and the agent subscribes; the owner writes two notes and a private record with
    `write_record`; the agent queries, reads and polls; the owner revokes the grant and the agent's
    subscription ends."""
    owner, agent = c.CompositeKey.generate(), c.CompositeKey.generate()
    owner_did, agent_did = c.peer_did(owner.public_multikey()), c.peer_did(agent.public_multikey())
    store = c.Store.open(root, owner_did, c.OpenMode.CREATE)
    for did in (owner_did, agent_did):
        source = c.DidSource.peer(did)
        store.import_did(source, c.OwnerSignature(signer=owner_did, signature=owner.sign(source.import_request())), NOW)
    phash = c.protocol_hash(RECORDS)
    store.install_protocol(owner, RECORDS, NOW + 1)
    scope = json.dumps({"protocol": phash, "protocolPath": ["note"], "actions": ["read"],
                        "validFrom": "2027-01-01T00:00:00Z"})
    grant = store.issue_grant(owner, c.GrantSpec(issuer=owner_did, grantee=agent_did, scope_json=scope,
                                                 parent=None), None, NOW + 2).grant_id
    sub = store.subscribe("", grant, None, NOW + 3)

    def write(path, n):
        return store.write_record(owner, c.RecordWrite(
            op=c.RecordOp.CREATE, author=owner_did, protocol_uri="https://example.org/records",
            protocol_hash=phash, path=[path], parent=None, recipient=None, grant=None,
            data=json.dumps({"n": n}).encode(), data_format="application/json"), None, NOW + 4 + n)

    r = {"written": [write("note", 1), write("private", 2), write("note", 3)]}
    r["query"] = json.loads(store.query('{"limit":10}', grant, None, NOW + 10))
    r["owner_query"] = json.loads(store.query("{}", None, None, NOW + 10))
    r["read_private"] = store.read(r["written"][1].record_cid, grant, None, NOW + 10)
    r["read_note"] = json.loads(store.read(r["written"][0].record_cid, grant, None, NOW + 10))
    r["bad_limit"] = store.query('{"limit":0}', grant, None, NOW + 10)
    r["events"] = store.poll(sub, None, NOW + 10)
    store.revoke_grant(owner_did, owner, grant, None, NOW + 11)
    write("note", 9)
    r["after_revoke"] = store.poll(sub, None, NOW + 20)
    r["ended"] = sub.is_ended()
    return r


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
        r = protocol_grant_case(os.path.join(root, "protocols"))
        assert r["granted"].outcome == c.IngestOutcome.ADMITTED, r
        r = records_case(os.path.join(root, "records"))
        assert r["query"]["total"] == 2, r
        assert r["after_revoke"] == ['{"reason":"grant-revoked","t":"ended"}'], r
    print("smoke ok")


if __name__ == "__main__":
    main()
