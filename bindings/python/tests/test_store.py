"""Owner store, ingest and DID import through the Python binding (m1-storage-ingest task 5.17), and
protocols, grants and policy (m1-protocols-grants-policy task 5.14)."""
import pytest

import credenza as c
from credenza.smoke import owner_store_case, protocol_grant_case


# @tg: [[openspec:language-bindings#Same API in every language]]
def test_owner_store_case(tmp_path):
    r = owner_store_case(str(tmp_path))
    assert r["imported"].outcome == c.ImportOutcome.IMPORTED
    assert len(r["imported"].records) == 1
    assert r["admitted"].outcome == c.IngestOutcome.ADMITTED
    assert r["admitted"].witness_json == '{"t":"owner"}'
    assert r["existing"].outcome == c.IngestOutcome.EXISTING
    assert r["existing"].record_cid == r["admitted"].record_cid
    refused = r["refused"]
    assert refused.outcome == c.IngestOutcome.REFUSED
    assert (refused.stage, refused.rule) == ("admission", "malformed-message")
    assert refused.receipt is not None
    assert refused.record_cid is None


def test_store_errors_are_typed(tmp_path):
    with pytest.raises(c.CredenzaError.OwnerNotFound) as e:
        c.Store.open(str(tmp_path), "did:example:nobody", c.OpenMode.WRITE)
    assert e.value.code == "OwnerNotFound"
    store = c.Store.open(str(tmp_path), "did:example:owner", c.OpenMode.CREATE)
    assert store.owner_vid() == "did:example:owner"
    with pytest.raises(c.CredenzaError.DecodeError):
        c.Inputs.from_json('{"protocol":[]}')
    with pytest.raises(c.CredenzaError.DidInvalid):
        store.import_did(c.DidSource.peer("did:peer:2.Anot-a-key"),
                         c.OwnerSignature(signer="did:example:owner", signature="u"), 0)


# @tg: [[openspec:language-bindings#Same API in every language]]
def test_protocol_grant_case(tmp_path):
    r = protocol_grant_case(str(tmp_path))
    assert r["installed"].outcome == c.IngestOutcome.ADMITTED
    assert r["installed"].witness_json == '{"t":"owner"}'
    assert r["note"].outcome == c.IngestOutcome.ADMITTED
    assert (r["unrelated"].stage, r["unrelated"].rule) == ("envelope", "relationship-required")
    assert r["grant"].result.outcome == c.IngestOutcome.ADMITTED
    assert r["grant"].grant_id.startswith("zQm")
    assert r["granted"].outcome == c.IngestOutcome.ADMITTED
    assert r["granted"].witness_json == '{"ids":["%s"],"t":"grantChain"}' % r["grant"].grant_id
    assert r["revoked"].outcome == c.IngestOutcome.ADMITTED
    assert r["after_revoke"].outcome == c.IngestOutcome.REFUSED
    assert r["after_revoke"].stage == "admission"
    assert r["policy"].outcome == c.IngestOutcome.ADMITTED
    assert (r["denied"].stage, r["denied"].rule) == ("admission", "no-agent")
    with pytest.raises(c.CredenzaError.DecodeError):
        c.protocol_hash("not json")
