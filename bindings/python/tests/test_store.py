"""Owner store, ingest and DID import through the Python binding (m1-storage-ingest task 5.17),
protocols, grants and policy (m1-protocols-grants-policy task 5.14), and the records API
(m1-records-api task 7.1)."""
import json

import pytest

import credenza as c
from credenza.smoke import owner_store_case, protocol_grant_case, records_case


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


# @tg: [[openspec:language-bindings#Same API in every language]]
def test_records_case(tmp_path):
    r = records_case(str(tmp_path))
    notes = [r["written"][0].record_cid, r["written"][2].record_cid]
    assert all(w.outcome == c.IngestOutcome.ADMITTED for w in r["written"])
    assert [row["record"]["id"] for row in r["query"]["rows"]] == notes
    assert r["query"]["total"] == 2 and r["query"]["next"] is None
    assert r["written"][1].record_cid in [row["record"]["id"] for row in r["owner_query"]["rows"]]
    assert r["read_private"] == '{"error":"NotFound"}'
    assert r["read_note"]["row"]["record"]["id"] == notes[0]
    assert r["bad_limit"] == '{"error":"InvalidQuery","field":"limit"}'
    assert r["events"] == ['{"id":"%s","t":"deliver"}' % n for n in notes]
    assert r["after_revoke"] == ['{"reason":"grant-revoked","t":"ended"}']
    assert r["ended"]


def test_records_errors_are_typed(tmp_path):
    store = c.Store.open(str(tmp_path), "did:example:owner", c.OpenMode.CREATE)
    with pytest.raises(c.CredenzaError.DecodeError) as e:
        store.subscribe('{"t":"nope"}', None, None, 0)
    assert e.value.code == "DecodeError"
    sub = store.subscribe("", "zQmnope", None, 0)
    assert store.poll(sub, None, 0) == ['{"error":"NoAuthority"}']
    assert json.loads(store.query("{}", None, None, 0))["rows"] == []
