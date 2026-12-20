"""Errors cross as typed exceptions whose `code` is the variant name (task 6.6)."""
import pytest

import credenza as c


# @tg: [[openspec:language-bindings#Errors are typed and panics do not cross]]
def test_malformed_signature_is_typed():
    key = c.CompositeKey.generate()
    with pytest.raises(c.CredenzaError.MalformedSignature) as e:
        c.verify_composite(key.public_multikey(), "{}", "not a signature")
    assert e.value.code == "MalformedSignature"


def test_tampered_payload_is_signature_invalid():
    key = c.CompositeKey.generate()
    sig = key.sign('{"a":1}')
    with pytest.raises(c.CredenzaError.SignatureInvalid) as e:
        c.verify_composite(key.public_multikey(), '{"a":2}', sig)
    assert e.value.code == "SignatureInvalid"


def test_unknown_context_is_typed():
    class Empty(c.ContextStore):
        def get(self, url):
            return None

    doc = '{"@context":"https://example.org/unpinned","@id":"urn:x"}'
    with pytest.raises(c.CredenzaError.UnknownContext):
        c.expand(doc, c.PinManifest.builtin(), Empty(), c.default_limits(), c.ExpandOptions(base=None, expand_context=None, json_ld_1_0=False))
