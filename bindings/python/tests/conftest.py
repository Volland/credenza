"""Shared helpers: the repository root, the conformance files and a test key-encryption key."""
import json
import os
import pathlib

import pytest

import credenza as c

ROOT = pathlib.Path(__file__).resolve().parents[3]
CONFORMANCE = ROOT / "target" / "conformance"


class Kek(c.KeyEncryptionKey):
    """A test key-encryption key (XOR with a random pad); a real host uses the OS keychain."""

    def __init__(self):
        self.pad = os.urandom(32)

    def wrap(self, dek):
        return bytes(a ^ b for a, b in zip(dek, self.pad))

    def unwrap(self, wrapped):
        return bytes(a ^ b for a, b in zip(wrapped, self.pad))


@pytest.fixture(scope="session")
def expected_lines():
    path = CONFORMANCE / "expected.jsonl"
    if not path.exists():
        pytest.fail("run `cargo run -p cz-oracle --bin expected` first")
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


@pytest.fixture(scope="session")
def contexts():
    return json.loads((CONFORMANCE / "contexts.json").read_text())
