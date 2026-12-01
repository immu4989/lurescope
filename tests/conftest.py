"""Portable contract fixtures: no adjacent source checkout is required."""

import hashlib
import json
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]

# Explicit synthetic test authority; production defaults remain loopback-only.
# This executes before test modules import the configured ASGI application.
os.environ.setdefault("LURESCOPE_HTTP_ALLOWED_HOSTS", "localhost,127.0.0.1,[::1],testserver")


@pytest.fixture
def assert_producer_copy():
    manifest = json.loads((ROOT / "tests/producer-contract.json").read_text())

    def check(relative):
        relative = str(relative)
        expected = manifest["files"][relative]
        actual = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
        assert actual == expected, (
            f"{relative} differs from producer commit {manifest['commit']}; "
            "review the producer change before updating its digest pin"
        )

    return check
