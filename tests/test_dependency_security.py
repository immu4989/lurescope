"""Check all universal lock variants, including extras not installed in CI."""

from pathlib import Path

from packaging.utils import canonicalize_name
from packaging.version import Version

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 (pytest dependency)
    import tomli as tomllib


def test_lock_security_floors():
    with (Path(__file__).parents[1] / "uv.lock").open("rb") as data:
        packages = tomllib.load(data)["package"]
    versions = {}
    for package in packages:
        name = canonicalize_name(package["name"])
        versions.setdefault(name, set()).add(Version(package["version"]))

    # GHSA-rr9w-vmjp-9cg9: review upstream remediation before reintroducing.
    assert "pillow" not in versions
    assert min(versions["certifi"]) >= Version("2026.10.19")
