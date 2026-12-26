"""Exercise the opt-in pair probe through the isolated CLI only."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from candidate_pair_fixture import argv, pair

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check_candidate_pair.py"
PACKAGES = ("lurebench", "lurescope")


def run_probe(tmp_path, options, code):
    # A second, compatible pair has distinct markers if either import escapes the target.
    ambient = tmp_path / "ambient"
    decoy = pair(ambient)
    result = subprocess.run(
        [sys.executable, "-B", "-I", "-S", str(SCRIPT), *argv(options), "--probe-reviewed-pair"],
        cwd=decoy["--scope-root"],
        env={**os.environ, "PYTHONPATH": decoy["--installed-root"]},
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert not list(ambient.glob("*.executed"))
    assert result.returncode == code
    assert not result.stderr
    for detail in (str(tmp_path), "private-", "Traceback", "ValueError", "exact-binomial-tails"):
        assert detail not in result.stdout
    report = json.loads(result.stdout)
    assert report["release_authorized"] is False
    assert report["authenticated"] is False
    return report


@pytest.mark.parametrize(
    "probe,lock_matches,expected,code",
    [
        ("supported", True, "supported", 0),
        ("supported", False, "supported", 1),
        ("unsupported", True, "unsupported", 1),
        ("malformed", True, "unsupported", 1),
        ("raises", True, "unsupported", 1),
    ],
)
def test_reviewed_pair_probe(tmp_path, probe, lock_matches, expected, code):
    options = pair(tmp_path, lock_matches=lock_matches, probe=probe)
    report = run_probe(tmp_path, options, code)
    assert report["probe"] == expected
    assert report["lock_wheel_matches"] is lock_matches
    for package in PACKAGES:
        assert report["installations"][package]["matches"] is True
        assert (tmp_path / f"{package}.executed").is_file()


@pytest.mark.parametrize("package", PACKAGES)
def test_missing_target_package_never_falls_back_to_checkout(tmp_path, package):
    options = pair(tmp_path)
    (Path(options["--installed-root"]) / package).rename(tmp_path / "removed")
    report = run_probe(tmp_path, options, 1)
    assert report["probe"] == "blocked"
    assert report["installations"][package]["counts"]["missing"] > 0
    assert not list(tmp_path.glob("*.executed"))
