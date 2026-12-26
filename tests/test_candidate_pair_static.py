"""Offline CLI checks for a candidate pair that must never be imported."""

import json
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
from candidate_pair_fixture import argv, pair

from scripts.check_installed_wheel import check_installation

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check_candidate_pair.py"


def run_static(tmp_path, options, *, code, probe=False):
    args = argv(options)
    if probe:
        args.append("--probe-reviewed-pair")
    result = subprocess.run(
        [sys.executable, "-B", "-I", "-S", str(SCRIPT), *args],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=15,
    )
    for package in ("lurebench", "lurescope"):
        assert not (tmp_path / f"{package}.executed").exists()
    assert result.returncode == code, result
    if code == 2:
        assert not result.stdout
        assert result.stderr.strip()
        for detail in (str(tmp_path), "__init__.py", "Traceback", "private-"):
            assert detail not in result.stderr
        return

    assert not result.stderr
    report = json.loads(result.stdout)
    site = Path(options["--installed-root"])
    expected = {
        f"lure{role}": check_installation(
            options[f"--{role}-wheel"],
            options[f"--{role}-root"],
            f"lure{role}",
            site_packages=site,
            expected_sha256=options[f"--{role}-sha256"],
            data_root=site if role == "scope" else None,
        )
        for role in ("bench", "scope")
    }
    assert set(report) == {
        "schema",
        "installations",
        "locked_producer",
        "lock_wheel_matches",
        "probe",
        "release_authorized",
        "authenticated",
    }
    assert report["schema"] == "lure-candidate-pair-v1"
    assert report["installations"] == expected
    assert report["probe"] == ("blocked" if probe else "not_requested")
    assert report["release_authorized"] is False
    assert report["authenticated"] is False
    lock = Path(options["--scope-root"]) / "uv.lock"
    producer = tomllib.loads(lock.read_text(encoding="utf-8"))["package"][0]
    wheel = producer["wheels"][0]
    assert report["locked_producer"] == {
        "version": producer["version"],
        "filename": wheel["url"].rsplit("/", 1)[1],
        "sha256": wheel["hash"].removeprefix("sha256:"),
    }
    return report


def test_matching_pair_is_static_by_default(tmp_path):
    options = pair(tmp_path)
    report = run_static(tmp_path, options, code=0)
    assert all(item["matches"] for item in report["installations"].values())
    assert report["locked_producer"]["sha256"] == options["--bench-sha256"]
    assert report["lock_wheel_matches"] is True


@pytest.mark.parametrize("probe", [False, True])
@pytest.mark.parametrize("role", ["bench", "scope"])
def test_wrong_candidate_pin_blocks_execution(tmp_path, role, probe):
    options = pair(tmp_path)
    options[f"--{role}-sha256"] = "0" * 64
    report = run_static(tmp_path, options, code=1, probe=probe)
    assert report["installations"][f"lure{role}"]["status"] == "wheel_pin_mismatch"
    assert report["lock_wheel_matches"] is (role == "scope")


@pytest.mark.parametrize("probe", [False, True])
@pytest.mark.parametrize("role", ["bench", "scope"])
def test_reviewed_source_mismatch_is_invalid_input(tmp_path, role, probe):
    options = pair(tmp_path)
    source = Path(options[f"--{role}-root"]) / f"lure{role}" / "__init__.py"
    source.write_bytes(source.read_bytes() + b"\n# private-source\n")
    run_static(tmp_path, options, code=2, probe=probe)


@pytest.mark.parametrize("probe", [False, True])
@pytest.mark.parametrize("package", ["lurebench", "lurescope"])
def test_installed_drift_blocks_execution(tmp_path, package, probe):
    options = pair(tmp_path)
    installed = Path(options["--installed-root"]) / package / "main.py"
    installed.write_bytes(installed.read_bytes().replace(b"private-0", b"private-1"))
    report = run_static(tmp_path, options, code=1, probe=probe)
    drift = report["installations"][package]
    assert drift["status"] == "drift"
    assert drift["counts"]["changed"] == 1
    assert report["lock_wheel_matches"] is True


def test_different_locked_digest_fails_despite_matching_installations(tmp_path):
    options = pair(tmp_path, lock_matches=False)
    report = run_static(tmp_path, options, code=1)
    assert all(item["matches"] for item in report["installations"].values())
    locked = report["locked_producer"]
    assert locked["filename"] == Path(options["--bench-wheel"]).name
    assert locked["sha256"] != options["--bench-sha256"]
    assert report["lock_wheel_matches"] is False


def test_same_digest_for_different_locked_wheel_is_not_a_match(tmp_path):
    options = pair(tmp_path)
    lock = Path(options["--scope-root"]) / "uv.lock"
    version = Path(options["--bench-wheel"]).name.split("-")[1]
    lock.write_text(lock.read_text(encoding="utf-8").replace(version, "9.8.7"), encoding="utf-8")
    report = run_static(tmp_path, options, code=1)
    assert all(item["matches"] for item in report["installations"].values())
    locked = report["locked_producer"]
    assert locked["filename"] != Path(options["--bench-wheel"]).name
    assert locked["sha256"] == options["--bench-sha256"]
    assert report["lock_wheel_matches"] is False
