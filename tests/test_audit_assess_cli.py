"""Pre-draw CLI decisions and redaction using synthetic registrations."""

import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

import lurescope
from lurescope.cli import main

PIN = "b" * 64
PINNED = ["--family", "private-family", "--expected-family-sha256", PIN]
SITES = ["--site", "3", "1", "--site", "1", "0"]
ARGS = [*PINNED, *SITES, "--max-total", "0"]


@pytest.fixture
def assess(monkeypatch):
    api = Mock(spec=["assess"])
    monkeypatch.setattr(lurescope, "audit_family", api, raising=False)
    monkeypatch.setitem(sys.modules, "lurescope.audit_family", api)
    for module in ("lurebench", "lurescope.shadow", "lurescope.unrouted"):
        monkeypatch.setitem(sys.modules, module, None)
    return api.assess


@pytest.mark.parametrize("capacity,target,status", [(3, 3, 0), (1, 3, 1), (3, 0, 1), (1, 0, 1)])
def test_prints_assessment_even_when_not_ready(capacity, target, status, tmp_path):
    from test_audit_family_io import _digest, _encode, _site, _snapshot

    budget = {
        "sites": 2, "confidence_bps": 9500, "site_confidence_bps": 9750,
        "coverage_floor_bps": 9500, "unused_alpha_bps": 0,
    }
    raw = _encode({
        "schema": "lurescope-unrouted-registration-v1", "budget": budget,
        "plans": [_site(2)[0], _site(1)[0]],
    })
    family = tmp_path / "private-family"
    family.write_bytes(raw)
    family.chmod(0o600)
    before = _snapshot(tmp_path)
    root = Path(__file__).resolve().parents[1]
    script = """
import sys
sys.path.insert(0, sys.argv.pop(1))
from lurescope.cli import main
status = main()
assert not {"lurebench", "lurescope.shadow", "lurescope.unrouted"}.intersection(sys.modules)
sys.exit(status)
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", script, str(root), "audit-family", "assess",
         "--family", family, "--expected-family-sha256", _digest(raw),
         "--site", str(capacity), "1", "--site", "1", "0", f"--max-total={target}"],
        cwd=tmp_path, capture_output=True, text=True,
    )
    assert result.returncode == status
    assert not result.stderr
    assert _snapshot(tmp_path) == before
    assert json.loads(result.stdout) == {
        "schema": "lurescope-unrouted-assessment-v1",
        "family_sha256": _digest(raw),
        "budget": budget,
        "max_total": target,
        "within_capacity": capacity >= 2,
        "within_target": target >= 3,
        "ready": status == 0,
        "reviews": 3,
        "projected_upper_total": 3,
        "sites": [
            {"population": 3, "capacity": capacity, "reserve": 1, "sample": 2, "upper_total": 2},
            {"population": 2, "capacity": 1, "reserve": 0, "sample": 1, "upper_total": 1},
        ],
        "optimality_verified": False,
        "sources_verified": False,
    }


def test_repeated_limits_at_upper_bounds(assess, capsys):
    sites = ["--site", "1000", "10"] * 32
    assess.return_value = {"ready": True}
    assert main(["audit-family", "assess", *PINNED, *sites, "--max-total", "512"]) == 0
    assess.assert_called_once_with(
        Path("private-family"), [{"capacity": 1000, "reserve": 10}] * 32,
        expected_family_sha256=PIN, max_total=512,
    )
    assert not capsys.readouterr().err


def _rejected(args, capsys):
    assert main(["audit-family", "assess", *args]) == 2
    captured = capsys.readouterr()
    assert captured.err and not captured.out
    for secret in ("private-", PIN, "Traceback"):
        assert secret not in captured.err


def test_required_singletons_and_literal_option_names(assess, capsys):
    for i, option in enumerate(ARGS):
        if option.startswith("--"):
            _rejected([*ARGS[:i], option[:-1], *ARGS[i + 1:]], capsys)
        if option in {"--family", "--expected-family-sha256", "--max-total"}:
            _rejected([*ARGS[:i], *ARGS[i + 2:]], capsys)
            _rejected([*ARGS, f"{option}={ARGS[i + 1]}"], capsys)
    assess.assert_not_called()


@pytest.mark.parametrize("count", [0, 1, 33])
def test_invalid_site_count(count, assess, capsys):
    _rejected([*PINNED, *(["--site", "1", "0"] * count), "--max-total", "1"], capsys)
    assess.assert_not_called()


@pytest.mark.parametrize("args", [
    [*ARGS, "--out", "private-out"], [*ARGS, "--report", "private-report", PIN],
    [*ARGS, "--confidence-bps", "9500"], [*ARGS, "private-extra"],
    [*ARGS, "--site", "2"], [*ARGS, "--site", "1", "2"],
    [*ARGS, "--site", "11", "11"], [*ARGS, "--site", "0", "0"],
    [*ARGS, "--site", "1001", "0"], [*ARGS[:-1], "513"],
    ["--family", "", *ARGS[2:]], ["--family", "private-\x00path", *ARGS[2:]],
    [*ARGS[:3], PIN.upper(), *ARGS[4:]], [*ARGS[:3], PIN[:-1], *ARGS[4:]],
])
def test_invalid_arguments_never_dispatch(args, assess, capsys):
    _rejected(args, capsys)
    assess.assert_not_called()


@pytest.mark.parametrize("value", ["-1", "+1", "1.0", "0_1", "１", " 1", "private-value"])
def test_strict_counts(value, assess, capsys):
    for pair in ([value, "0"], ["2", value]):
        _rejected([*ARGS, "--site", *pair], capsys)
    _rejected([*ARGS[:-1], value], capsys)
    assess.assert_not_called()


@pytest.mark.parametrize(
    "error", [ValueError, OSError, ImportError, RuntimeError, KeyboardInterrupt]
)
def test_redacts_assessment_errors(error, assess, capsys):
    assess.side_effect = error("private-family " + PIN)
    _rejected(ARGS, capsys)
    assess.assert_called_once()


def test_help_does_not_require_api(monkeypatch, capsys):
    monkeypatch.delattr(lurescope, "audit_family", raising=False)
    monkeypatch.setitem(sys.modules, "lurescope.audit_family", None)
    with pytest.raises(SystemExit) as exited:
        main(["audit-family", "assess", "--help"])
    assert exited.value.code == 0
    captured = capsys.readouterr()
    assert not captured.err
    assert "--site CAPACITY RESERVE" in captured.out
    assert "--report" not in captured.out and "--out" not in captured.out
