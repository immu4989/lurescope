"""Opt-in payment tradeoffs on a synthetic private register."""

import hashlib
import json
import re
import stat
from pathlib import Path

import pytest

from lurescope import cli

SOURCE = Path("private-register.json")
OUTPUT = Path("private-cells.json")
RAW = json.dumps({
    "schema": "lurescope-payment-register-v1",
    "payments": [
        {"id": "a" * 32, "usd_cents": 10, "baseline": "referred",
         "candidate": "unknown", "label": "fraud"},
        {"id": "b" * 32, "usd_cents": 25, "baseline": "referred",
         "candidate": "unknown", "label": "fraud"},
        {"id": "c" * 32, "usd_cents": 50, "baseline": "not_referred",
         "candidate": "referred", "label": "fraud"},
    ],
}, indent=2).encode()
PIN = hashlib.sha256(RAW).hexdigest()
ARGS = [str(SOURCE), "--expected-sha256", PIN]
SAVE = ["--cells-out", str(OUTPUT)]
CELLS = (
    b'{"cells":[{"baseline":"not_referred","candidate":"referred","label":"fraud",'
    b'"payments":1,"usd_cents":50},{"baseline":"referred","candidate":"unknown",'
    b'"label":"fraud","payments":2,"usd_cents":35}],"schema":"lure-payment-cells-v1"}\n'
)


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    monkeypatch.chdir(tmp_path)
    SOURCE.touch(mode=0o600)
    SOURCE.write_bytes(RAW)


def _report(capsys, *args):
    assert cli.main(["payment-exposure", *ARGS, *args]) == 0
    out, err = capsys.readouterr()
    assert not err
    return json.loads(out)


def _reject(capsys, *args):
    assert cli.main(["payment-exposure", *args]) == 2
    out, err = capsys.readouterr()
    assert not out and err.strip()
    assert not re.search(r"[0-9a-fA-F]{32}", err)
    for marker in ("private-", str(Path.cwd()), "Traceback"):
        assert marker not in err
    assert list(Path(".").iterdir()) == [SOURCE]


# One 50-cent miss is always removed; either, both or neither smaller miss can be added.
@pytest.mark.parametrize(("target", "bounds"), [
    (-1, {"low": -50, "high": -50}),
    (0, {"low": -40, "high": -25}),
    (1, {"low": -15, "high": -15}),
    (-2, None), (2, None), (-10000, None), (10000, None),
])
def test_tradeoff_only_augments_report_and_keeps_global_flags(capsys, target, bounds):
    default = _report(capsys)
    assert "tradeoff" not in default
    assert default["cells_sha256"] == hashlib.sha256(CELLS).hexdigest()
    report = _report(capsys, "--missed-change", str(target))
    assert report == {**default, "tradeoff": {
        "schema": "lure-payment-tradeoff-v1",
        "basis": "register",
        "missed_change": target,
        "feasible": bounds is not None,
        "usd_cents": bounds,
        "fewer_misses_more_value_possible": False,
        "more_misses_less_value_possible": True,
        "same_misses_different_value_possible": True,
    }}
    assert list(Path(".").iterdir()) == [SOURCE]


@pytest.mark.parametrize("target", [0, 2])
def test_tradeoff_keeps_exact_export_and_receipt_even_when_infeasible(capsys, target):
    original = Path("private-original.json")
    default = _report(capsys, "--cells-out", str(original))
    report = _report(capsys, *SAVE, f"--missed-change={target}")
    assert report.pop("tradeoff")["feasible"] is (target == 0)
    assert report == default
    assert OUTPUT.read_bytes() == original.read_bytes() == CELLS
    assert report["cells_sha256"] == hashlib.sha256(CELLS).hexdigest()
    assert stat.S_IMODE(OUTPUT.stat().st_mode) == 0o600
    assert SOURCE.read_bytes() == RAW


@pytest.mark.parametrize("value", [
    "", "+1", "01", "00", "-0", "-01", " 1", "1 ", "1\n", "1.0", "1e0", "1_0",
    "１", "10001", "-10001", "private-value",
])
def test_noncanonical_or_out_of_range_target_fails_before_export(capsys, value):
    _reject(capsys, *ARGS, *SAVE, "--missed-change", value)


@pytest.mark.parametrize("options", [
    ["--missed-change"], ["--missed-change="], ["--missed-chang", "0"],
    ["--missed-change", "0", "--missed-change=1"],
])
def test_missing_abbreviated_or_duplicate_option_fails_before_export(capsys, options):
    _reject(capsys, *ARGS, *SAVE, *options)


def test_tradeoff_still_requires_lowercase_pin_over_exact_private_bytes(capsys):
    options = [*SAVE, "--missed-change", "0"]
    _reject(capsys, str(SOURCE), *options)
    _reject(capsys, *ARGS[:-1], PIN.upper(), *options)
    SOURCE.write_bytes(RAW + b"\n")
    _reject(capsys, *ARGS, *options)
