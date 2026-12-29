"""Conditional benign referral changes and private exports on a synthetic register."""

import json
import re
import stat
from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock

import pytest

from lurescope import cli
from lurescope.payment_exposure import payment_exposure
from lurescope.payment_review import payment_review
from lurescope.payment_tradeoff import payment_tradeoff

FLAG = "--include-burden"
CHANGE = "--missed-change"
SOURCE = Path("private-register.json")
CELLS = Path("private-cells.json")
LIST = Path("private-review.json")
EXPORT = ("--cells-out", str(CELLS))
SAVE = ("--review-list-out", str(LIST))
A, B, C = (digit * 32 for digit in "abc")
RAW = json.dumps({
    "schema": "lurescope-payment-register-v1",
    "payments": [
        {"id": A, "baseline": "not_referred", "candidate": "referred",
         "label": "fraud", "usd_cents": 7},
        {"id": B, "baseline": "unknown", "candidate": "unknown",
         "label": "unresolved", "usd_cents": 3},
        {"id": C, "baseline": "unknown", "candidate": "unknown",
         "label": "unresolved", "usd_cents": 9},
    ],
}, indent=2).encode()
PIN = sha256(RAW).hexdigest()
ARGS = (str(SOURCE), "--expected-sha256", PIN)


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    monkeypatch.chdir(tmp_path)
    SOURCE.touch(mode=0o600)
    SOURCE.write_bytes(RAW)


def _encode(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _report(capsys, *args, raw=RAW):
    pin = sha256(raw).hexdigest()
    assert cli.main(["payment-exposure", *ARGS[:-1], pin, *args]) == 0
    out, err = capsys.readouterr()
    assert not err and SOURCE.read_bytes() == raw
    for marker in (A, B, C, pin, "private-", str(Path.cwd())):
        assert marker not in out
    return json.loads(out)


def _reject(capsys, *args):
    before = SOURCE.read_bytes()
    assert cli.main(["payment-exposure", *args]) == 2
    out, err = capsys.readouterr()
    assert not out and err.strip()
    assert not re.search(r"[0-9a-fA-F]{32}", err)
    for marker in ("private-", str(Path.cwd()), "Traceback"):
        assert marker not in err
    assert SOURCE.read_bytes() == before
    assert list(Path(".").iterdir()) == [SOURCE]


def _bounds(count, cents):
    return {
        "payments": {"low": -count, "high": count},
        "usd_cents": {"low": -cents, "high": cents},
    }


# A removes one miss. At K=0 either B or C must be a new miss, so the
# largest possible benign change is 9 cents. At K=1 both must be fraud.
@pytest.mark.parametrize("change,bounds", [
    (-10_000, None), (-1, _bounds(2, 12)), (0, _bounds(1, 9)),
    (1, _bounds(0, 0)), (2, None), (10_000, None),
])
def test_burden_only_augments_the_tradeoff_report(capsys, change, bounds):
    original = _report(capsys, f"{CHANGE}={change}")
    assert original == {
        **_report(capsys), "tradeoff": payment_tradeoff(json.loads(RAW), change),
    }
    report = _report(capsys, CHANGE, str(change), FLAG)
    burden = report.pop("burden")
    assert report == original
    expected = {
        "schema": "lure-payment-burden-v1",
        "basis": "register",
        "missed_change": change,
        "feasible": bounds is not None,
        "benign_referred": bounds,
    }
    # Distinguish JSON booleans from integers, including zero endpoints.
    assert json.dumps(burden, sort_keys=True) == json.dumps(expected, sort_keys=True)
    assert list(Path(".").iterdir()) == [SOURCE]


def test_zero_miss_change_can_remove_one_benign_referral(capsys):
    data = json.loads(RAW)
    for row in data["payments"][1:]:
        row.update(baseline="referred", candidate="not_referred")
    raw = json.dumps(data).encode()
    SOURCE.write_bytes(raw)
    report = _report(capsys, FLAG, CHANGE, "0", raw=raw)
    # One of the two stopped referrals must be benign, worth either 3 or 9 cents.
    assert report["burden"]["benign_referred"] == {
        "payments": {"low": -1, "high": -1},
        "usd_cents": {"low": -9, "high": -3},
    }


def test_default_and_review_only_omit_burden(capsys):
    register = json.loads(RAW)
    cells, exposure = payment_exposure(register)
    default = _report(capsys)
    assert "burden" not in default
    assert default == {**exposure, "cells_sha256": sha256(_encode(cells)).hexdigest()}
    assert _report(capsys, "--review-budget=0") == {
        **default, "review": payment_review(register, 0),
    }


@pytest.mark.parametrize("change", [0, 2])
def test_review_and_exports_are_independent_of_burden(capsys, change):
    options = (FLAG, f"{CHANGE}={change}")
    plain = _report(capsys, *options)
    assert plain["burden"]["feasible"] is (change == 0)
    budget = ("--review-budget", "1")
    combined = _report(capsys, *EXPORT, *budget, *options)
    assert combined == {**plain, "review": payment_review(json.loads(RAW), 1)}
    cells, _ = payment_exposure(json.loads(RAW))
    assert CELLS.read_bytes() == _encode(cells)
    assert combined["cells_sha256"] == sha256(CELLS.read_bytes()).hexdigest()

    receipt = _report(capsys, *options, *budget, *SAVE)
    # Both unresolved payments span two misses. C has the larger face value.
    assert LIST.read_bytes() == _encode({
        "schema": "lurescope-payment-review-list-v1",
        "register_sha256": PIN, "budget": 1, "ids": [C],
    })
    assert receipt == {**combined, "review_list_sha256": sha256(LIST.read_bytes()).hexdigest()}
    assert set(Path(".").iterdir()) == {SOURCE, CELLS, LIST}
    for output in (CELLS, LIST):
        assert stat.S_IMODE(output.stat().st_mode) == 0o600


@pytest.mark.parametrize("help_flag", ["-h", "--help"])
def test_help_must_stand_alone(capsys, help_flag):
    with pytest.raises(SystemExit) as exc:
        cli.main(["payment-exposure", help_flag])
    assert exc.value.code == 0
    out, err = capsys.readouterr()
    assert FLAG in out and CHANGE in out and not err
    _reject(capsys, *ARGS, *EXPORT, FLAG, CHANGE, "0", help_flag)


@pytest.mark.parametrize("args", [
    (FLAG,), (FLAG, "--review-budget=0"), (FLAG, CHANGE), (FLAG, "--missed-ch", "0"),
    (FLAG, CHANGE, "0", FLAG), (FLAG, CHANGE, "0", f"{CHANGE}=0"),
    (CHANGE, "0", "--include-burde"), (CHANGE, "0", FLAG, "1"),
    (CHANGE, "0", f"{FLAG}="), (CHANGE, "0", f"{FLAG}=true"),
    (CHANGE, "0", f"{FLAG}=0"), (CHANGE, "0", f"{FLAG}=1"),
    (CHANGE, "0", f"{FLAG}=private-value"), (CHANGE, "0", f"{FLAG}={PIN}"),
    (CHANGE, "0", FLAG, "--review-budget=-1"),
])
def test_single_presence_only_flag_requires_explicit_change(capsys, args):
    _reject(capsys, *ARGS, *EXPORT, *args)


@pytest.mark.parametrize("bad", ["", "-0", "+1", "01", "１", "10001", "-10001", "private-k"])
def test_change_still_must_be_canonical_and_bounded(capsys, bad):
    _reject(capsys, *ARGS, *EXPORT, FLAG, CHANGE, bad)


@pytest.mark.parametrize("args", [
    SAVE, (*SAVE, "--review-budget=0", *EXPORT),
    ("--review-budget=1", *SAVE, "--review-list-out=private-second.json"),
    (*EXPORT, "--cells-out=private-second.json"),
])
def test_export_restrictions_still_apply(capsys, args):
    _reject(capsys, *ARGS, FLAG, CHANGE, "0", *args)


def test_requires_lowercase_pin_over_exact_register_bytes(capsys):
    options = (*EXPORT, FLAG, CHANGE, "0")
    _reject(capsys, str(SOURCE), *options)
    _reject(capsys, *ARGS[:-1], PIN.upper(), *options)
    SOURCE.write_bytes(RAW + b"\n")
    _reject(capsys, *ARGS, *options)


def test_infeasible_change_cannot_bypass_register_validation(capsys):
    raw = RAW.replace(A.encode(), B.encode())
    SOURCE.write_bytes(raw)
    _reject(capsys, *ARGS[:-1], sha256(raw).hexdigest(), *EXPORT, CHANGE, "2", FLAG)


@pytest.mark.parametrize("output", [EXPORT, SAVE])
def test_analysis_error_withholds_report_and_export(capsys, monkeypatch, output):
    fail = Mock(side_effect=ValueError("private-error " + A + PIN))
    monkeypatch.setattr("lurescope.payment_burden.payment_burden", fail)
    _reject(capsys, *ARGS, CHANGE, "0", "--review-budget=1", FLAG, *output)
    fail.assert_called_once()
