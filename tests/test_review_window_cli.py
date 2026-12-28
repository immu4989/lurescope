"""Byte-level review-delay handoff for synthetic registers with cases open at entry."""

import json
import stat
from hashlib import sha256
from pathlib import Path

import pytest

from lurescope import cli

SOURCE = Path("private-window.json")
OUTPUT = Path("private-counts.json")
SAVE = ["--counts-out", str(OUTPUT)]
WINDOW = {
    "schema": "lurescope-review-window-v1", "periods": 2, "within": 1, "target_bps": 7500,
    "cases": [
        {"id": "a" * 32, "arrived": -2, "closed": 1},
        {"id": "b" * 32, "arrived": -1, "closed": 0},
        {"id": "c" * 32, "arrived": 0, "closed": None},
        {"id": "d" * 32, "arrived": 1, "closed": None},
    ],
}
COUNTS = (
    b'{"opening_due":[1],"opening_overdue":1,"periods":[{"arrived":1,"closed":1},'
    b'{"arrived":1,"closed":1}],"schema":"lure-review-window-counts-v1",'
    b'"target_bps":7500,"within":1}\n'
)
SUMMARY = {
    "schema": "lurescope-review-window-delay-v1", "periods": 2, "within": 1, "target_bps": 7500,
    "opening": 2, "opening_overdue": 1, "opening_overdue_remaining": 0, "overdue_at_end": 1,
    "arrived": 2, "closed": 2, "open": 2, "matured": 2, "not_yet_due": 1,
    "on_time": 1, "missed": 1, "closed_late": 0, "overdue_open": 1,
    "required_on_time": 2, "target_status": "missed",
}


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    SOURCE.touch(mode=0o600)


def _args(register):
    raw = json.dumps(register, indent=2).encode()
    SOURCE.write_bytes(raw)
    return ["review-delay", str(SOURCE), "--expected-sha256", sha256(raw).hexdigest()]


def _receipt(summary, counts):
    data = {**summary, "counts_sha256": sha256(counts).hexdigest()}
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _reject(capsysbinary, args):
    assert cli.main([*args, *SAVE]) == 2
    out, err = capsysbinary.readouterr()
    assert not out and err.strip()
    for marker in ("private-", str(Path.cwd()), args[-1], "Traceback", "arrived", "closed"):
        assert marker.encode() not in err
    for case in WINDOW["cases"]:
        assert case["id"].encode() not in err


def test_only_aggregate_bytes_with_or_without_export(capsysbinary):
    args = _args(WINDOW)
    raw = SOURCE.read_bytes()
    expected = _receipt(SUMMARY, COUNTS)
    assert cli.main(args) == 0
    assert capsysbinary.readouterr() == (expected, b"")
    assert list(Path(".").iterdir()) == [SOURCE]

    assert cli.main([*args, *SAVE]) == 0
    assert capsysbinary.readouterr() == (expected, b"")
    assert OUTPUT.read_bytes() == COUNTS
    assert stat.S_IMODE(OUTPUT.lstat().st_mode) == 0o600
    assert SOURCE.read_bytes() == raw
    assert set(Path(".").iterdir()) == {SOURCE, OUTPUT}


def test_different_private_linkage_cannot_change_export_or_pin(capsysbinary):
    # Leave the oldest case open and close the period-zero arrival instead.
    cases = [
        {"id": "e" * 32, "arrived": -1_000_000_000, "closed": None},
        WINDOW["cases"][1], {**WINDOW["cases"][2], "closed": 1}, WINDOW["cases"][3],
    ]
    args = _args({**WINDOW, "cases": cases})
    assert cli.main([*args, *SAVE]) == 0
    assert OUTPUT.read_bytes() == COUNTS
    summary = {
        **SUMMARY, "opening_overdue_remaining": 1, "on_time": 2, "missed": 0,
        "overdue_open": 0, "target_status": "met",
    }
    assert capsysbinary.readouterr() == (_receipt(summary, COUNTS), b"")


@pytest.mark.parametrize("problem", ["stale-pin", "group-readable", "existing-output"])
def test_private_window_failures_withhold_receipt_and_preserve_files(capsysbinary, problem):
    args = _args(WINDOW)
    if problem == "stale-pin":
        SOURCE.write_bytes(SOURCE.read_bytes() + b"\n")
    elif problem == "group-readable":
        SOURCE.chmod(0o640)
    else:
        OUTPUT.write_bytes(b"private-original")
    before = {p: p.read_bytes() for p in Path(".").iterdir()}
    _reject(capsysbinary, args)
    assert {p: p.read_bytes() for p in Path(".").iterdir()} == before


def test_schema_is_explicit_and_legacy_bytes_are_unchanged(capsysbinary):
    legacy = {**WINDOW, "schema": "lurescope-review-cohort-v1", "cases": WINDOW["cases"][2:]}
    _reject(capsysbinary, _args({**WINDOW, "cases": legacy["cases"]}))
    _reject(capsysbinary, _args({**legacy, "cases": WINDOW["cases"]}))
    assert not OUTPUT.exists()

    assert cli.main([*_args(legacy), *SAVE]) == 0
    counts = (
        b'{"periods":[{"arrived":1,"closed":0},{"arrived":1,"closed":0}],'
        b'"schema":"lure-review-counts-v1","target_bps":7500,"within":1}\n'
    )
    assert OUTPUT.read_bytes() == counts
    summary = {
        "schema": "lurescope-review-delay-v1", "periods": 2, "within": 1, "target_bps": 7500,
        "arrived": 2, "closed": 0, "open": 2, "matured": 1, "not_yet_due": 1,
        "on_time": 0, "missed": 1, "closed_late": 0, "overdue_open": 1,
        "required_on_time": 1, "target_status": "missed",
    }
    assert capsysbinary.readouterr() == (_receipt(summary, counts), b"")
