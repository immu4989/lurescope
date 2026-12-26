"""Offline, producer-free CLI checks on a single synthetic referral frame."""

import hashlib
import json
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = """
import sys

def offline(event, args):
    if event.startswith("socket.") or event in {"subprocess.Popen", "os.system"}:
        raise SystemExit("unexpected external action: " + event)
    if event == "import" and args[0] in {"lurebench", "lurescope.service", "lurescope.models"}:
        raise SystemExit("unexpected import: " + args[0])

sys.addaudithook(offline)
sys.path.append(sys.argv.pop(1))
from lurescope.cli import main
sys.exit(main())
"""
ADDED = [f"{i:032x}" for i in range(6)]
REMOVED = [f"{i:032x}" for i in range(6, 10)]


def _cli(cwd, *args, status=0):
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", BOOTSTRAP, ROOT, "referral-shift", *args],
        cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == status, result.stderr
    if status == 0:
        assert not result.stderr
        return json.loads(result.stdout)
    assert not result.stdout and result.stderr.strip()
    for marker in ("private-", str(cwd), "Traceback"):
        assert marker not in result.stderr
    assert not re.search(r"[0-9a-fA-F]{32}", result.stderr)  # no tokens or pins


def _write(path, document):
    raw = json.dumps(document, indent=2).encode()
    path.touch(mode=0o600, exist_ok=False)
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


@pytest.fixture
def frame(tmp_path):
    cases = [
        {"id": "a" * 32, "baseline": True, "candidate": True},
        {"id": "b" * 32, "baseline": False, "candidate": False},
        {"id": "c" * 32, "baseline": False, "candidate": False},
    ]
    cases.extend({"id": key, "baseline": False, "candidate": True} for key in ADDED)
    cases.extend({"id": key, "baseline": True, "candidate": False} for key in REMOVED)
    pin = _write(tmp_path / "private-frame", {
        "schema": "lurescope-referral-frame-v1", "protocol_sha256": "f" * 64,
        "confidence_bps": 8000, "sample_added": 3, "sample_removed": 4, "cases": cases,
    })
    return ["--frame", "private-frame", "--expected-frame-sha256", pin]


@pytest.fixture
def report_args(tmp_path, frame):
    draw = tmp_path / "private-draw"
    receipt = _cli(tmp_path, "draw", *frame, "--out", draw.name)
    mode = draw.lstat().st_mode
    assert stat.S_ISREG(mode) and stat.S_IMODE(mode) == 0o600
    raw = draw.read_bytes()
    pin = hashlib.sha256(raw).hexdigest()
    assert receipt == {
        "schema": "lurescope-referral-draw-receipt-v1", "draw_sha256": pin, "selected": 7,
    }
    ids = json.loads(raw)["ids"]
    assert isinstance(ids, list) and len(ids) == 7 and set(REMOVED) <= set(ids)
    selected = set(ADDED).intersection(ids)
    assert len(selected) == 3
    expected = {"schema": "lurescope-referral-draw-v1", "frame_sha256": frame[-1], "ids": ids}
    assert raw == (json.dumps(expected, sort_keys=True, separators=(",", ":")) + "\n").encode()

    # All added cases are fraud. Leave one removed review missing and one uncertain.
    labels = dict.fromkeys(selected, "fraud")
    labels.update({REMOVED[0]: "benign", REMOVED[1]: "benign", REMOVED[2]: "uncertain"})
    label_pin = _write(tmp_path / "private-labels", {
        "schema": "lurescope-referral-labels-v1", "labels": labels,
    })
    return ["report", *frame, "--draw", draw.name, "--expected-draw-sha256", pin,
            "--labels", "private-labels", "--expected-labels-sha256", label_pin]


def test_report_is_only_the_paired_aggregate(tmp_path, report_args):
    # Three frauds in six would produce an all-fraud triple only 1/20 of the time,
    # exactly the excluded tail. Thus the lower endpoint is four.
    expected = {
        "schema": "lurebench-referral-shift-v1",
        "confidence_bps": 8000, "tail_confidence_bps": 9500, "coverage_floor_bps": 8000,
        "both": 1, "neither": 2, "processed": 13, "changed": 10,
        "added": {
            "population": 6, "sample": 3, "confirmed": 3, "unresolved": 0,
            "fraud": {"low": 4, "high": 6},
        },
        "removed": {
            "population": 4, "sample": 4, "confirmed": 0, "unresolved": 2,
            "fraud": {"low": 0, "high": 2},
        },
        "delta": {
            "referrals": 2, "fraud_referred": {"low": 2, "high": 6},
            "legitimate_referred": {"low": -4, "high": 0},
            "missed_fraud": {"low": -6, "high": -2},
        },
    }
    result = _cli(tmp_path, *report_args)
    assert json.dumps(result, sort_keys=True) == json.dumps(expected, sort_keys=True)


def _check_options(tmp_path, args):
    for i in range(1, len(args), 2):
        option, value = args[i:i + 2]
        _cli(tmp_path, *args[:i], *args[i + 2:], status=2)
        _cli(tmp_path, *args, f"{option}={value}", status=2)
        if option.startswith("--expected-"):
            _cli(tmp_path, *args[:i + 1], "0" * 64, *args[i + 2:], status=2)


def test_draw_rejects_bad_arguments_and_pins_without_writing(tmp_path, frame):
    args = ["draw", *frame, "--out", "private-new"]
    _check_options(tmp_path, args)
    _cli(tmp_path, *args, "--private-unknown", status=2)
    _cli(tmp_path, "draw", *frame[:-1], "private-malformed", *args[-2:], status=2)
    assert list(tmp_path.iterdir()) == [tmp_path / "private-frame"]


def test_report_rejects_bad_arguments_and_each_wrong_pin(tmp_path, report_args):
    _check_options(tmp_path, report_args)
    _cli(tmp_path, *report_args, "--out", "private-extra", status=2)
    _cli(tmp_path, *report_args[:-3], "private-missing", *report_args[-2:], status=2)


def test_report_redacts_invalid_label_even_with_correct_pin(tmp_path, report_args):
    path = tmp_path / "private-invalid"
    pin = _write(path, {
        "schema": "lurescope-referral-labels-v1", "labels": {REMOVED[0]: "private-judgment"},
    })
    _cli(tmp_path, *report_args[:-3], path.name, "--expected-labels-sha256", pin, status=2)
