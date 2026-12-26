"""Offline, pre-draw precision checks using only the public LureScope CLI."""

import hashlib
import json
import re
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


def _assess(tmp_path, args, status):
    frame = tmp_path / "private-frame.json"
    before = frame.read_bytes()
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", BOOTSTRAP, ROOT,
         "referral-shift", "assess", *args],
        cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15,
    )
    assert list(tmp_path.iterdir()) == [frame]
    assert frame.read_bytes() == before
    assert result.returncode == status, result.stderr
    for stream in (result.stdout, result.stderr):
        assert not re.search(r"[0-9a-fA-F]{32}", stream)  # case tokens and both digests
        for marker in ("private-", str(tmp_path), "Traceback"):
            assert marker not in stream
    if status == 2:
        assert not result.stdout
        assert result.stderr.strip() and "{" not in result.stderr
        return
    assert not result.stderr
    return json.loads(result.stdout)


def _frame(tmp_path, decisions, sample_added, sample_removed):
    path = tmp_path / "private-frame.json"
    raw = json.dumps({
        "schema": "lurescope-referral-frame-v1", "protocol_sha256": "b" * 64,
        "confidence_bps": 8001, "sample_added": sample_added, "sample_removed": sample_removed,
        "cases": [
            {"id": f"{i:032x}", "baseline": old, "candidate": new}
            for i, (old, new) in enumerate(decisions)
        ],
    }).encode()
    path.touch(mode=0o600, exist_ok=False)
    path.write_bytes(raw)
    return ["--frame", str(path), "--expected-frame-sha256", hashlib.sha256(raw).hexdigest()]


@pytest.fixture
def args(tmp_path):
    decisions = [(False, True)] * 16 + [(True, False)] * 3 + [(True, True), (False, False)]
    frame = _frame(tmp_path, decisions, 8, 3)
    return [*frame, "--reserve-added", "1", "--reserve-removed", "2", "--max-width", "10"]


@pytest.mark.parametrize(("target", "status"), [(10, 0), (9, 1), (2000, 0)])
def test_assess_reports_only_fixed_quota_widths(tmp_path, args, target, status):
    # At tail 9501, the eight possible added widths with one unresolved are
    # 6, 7, 8, 8, 8, 8, 7, 6. The removed census still allows two unresolved.
    expected = {
        "schema": "lurescope-referral-shift-precision-v1",
        "confidence_bps": 8001, "tail_confidence_bps": 9501,
        "max_width": target, "meets_target": status == 0, "total_sample": 11, "worst_width": 10,
        "added": {"population": 16, "reserve": 1, "sample": 8, "worst_width": 8},
        "removed": {"population": 3, "reserve": 2, "sample": 3, "worst_width": 2},
    }
    result = _assess(tmp_path, [*args[:-1], str(target)], status)
    assert json.dumps(result, sort_keys=True) == json.dumps(expected, sort_keys=True)


@pytest.mark.parametrize(("added", "status"), [(0, 0), (2, 1)])
def test_zero_quotas_leave_all_changes_possible(tmp_path, added, status):
    frame = _frame(tmp_path, [(True, True)] + [(False, True)] * added, 0, 0)
    args = [*frame, "--reserve-added", str(added), "--reserve-removed", "0", "--max-width", "0"]
    result = _assess(tmp_path, args, status)
    assert result["total_sample"] == 0
    assert result["worst_width"] == added
    assert result["meets_target"] is (added == 0)
    assert result["added"] == {"population": added, "reserve": added, "sample": 0,
                               "worst_width": added}
    assert result["removed"] == {"population": 0, "reserve": 0, "sample": 0, "worst_width": 0}


def test_each_flag_required_exactly_once(tmp_path, args):
    for i in range(0, len(args), 2):
        option, value = args[i:i + 2]
        _assess(tmp_path, args[:i] + args[i + 2:], 2)
        _assess(tmp_path, [*args, f"{option}={value}"], 2)
    _assess(tmp_path, [*args, "--out", "private-output"], 2)
    _assess(tmp_path, [*args, "--confidence-bps", "9500"], 2)


@pytest.mark.parametrize(("flag", "value"), [
    ("--frame", "private-missing"),
    ("--expected-frame-sha256", "0" * 64),
    ("--expected-frame-sha256", "private-malformed"),
    ("--reserve-added", "17"),
    ("--reserve-removed", "4"),
    ("--reserve-added", "-1"),
    ("--reserve-removed", "private-number"),
    ("--max-width", "2001"),
    ("--max-width", "-1"),
    ("--max-width", "1.0"),
])
def test_invalid_inputs_fail_privately(tmp_path, args, flag, value):
    args[args.index(flag) + 1] = value
    _assess(tmp_path, args, 2)


def test_exact_frame_pin_and_private_validation(tmp_path, args):
    path = Path(args[1])
    path.write_bytes(path.read_bytes() + b" ")
    _assess(tmp_path, args, 2)
    doc = json.loads(path.read_bytes())
    doc["cases"][0]["id"] = "private-invalid-token"
    path.write_bytes(json.dumps(doc).encode())
    args[3] = hashlib.sha256(path.read_bytes()).hexdigest()
    _assess(tmp_path, args, 2)
