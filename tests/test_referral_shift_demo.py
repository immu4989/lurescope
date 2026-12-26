"""Offline replay of two review states on one synthetic referral census."""

import hashlib
import json
import os
import socket
import stat
from unittest.mock import Mock

import pytest

from lurescope import referral_shift
from scripts import run_referral_shift_demo as demo


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_one_draw_two_review_states(tmp_path, monkeypatch, capsys):
    def offline(*args, **kwargs):
        pytest.fail("referral demo attempted network access")

    monkeypatch.setattr(socket, "socket", offline)
    draw = Mock(wraps=referral_shift.draw)
    monkeypatch.setattr(referral_shift, "draw", draw)
    out = tmp_path / "demo"
    assert demo.main(["--out", str(out)]) == 0
    captured = capsys.readouterr()
    assert not captured.err
    if os.name == "posix":
        assert stat.S_IMODE(out.stat().st_mode) == 0o700
        for path in out.iterdir():
            assert stat.S_ISREG(path.lstat().st_mode)
            assert stat.S_IMODE(path.stat().st_mode) == 0o600

    frame, selection = out / "frame.json", out / "draw.json"
    pins = json.loads((out / "pins.json").read_bytes())
    assert pins["frame_sha256"] == _digest(frame)
    assert pins["draw_sha256"] == _digest(selection)
    draw.assert_called_once_with(frame, selection, expected_frame_sha256=pins["frame_sha256"])
    roster = json.loads(frame.read_bytes())
    assert roster["protocol_sha256"] == _digest(out / "protocol.txt")
    changed = {row["id"] for row in roster["cases"] if row["baseline"] != row["candidate"]}
    assert len(changed) == 20
    assert set(json.loads(selection.read_bytes())["ids"]) == changed

    results = {}
    for name in ("pending", "reviewed"):
        labels = out / f"{name}-labels.json"
        assert pins[f"{name}_labels_sha256"] == _digest(labels)
        reviews = json.loads(labels.read_bytes())["labels"]
        assert set(reviews) == (changed if name == "reviewed" else set())
        results[name] = referral_shift.report(
            frame, selection, labels, expected_frame_sha256=pins["frame_sha256"],
            expected_draw_sha256=pins["draw_sha256"], expected_labels_sha256=_digest(labels),
        )
        result = results[name]
        assert (result["processed"], result["changed"], result["both"], result["neither"]) == (
            100, 20, 25, 55,
        )
        assert result["confidence_bps"] == 9500
        for direction in ("added", "removed"):
            group = result[direction]
            assert group["sample"] == group["population"] == 10
            assert group["unresolved"] == (1 if reviews else 10)
    assert captured.out == json.dumps(results, sort_keys=True) + "\n"
    assert results["pending"]["delta"] == {
        "referrals": 0, "fraud_referred": {"low": -10, "high": 10},
        "legitimate_referred": {"low": -10, "high": 10}, "missed_fraud": {"low": -10, "high": 10},
    }
    assert results["reviewed"]["added"]["confirmed"] == 7
    assert results["reviewed"]["removed"]["confirmed"] == 2
    assert results["reviewed"]["delta"] == {
        "referrals": 0, "fraud_referred": {"low": 4, "high": 6},
        "legitimate_referred": {"low": -6, "high": -4}, "missed_fraud": {"low": -6, "high": -4},
    }


@pytest.mark.parametrize("kind", ["existing", "symlink", "parent", "extra", "duplicate"])
def test_requires_fresh_private_output(tmp_path, capsys, kind):
    existing = tmp_path / "private"
    existing.mkdir()
    args = ["--out", str(existing)]
    if kind in ("symlink", "parent"):
        link = tmp_path / "linked"
        link.symlink_to(existing, target_is_directory=True)
        args = ["--out", str(link / "new" if kind == "parent" else link)]
    elif kind in ("extra", "duplicate"):
        option = "--frame" if kind == "extra" else "--out"
        args = ["--out", str(existing / "new"), option, str(existing / "other")]
    with pytest.raises(SystemExit) as exc:
        demo.main(args)
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out and str(tmp_path) not in captured.err
    assert not list(existing.iterdir())


def test_failed_review_hides_partial_results_and_private_data(tmp_path, monkeypatch, capsys):
    out = tmp_path / "private"
    report = referral_shift.report

    def fail_review(frame, selection, labels, **pins):
        if labels.name == "reviewed-labels.json":
            raise ValueError(str(labels), pins["expected_draw_sha256"])
        return report(frame, selection, labels, **pins)

    monkeypatch.setattr(referral_shift, "report", fail_review)
    with pytest.raises(SystemExit) as exc:
        demo.main(["--out", str(out)])
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert str(out) not in captured.err and _digest(out / "draw.json") not in captured.err
    assert not (out / "pins.json").exists()
