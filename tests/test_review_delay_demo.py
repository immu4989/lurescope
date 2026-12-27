"""Offline replay, privacy and no-overwrite checks for the linked review demo."""

import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from lurescope import review_cohort, review_delay_cli
from scripts import run_review_delay_demo as demo


def _files(out):
    return {path.name: path.read_bytes() for path in out.iterdir()}


def test_two_private_histories_one_counts_file(tmp_path, capsys):
    out = tmp_path / "private"
    assert demo.main(["--out", str(out)]) == 0
    captured = capsys.readouterr()
    files = _files(out)
    assert set(files) == {"met-cohort.json", "missed-cohort.json", "counts.json", "summary.json"}
    assert not captured.err
    assert captured.out.encode() == files["summary.json"]
    if os.name == "posix":
        assert stat.S_IMODE(out.stat().st_mode) == 0o700
        for path in out.iterdir():
            info = path.lstat()
            assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            assert stat.S_IMODE(info.st_mode) == 0o600

    counts = json.loads(files["counts.json"])
    assert counts == {
        "schema": "lure-review-counts-v1", "within": 1, "target_bps": 7500,
        "periods": [
            {"arrived": 2, "closed": 0},
            {"arrived": 2, "closed": 1},
            {"arrived": 0, "closed": 2},
        ],
    }
    digest = hashlib.sha256(files["counts.json"]).hexdigest()
    result = json.loads(captured.out)
    assert set(result) == {"counts_sha256", "met", "missed"}
    assert result["counts_sha256"] == digest
    for status, on_time, late in (("met", 3, 0), ("missed", 1, 2)):
        name = f"{status}-cohort.json"
        register = json.loads(files[name])
        replay_counts, summary = review_cohort.analyze_cohort(register)
        assert replay_counts == counts
        assert result[status] == summary == {
            "schema": "lurescope-review-delay-v1", "periods": 3, "within": 1,
            "target_bps": 7500, "arrived": 4, "closed": 3, "open": 1,
            "matured": 4, "not_yet_due": 0, "on_time": on_time, "missed": 4 - on_time,
            "closed_late": late, "overdue_open": 1, "required_on_time": 3,
            "target_status": status,
        }
        for case in register["cases"]:
            assert case["id"] not in captured.out
            assert case["id"].encode() not in files["counts.json"]

        # Replay the exact synthetic bytes through the private CLI, without another export.
        pin = hashlib.sha256(files[name]).hexdigest()
        assert review_delay_cli.main([str(out / name), "--expected-sha256", pin]) == 0
        receipt = capsys.readouterr()
        assert not receipt.err
        assert json.loads(receipt.out) == {**summary, "counts_sha256": digest}


def test_reproducible_without_site_packages_network_or_detector(tmp_path):
    first, second = tmp_path / "first", tmp_path / "second"
    demo.run(first)
    script = """
import sys
for module in ("socket", "lurebench", "lurescope.service"):
    sys.modules[module] = None
from scripts.run_review_delay_demo import main
sys.exit(main())
"""
    result = subprocess.run(
        [sys.executable, "-B", "-E", "-S", "-c", script, "--out", str(second)],
        cwd=Path(__file__).resolve().parents[1], stdin=subprocess.DEVNULL,
        capture_output=True, timeout=10,
    )
    assert result.returncode == 0 and not result.stderr
    assert result.stdout == (first / "summary.json").read_bytes()
    assert _files(first) == _files(second)


@pytest.mark.parametrize("kind", ["existing", "symlink", "parent", "missing", "extra", "twice"])
def test_requires_new_directory_only(tmp_path, capsys, kind):
    existing = tmp_path / "private"
    demo.run(existing)
    before = _files(existing)
    args = ["--out", str(existing)]
    if kind in ("symlink", "parent"):
        link = tmp_path / "linked"
        link.symlink_to(existing, target_is_directory=True)
        args = ["--out", str(link / "new" if kind == "parent" else link)]
    elif kind == "missing":
        args = []
    elif kind in ("extra", "twice"):
        option = "--cohort" if kind == "extra" else "--out"
        args = ["--out", str(existing / "new"), option, str(existing / "other")]
    with pytest.raises(SystemExit) as exc:
        demo.main(args)
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out and captured.err and str(tmp_path) not in captured.err
    assert _files(existing) == before


def test_different_period_totals_cannot_share_a_receipt(tmp_path, monkeypatch, capsys):
    out = tmp_path / "private"
    analyze = review_cohort.analyze_cohort

    def shift_closure(register):
        counts, summary = analyze(register)
        if summary["target_status"] == "missed":
            counts["periods"][1]["closed"] -= 1
            counts["periods"][2]["closed"] += 1
        return counts, summary

    monkeypatch.setattr(review_cohort, "analyze_cohort", shift_closure)
    with pytest.raises(SystemExit) as exc:
        demo.main(["--out", str(out)])
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out and captured.err and str(out) not in captured.err
    assert not (out / "counts.json").exists()
    assert not (out / "summary.json").exists()


def test_failed_publication_withholds_summary_and_private_details(tmp_path, monkeypatch, capsys):
    out = tmp_path / "private"
    publish = demo._publish

    def fail_counts(path, raw):
        if path.name == "counts.json":
            raise OSError(str(path), (out / "met-cohort.json").read_bytes())
        publish(path, raw)

    monkeypatch.setattr(demo, "_publish", fail_counts)
    with pytest.raises(SystemExit) as exc:
        demo.main(["--out", str(out)])
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out and str(out) not in captured.err
    for case in json.loads((out / "met-cohort.json").read_bytes())["cases"]:
        assert case["id"] not in captured.err
    assert not (out / "summary.json").exists()
