"""Offline review-delay CLI contract, using only synthetic cases."""

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

from lurescope import cli, review_cohort, review_delay_cli

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path("private-cohort.json")
OUTPUT = Path("private-counts.json")
RAW = json.dumps({
    "schema": "lurescope-review-cohort-v1", "periods": 5, "within": 1, "target_bps": 7500,
    "cases": [
        {"id": "a" * 32, "arrived": 0, "closed": 1},
        {"id": "b" * 32, "arrived": 0, "closed": 3},
        {"id": "c" * 32, "arrived": 1, "closed": None},
        {"id": "d" * 32, "arrived": 4, "closed": 4},
    ],
}, indent=2).encode()
PIN = hashlib.sha256(RAW).hexdigest()
ARGS = [str(SOURCE), "--expected-sha256", PIN]
SAVE = ["--counts-out", str(OUTPUT)]
COUNTS = (
    b'{"periods":[{"arrived":2,"closed":0},{"arrived":1,"closed":1},'
    b'{"arrived":0,"closed":0},{"arrived":0,"closed":1},{"arrived":1,"closed":1}],'
    b'"schema":"lure-review-counts-v1","target_bps":7500,"within":1}\n'
)
SUMMARY = {
    "schema": "lurescope-review-delay-v1", "periods": 5, "within": 1, "target_bps": 7500,
    "arrived": 4, "closed": 3, "open": 1, "matured": 3, "not_yet_due": 1,
    "on_time": 1, "missed": 2, "closed_late": 1, "overdue_open": 1,
    "required_on_time": 3, "target_status": "missed",
    "counts_sha256": hashlib.sha256(COUNTS).hexdigest(),
}


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    SOURCE.touch(mode=0o600)
    SOURCE.write_bytes(RAW)


def _reject(capsys, *args):
    assert cli.main(["review-delay", *args]) == 2
    out, err = capsys.readouterr()
    assert not out and err.strip()
    assert not re.search(r"[0-9a-fA-F]{32}", err)
    for marker in ("private-", str(Path.cwd()), "Traceback"):
        assert marker not in err


def test_summary_without_export_or_producer():
    script = """
import sys
sys.path.insert(0, sys.argv.pop(1))
from lurescope.cli import main
sys.exit(main())
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", script, ROOT, "review-delay", *ARGS],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0 and not result.stderr
    assert json.loads(result.stdout) == SUMMARY
    assert list(Path(".").iterdir()) == [SOURCE]


def test_only_aggregates_and_exact_private_export(capsys):
    args = [str(SOURCE.absolute()), f"--expected-sha256={PIN}", f"--counts-out={OUTPUT.absolute()}"]
    assert cli.main(["review-delay", *args]) == 0
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == SUMMARY
    assert OUTPUT.read_bytes() == COUNTS
    assert stat.S_IMODE(OUTPUT.lstat().st_mode) == 0o600
    assert SOURCE.read_bytes() == RAW
    assert set(Path(".").iterdir()) == {SOURCE, OUTPUT}
    _reject(capsys, *args)
    assert OUTPUT.read_bytes() == COUNTS


@pytest.mark.parametrize(("within", "status", "required"), [
    (3, "met", 2), (5, "no_matured", None),
])
def test_valid_status_is_not_an_exit_code(capsys, within, status, required):
    raw = json.dumps({**json.loads(RAW), "within": within, "target_bps": 6500}).encode()
    SOURCE.write_bytes(raw)
    assert review_delay_cli.main([*ARGS[:-1], hashlib.sha256(raw).hexdigest()]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["target_status"] == status
    assert summary["required_on_time"] == required


def test_standalone_help(capsys):
    with pytest.raises(SystemExit) as exited:
        cli.main(["review-delay", "--help"])
    assert exited.value.code == 0
    out, err = capsys.readouterr()
    assert not err and "--expected-sha256" in out and "--counts-out" in out


@pytest.mark.parametrize("args", [
    [], [str(SOURCE)], ARGS[1:], [*ARGS, "private-extra"],
    ["--help", "--help"], [*ARGS, "--private-option", "--help"],
    [*ARGS, "--private-option"], [*ARGS, "--counts-o", str(OUTPUT)],
    [str(SOURCE), "--expected-sha", PIN], [*ARGS, "--counts-out="],
    [*ARGS, f"--expected-sha256={PIN}"], [*ARGS, *SAVE, "--counts-out=private-new.json"],
    [*ARGS[:-1], PIN.upper()], [*ARGS[:-1], "private-pin"], [*ARGS[:-1], "0" * 64],
])
def test_misuse_and_bad_pins_do_not_decode_or_publish(capsys, monkeypatch, args):
    decode = Mock()
    monkeypatch.setattr(review_delay_cli, "strict_json_loads", decode)
    _reject(capsys, *args)
    decode.assert_not_called()
    assert list(Path(".").iterdir()) == [SOURCE]


def test_approval_covers_exact_bytes_before_decoding(capsys, monkeypatch):
    SOURCE.write_bytes(RAW + b"\n")
    decode = Mock()
    monkeypatch.setattr(review_delay_cli, "strict_json_loads", decode)
    _reject(capsys, *ARGS, *SAVE)
    decode.assert_not_called()
    assert not OUTPUT.exists()


@pytest.mark.parametrize("raw", [
    b"", b"\xff", b"{", b"[]", b'{"within":1,' + RAW[1:],
    RAW.replace(b'"within": 1', b'"within": NaN'), RAW.replace(b"a" * 32, b"private-id"),
    RAW.ljust(2 * 1024 * 1024 + 1),
], ids=["empty", "utf8", "syntax", "shape", "duplicate", "nan", "bad-id", "oversize"])
def test_even_approved_bytes_must_be_strict_and_bounded(capsys, raw):
    SOURCE.write_bytes(raw)
    _reject(capsys, *ARGS[:-1], hashlib.sha256(raw).hexdigest(), *SAVE)
    assert not OUTPUT.exists()


def test_two_mib_is_inclusive_and_read_only_is_private(capsys):
    raw = RAW.ljust(2 * 1024 * 1024)
    SOURCE.write_bytes(raw)
    SOURCE.chmod(0o400)
    assert review_delay_cli.main([*ARGS[:-1], hashlib.sha256(raw).hexdigest()]) == 0
    assert json.loads(capsys.readouterr().out) == SUMMARY


@pytest.mark.skipif(os.name != "posix", reason="POSIX private-file permissions")
@pytest.mark.parametrize("mode", [0o640, 0o604])
def test_rejects_group_or_world_access(capsys, mode):
    SOURCE.chmod(mode)
    _reject(capsys, *ARGS, *SAVE)
    assert not OUTPUT.exists()


@pytest.mark.parametrize("name", [
    "private-file.JSON", "private-file.txt", "private-dir/../private-file.json",
    "private-name.json/", "private:name.json", "private-\nname.json", r"\\private-host.json",
])
def test_rejects_unsafe_paths_on_both_sides(capsys, name):
    Path("private-dir").mkdir()
    _reject(capsys, *ARGS, "--counts-out", name)
    assert not Path(name).exists()
    SOURCE.rename(name.rstrip("/"))
    _reject(capsys, name, *ARGS[1:], *SAVE)
    assert not OUTPUT.exists()


def test_no_aliases_or_replacement(capsys):
    _reject(capsys, *ARGS, "--counts-out", str(SOURCE))
    OUTPUT.write_bytes(b"private-original")
    _reject(capsys, *ARGS, *SAVE)
    assert OUTPUT.read_bytes() == b"private-original"
    link = Path("private-link.json")
    link.symlink_to(SOURCE)
    _reject(capsys, str(link), *ARGS[1:])
    dangling = Path("private-dangling.json")
    dangling.symlink_to("private-missing.json")
    _reject(capsys, *ARGS, "--counts-out", str(dangling))
    assert dangling.is_symlink() and not dangling.exists()
    Path("private-alias.json").hardlink_to(SOURCE)
    _reject(capsys, *ARGS)
    assert SOURCE.read_bytes() == RAW


@pytest.mark.parametrize("change", ["bytes", "permissions", "source-parent", "output-parent"])
def test_recheck_after_analysis(capsys, monkeypatch, change):
    src = Path("private-input/nested") / SOURCE
    dst = Path("private-output/nested") / OUTPUT
    src.parent.mkdir(parents=True)
    dst.parent.mkdir(parents=True)
    SOURCE.rename(src)
    analyze = review_cohort.analyze_cohort

    def change_after_analysis(data):
        result = analyze(data)
        if change == "bytes":
            src.write_bytes(RAW + b" ")
        elif change == "permissions":
            src.chmod(0o644)
        else:
            ancestor = (src if change == "source-parent" else dst).parents[1]
            ancestor.rename("private-moved")
            ancestor.symlink_to("private-moved", target_is_directory=True)
        return result

    changed = Mock(side_effect=change_after_analysis)
    monkeypatch.setattr(review_cohort, "analyze_cohort", changed)
    _reject(capsys, str(src), *ARGS[1:], "--counts-out", str(dst))
    changed.assert_called_once()
    assert not dst.exists()


def test_changed_source_withholds_summary_even_without_export(capsys, monkeypatch):
    read = Mock(side_effect=[RAW, RAW + b" "])
    monkeypatch.setattr(review_delay_cli, "read_regular_file", read)
    _reject(capsys, *ARGS)
    assert read.call_count == 2


def test_post_link_verification_failure_withholds_receipt(capsys, monkeypatch):
    monkeypatch.setattr("lurescope.audit_io.read_regular_file",
                        Mock(side_effect=OSError("private-output " + PIN)))
    _reject(capsys, *ARGS, *SAVE)
    assert OUTPUT.read_bytes() == COUNTS
    assert stat.S_IMODE(OUTPUT.stat().st_mode) == 0o600
