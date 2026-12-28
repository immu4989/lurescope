"""Private, pinned review-rollover handoff using only synthetic local registers."""

import json
import os
import re
import stat
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock

import pytest

from lurescope import cli, review_delay_cli, review_rollover

ROOT = Path(__file__).resolve().parents[1]
LEFT = Path("private-left.json")
RIGHT = Path("private-right.json")
OUTPUT = Path("private-counts.json")
SAVE = ["--counts-out", str(OUTPUT)]
LEFT_RAW = json.dumps({
    "schema": "lurescope-review-cohort-v1", "periods": 1, "within": 1, "target_bps": 10000,
    "cases": [
        {"id": "a" * 32, "arrived": 0, "closed": 0},
        {"id": "b" * 32, "arrived": 0, "closed": None},
    ],
}, indent=2).encode()
RIGHT_RAW = json.dumps({
    "schema": "lurescope-review-window-v1", "periods": 1, "within": 1, "target_bps": 10000,
    "cases": [{"id": "b" * 32, "arrived": -1, "closed": 0}],
}).encode() + b"\r\n"
LEFT_PIN = sha256(LEFT_RAW).hexdigest()
RIGHT_PIN = sha256(RIGHT_RAW).hexdigest()
PINS = ["--expected-left-sha256", LEFT_PIN, "--expected-right-sha256", RIGHT_PIN]
ARGS = ["review-rollover", str(LEFT), str(RIGHT), *PINS]
COUNTS = (
    b'{"left":{"periods":[{"arrived":2,"closed":1}],"schema":"lure-review-counts-v1",'
    b'"target_bps":10000,"within":1},"right":{"opening_due":[1],"opening_overdue":0,'
    b'"periods":[{"arrived":0,"closed":1}],"schema":"lure-review-window-counts-v1",'
    b'"target_bps":10000,"within":1},"schema":"lure-review-rollover-counts-v1"}\n'
)
SUMMARY = {
    "schema": "lurescope-review-rollover-v1", "left_periods": 1, "right_periods": 1,
    "within": 1, "target_bps": 10000, "opening": 0, "arrived": 2, "closed": 2, "open": 0,
    "carried": 1, "carried_overdue": 0, "closed_ahead": 1, "matured": 2, "on_time": 2,
    "missed": 0, "required_on_time": 2, "target_status": "met", "overdue_at_end": 0,
    "counts_sha256": sha256(COUNTS).hexdigest(),
}
RECEIPT = (json.dumps(SUMMARY, sort_keys=True, separators=(",", ":")) + "\n").encode()


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for path, raw in ((LEFT, LEFT_RAW), (RIGHT, RIGHT_RAW)):
        path.touch(mode=0o600)
        path.write_bytes(raw)


def _reject(capsysbinary, args):
    assert cli.main(args) == 2
    out, err = capsysbinary.readouterr()
    assert not out and err.strip()
    assert not re.search(rb"[0-9a-fA-F]{32}", err)
    for marker in ("private-", str(Path.cwd()), "Traceback", "arrived", "closed"):
        assert marker.encode() not in err


def _files():
    snapshot = {}
    for path in Path(".").iterdir():
        info = path.lstat()
        contents = path.readlink() if path.is_symlink() else path.read_bytes()
        snapshot[path] = (info.st_ino, info.st_mode, info.st_nlink, contents)
    return snapshot


def _reject_unchanged(capsysbinary, args):
    before = _files()
    _reject(capsysbinary, args)
    assert _files() == before


def _approved_args():
    return [
        "review-rollover", str(LEFT), str(RIGHT),
        "--expected-left-sha256", sha256(LEFT.read_bytes()).hexdigest(),
        "--expected-right-sha256", sha256(RIGHT.read_bytes()).hexdigest(),
    ]


def test_receipt_without_export_or_installed_dependencies():
    script = """
import sys
sys.path.insert(0, sys.argv.pop(1))
from lurescope.cli import main
sys.exit(main())
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", script, ROOT, *ARGS],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
    )
    assert result.returncode == 0
    assert (result.stdout, result.stderr) == (RECEIPT, b"")
    assert set(Path(".").iterdir()) == {LEFT, RIGHT}


def test_exact_private_export_includes_left_closure_due_in_right(capsysbinary):
    args = [
        "review-rollover", str(LEFT.absolute()), str(RIGHT.absolute()),
        f"--expected-right-sha256={RIGHT_PIN}", f"--expected-left-sha256={LEFT_PIN}",
        f"--counts-out={OUTPUT.absolute()}",
    ]
    assert cli.main(args) == 0
    assert capsysbinary.readouterr() == (RECEIPT, b"")
    assert OUTPUT.read_bytes() == COUNTS
    assert stat.S_IMODE(OUTPUT.lstat().st_mode) == 0o600
    assert (LEFT.read_bytes(), RIGHT.read_bytes()) == (LEFT_RAW, RIGHT_RAW)
    assert set(Path(".").iterdir()) == {LEFT, RIGHT, OUTPUT}


@pytest.mark.parametrize(("within", "status", "required"), [
    (1, "missed", 2), (2, "no_matured", None),
])
def test_valid_outcomes_with_inherited_backlog_exit_zero(capsysbinary, within, status, required):
    left, right = json.loads(LEFT_RAW), json.loads(RIGHT_RAW)
    left["schema"] = right["schema"]
    left["within"] = right["within"] = within
    right["cases"][0]["closed"] = None
    # An inherited overdue case stays open in both windows, outside the joint denominator.
    left["cases"].append({"id": "c" * 32, "arrived": -3, "closed": None})
    right["cases"].append({"id": "c" * 32, "arrived": -4, "closed": None})
    LEFT.write_bytes(json.dumps(left).encode())
    RIGHT.write_bytes(json.dumps(right).encode())
    assert cli.main([*_approved_args(), *SAVE]) == 0
    out, err = capsysbinary.readouterr()
    assert not err
    summary = json.loads(out)
    assert summary["target_status"] == status
    assert summary["required_on_time"] == required
    assert summary["carried_overdue"] == 1
    assert summary["counts_sha256"] == sha256(OUTPUT.read_bytes()).hexdigest()


def test_standalone_help(capsys):
    with pytest.raises(SystemExit) as exited:
        cli.main(["review-rollover", "--help"])
    assert exited.value.code == 0
    out, err = capsys.readouterr()
    assert not err
    for flag in ("--expected-left-sha256", "--expected-right-sha256", "--counts-out"):
        assert flag in out


@pytest.mark.parametrize("options", [
    PINS[:2], PINS[2:], ["--expected-sha256", LEFT_PIN, *PINS[2:]],
    [*PINS, f"--expected-left-sha256={LEFT_PIN}"],
    [*PINS, f"--expected-right-sha256={RIGHT_PIN}"],
    ["--expected-left-sha", LEFT_PIN, *PINS[2:]],
    [*PINS[:2], "--expected-right-sha", RIGHT_PIN],
    [PINS[0], LEFT_PIN.upper(), *PINS[2:]], [*PINS[:-1], RIGHT_PIN.upper()],
    [PINS[0], RIGHT_PIN, PINS[2], LEFT_PIN], [*PINS[:-1], "private-pin"],
    [*PINS, "--counts-out=private-other.json"], [*PINS, "private-extra", "--help"],
])
def test_misuse_fails_privately_before_decoding(capsysbinary, monkeypatch, options):
    decode = Mock()
    monkeypatch.setattr(review_delay_cli, "strict_json_loads", decode)
    _reject_unchanged(capsysbinary, [*ARGS[:3], *options, *SAVE])
    decode.assert_not_called()


@pytest.mark.parametrize("source", [LEFT, RIGHT])
def test_both_exact_pins_required_before_either_decode(capsysbinary, monkeypatch, source):
    source.write_bytes(source.read_bytes() + b" ")
    decode = Mock()
    monkeypatch.setattr(review_delay_cli, "strict_json_loads", decode)
    _reject_unchanged(capsysbinary, [*ARGS, *SAVE])
    decode.assert_not_called()


@pytest.mark.parametrize("source", [LEFT, RIGHT])
@pytest.mark.parametrize("problem", ["duplicate-key", "invalid-utf8", "oversize"])
def test_each_approved_register_is_strict_and_bounded(capsysbinary, source, problem):
    raw = source.read_bytes()
    if problem == "duplicate-key":
        raw = b'{"within":1,' + raw[1:]
    elif problem == "invalid-utf8":
        raw += b"\xff"
    else:
        raw = raw.ljust(2 * 1024 * 1024 + 1)
    source.write_bytes(raw)
    _reject_unchanged(capsysbinary, [*_approved_args(), *SAVE])


def test_two_mib_limit_is_per_register_and_inclusive(capsysbinary):
    for source in (LEFT, RIGHT):
        source.write_bytes(source.read_bytes().ljust(2 * 1024 * 1024))
        source.chmod(0o400)
    assert cli.main(_approved_args()) == 0
    assert capsysbinary.readouterr() == (RECEIPT, b"")


@pytest.mark.parametrize("problem", ["wrong-id", "wrong-age", "reused-id", "wrong-target"])
def test_approved_but_inconsistent_pair_has_no_receipt_or_export(capsysbinary, problem):
    right = json.loads(RIGHT_RAW)
    if problem == "wrong-id":
        right["cases"][0]["id"] = "c" * 32
    elif problem == "wrong-age":
        right["cases"][0]["arrived"] = -2
    elif problem == "reused-id":
        right["cases"].append({"id": "a" * 32, "arrived": 0, "closed": None})
    else:
        right["target_bps"] = 9999
    RIGHT.write_bytes(json.dumps(right).encode())
    _reject_unchanged(capsysbinary, [*_approved_args(), *SAVE])


@pytest.mark.parametrize("source", [LEFT, RIGHT])
@pytest.mark.parametrize("problem", ["public", "symlink", "hardlink", "output-alias"])
def test_both_inputs_must_be_private_and_unaliased(capsysbinary, source, problem):
    other = Path("private-alias.json")
    if problem == "public":
        if os.name != "posix":
            pytest.skip("POSIX private-file permissions")
        source.chmod(0o640)
    elif problem == "symlink":
        source.rename(other)
        source.symlink_to(other)
    elif problem == "hardlink":
        other.hardlink_to(source)
    output = source if problem == "output-alias" else OUTPUT
    _reject_unchanged(capsysbinary, [*ARGS, "--counts-out", str(output)])


@pytest.mark.parametrize("problem", ["existing", "dangling", "bad-suffix", "traversal"])
def test_no_replacement_or_unsafe_output(capsysbinary, problem):
    name = str(OUTPUT)
    if problem == "existing":
        OUTPUT.write_bytes(b"private-original")
    elif problem == "dangling":
        OUTPUT.symlink_to("private-missing.json")
    elif problem == "bad-suffix":
        name = "private-counts.txt"
    else:
        name = f"../{Path.cwd().name}/{OUTPUT}"
    _reject_unchanged(capsysbinary, [*ARGS, "--counts-out", name])


@pytest.mark.parametrize("source", [LEFT, RIGHT])
@pytest.mark.parametrize("export", [False, True])
@pytest.mark.parametrize("change", ["bytes", "permissions", "hardlink"])
def test_recheck_each_source_even_without_export(
    capsysbinary, monkeypatch, source, export, change,
):
    if change == "permissions" and os.name != "posix":
        pytest.skip("POSIX private-file permissions")
    reconcile = review_rollover.reconcile_windows
    changed = {}

    def mutate_after_analysis(left, right):
        result = reconcile(left, right)
        if change == "bytes":
            source.write_bytes(source.read_bytes() + b" ")
        elif change == "permissions":
            source.chmod(0o644)
        else:
            Path("private-alias.json").hardlink_to(source)
        changed.update(_files())
        return result

    monkeypatch.setattr(review_rollover, "reconcile_windows", mutate_after_analysis)
    _reject(capsysbinary, [*ARGS, *SAVE] if export else ARGS)
    assert _files() == changed
    assert not OUTPUT.exists()


@pytest.mark.parametrize("path", [LEFT, RIGHT, OUTPUT])
def test_recheck_ancestors_after_reconciliation(capsysbinary, monkeypatch, path):
    ancestor = Path("private-parent")
    nested = ancestor / "nested" / path
    nested.parent.mkdir(parents=True)
    if path != OUTPUT:
        path.rename(nested)
    args = [str(nested) if arg == str(path) else arg for arg in (*ARGS, *SAVE)]
    reconcile = review_rollover.reconcile_windows

    def swap_ancestor(left, right):
        result = reconcile(left, right)
        ancestor.rename("private-moved")
        ancestor.symlink_to("private-moved", target_is_directory=True)
        return result

    monkeypatch.setattr(review_rollover, "reconcile_windows", swap_ancestor)
    _reject(capsysbinary, args)
    assert ancestor.is_symlink()
    assert not OUTPUT.exists() and not (nested.parent / OUTPUT).exists()


def test_post_link_verification_failure_never_prints_receipt(capsysbinary, monkeypatch):
    verify = Mock(side_effect=OSError(f"private-output {LEFT_PIN} {RIGHT_PIN}"))
    monkeypatch.setattr("lurescope.audit_io.read_regular_file", verify)
    _reject(capsysbinary, [*ARGS, *SAVE])
    verify.assert_called_once()
    assert OUTPUT.read_bytes() == COUNTS
    assert stat.S_IMODE(OUTPUT.lstat().st_mode) == 0o600
