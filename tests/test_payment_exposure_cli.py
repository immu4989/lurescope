"""Private payment-exposure dispatch and publication, using synthetic payments only."""

import hashlib
import json
import re
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

from lurescope import cli, payment_exposure, payment_exposure_cli

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path("private-register.json")
OUTPUT = Path("private-cells.json")
RAW = json.dumps({
    "schema": "lurescope-payment-register-v1",
    "payments": [
        {"id": "a" * 32, "usd_cents": 25, "baseline": "unknown",
         "candidate": "unknown", "label": "unresolved"},
        {"id": "b" * 32, "usd_cents": 125, "baseline": "referred",
         "candidate": "not_referred", "label": "fraud"},
        {"id": "c" * 32, "usd_cents": 200, "baseline": "referred",
         "candidate": "not_referred", "label": "fraud"},
    ],
}, indent=2).encode()
PIN = hashlib.sha256(RAW).hexdigest()
ARGS = [str(SOURCE), "--expected-sha256", PIN]
SAVE = ["--cells-out", str(OUTPUT)]
CELLS = (
    b'{"cells":[{"baseline":"referred","candidate":"not_referred","label":"fraud",'
    b'"payments":2,"usd_cents":325},{"baseline":"unknown","candidate":"unknown",'
    b'"label":"unresolved","payments":1,"usd_cents":25}],"schema":"lure-payment-cells-v1"}\n'
)


def _bounds(low, high, cents_low, cents_high):
    return {"payments": {"low": low, "high": high},
            "usd_cents": {"low": cents_low, "high": cents_high}}


REPORT = {
    "schema": "lure-payment-exposure-v1",
    "total": {"payments": 3, "usd_cents": 350},
    "incomplete": {"payments": 1, "usd_cents": 25},
    "unresolved": {"payments": 1, "usd_cents": 25},
    "baseline_unknown": {"payments": 1, "usd_cents": 25},
    "candidate_unknown": {"payments": 1, "usd_cents": 25},
    "baseline": {
        "referred": _bounds(2, 3, 325, 350),
        "missed_fraud": _bounds(0, 1, 0, 25),
        "benign_referred": _bounds(0, 1, 0, 25),
    },
    "candidate": {
        "referred": _bounds(0, 1, 0, 25),
        "missed_fraud": _bounds(2, 3, 325, 350),
        "benign_referred": _bounds(0, 1, 0, 25),
    },
    "change": {
        "referred": _bounds(-3, -1, -350, -300),
        "missed_fraud": _bounds(1, 3, 300, 350),
        "benign_referred": _bounds(-1, 1, -25, 25),
    },
    "new_misses": _bounds(2, 3, 325, 350),
    "removed_misses": _bounds(0, 1, 0, 25),
    "cells_sha256": hashlib.sha256(CELLS).hexdigest(),
}


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    monkeypatch.chdir(tmp_path)
    SOURCE.touch(mode=0o600)
    SOURCE.write_bytes(RAW)


def _reject(capsys, *args):
    assert cli.main(["payment-exposure", *args]) == 2
    out, err = capsys.readouterr()
    assert not out and err.strip()
    assert not re.search(r"[0-9a-fA-F]{32}", err)
    for marker in ("private-", str(Path.cwd()), "Traceback"):
        assert marker not in err


def test_offline_report_without_export_or_site_packages():
    script = """
import sys
sys.path.insert(0, sys.argv.pop(1))
from lurescope.cli import main
sys.exit(main())
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", script, ROOT, "payment-exposure", *ARGS],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0 and not result.stderr
    assert json.loads(result.stdout) == REPORT
    assert list(Path(".").iterdir()) == [SOURCE]


def test_exact_aggregate_export_and_no_overwrite(capsys):
    args = [str(SOURCE.absolute()), f"--expected-sha256={PIN}", f"--cells-out={OUTPUT.absolute()}"]
    assert cli.main(["payment-exposure", *args]) == 0
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == REPORT
    assert OUTPUT.read_bytes() == CELLS
    info = OUTPUT.lstat()
    assert stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
    assert SOURCE.read_bytes() == RAW
    assert set(Path(".").iterdir()) == {SOURCE, OUTPUT}
    _reject(capsys, *args)
    assert OUTPUT.read_bytes() == CELLS and OUTPUT.lstat().st_ino == info.st_ino


def test_help_must_stand_alone(capsys):
    with pytest.raises(SystemExit) as exited:
        cli.main(["payment-exposure", "--help"])
    assert exited.value.code == 0
    out, err = capsys.readouterr()
    assert not err and "--expected-sha256" in out and "--cells-out" in out
    _reject(capsys, *ARGS, "--help")


@pytest.mark.parametrize("args", [
    [], [str(SOURCE)], ARGS[1:], [*ARGS, "private-extra"],
    ["--help", "--help"], [*ARGS, "--private-option", "-h"],
    [*ARGS, "--private-option"], [*ARGS, "--cells-o", str(OUTPUT)],
    [str(SOURCE), "--expected-sha", PIN], [*ARGS, "--cells-out="],
    [*ARGS, f"--expected-sha256={PIN}"], [*ARGS, *SAVE, "--cells-out=private-new.json"],
    [*ARGS[:-1], PIN.upper()], [*ARGS[:-1], "private-pin"], [*ARGS[:-1], "0" * 64],
])
def test_bad_arguments_or_pin_fail_before_decoding(capsys, monkeypatch, args):
    decode = Mock()
    monkeypatch.setattr(payment_exposure_cli, "strict_json_loads", decode)
    _reject(capsys, *args)
    decode.assert_not_called()
    assert list(Path(".").iterdir()) == [SOURCE]


def test_pin_binds_exact_bytes_before_decoding(capsys, monkeypatch):
    SOURCE.write_bytes(RAW + b"\n")
    decode = Mock()
    monkeypatch.setattr(payment_exposure_cli, "strict_json_loads", decode)
    _reject(capsys, *ARGS, *SAVE)
    decode.assert_not_called()
    assert not OUTPUT.exists()


@pytest.mark.parametrize("raw", [
    b"", b"\xff", b"{", b"[]", RAW.decode().encode("utf-16"),
    b'{"payments":[],' + RAW[1:], RAW.replace(b'"usd_cents": 25', b'"usd_cents":0,"usd_cents":25'),
    RAW.replace(b": 25,", b": NaN,"), RAW.replace(b": 25,", b": true,"),
    RAW.replace(b": 25,", b": 25.0,"),
    RAW.replace(b"a" * 32, b"private-id"), RAW.replace(b"a" * 32, b"b" * 32),
    RAW.ljust(2 * 1024 * 1024 + 1),
], ids=["empty", "utf8", "syntax", "shape", "utf16", "duplicate-key", "duplicate-row-key",
        "nan", "bool", "float", "bad-id", "duplicate-id", "oversize"])
def test_even_approved_register_must_be_strict_and_bounded(capsys, raw):
    SOURCE.write_bytes(raw)
    _reject(capsys, *ARGS[:-1], hashlib.sha256(raw).hexdigest(), *SAVE)
    assert not OUTPUT.exists()


def test_two_mib_is_inclusive(capsys):
    raw = RAW.ljust(2 * 1024 * 1024)
    SOURCE.write_bytes(raw)
    args = [*ARGS[:-1], hashlib.sha256(raw).hexdigest()]
    assert cli.main(["payment-exposure", *args]) == 0
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == REPORT


@pytest.mark.parametrize("mode", [0o400, 0o640, 0o604, 0o700])
def test_requires_exact_register_mode(capsys, mode):
    SOURCE.chmod(mode)
    _reject(capsys, *ARGS, *SAVE)
    assert not OUTPUT.exists()


@pytest.mark.parametrize("side", ["source", "output"])
def test_requires_private_parent_before_decoding(capsys, monkeypatch, side):
    directory = Path("private-dir")
    directory.mkdir()
    directory.chmod(0o750)
    source = SOURCE.rename(directory / SOURCE) if side == "source" else SOURCE
    output = directory / OUTPUT if side == "output" else OUTPUT
    decode = Mock()
    monkeypatch.setattr(payment_exposure_cli, "strict_json_loads", decode)
    _reject(capsys, str(source), *ARGS[1:], "--cells-out", str(output))
    decode.assert_not_called()
    assert not output.exists()


@pytest.mark.parametrize("name", [
    "private-file.JSON", "private-file.txt", "private-dir/../private-file.json",
    "private-name.json/", "private:name.json", "private-\nname.json", r"\\private-host.json",
])
def test_requires_local_json_paths_on_both_sides(capsys, name):
    Path("private-dir").mkdir(mode=0o700)
    _reject(capsys, *ARGS, "--cells-out", name)
    assert not Path(name).exists()
    SOURCE.rename(name.rstrip("/"))
    _reject(capsys, name, *ARGS[1:], *SAVE)
    assert not OUTPUT.exists()


def test_rejects_links_and_preserves_existing_files(capsys):
    _reject(capsys, *ARGS, "--cells-out", str(SOURCE))
    OUTPUT.write_bytes(b"private-original")
    _reject(capsys, *ARGS, *SAVE)
    assert OUTPUT.read_bytes() == b"private-original"
    link = Path("private-link.json")
    link.symlink_to(SOURCE)
    _reject(capsys, str(link), *ARGS[1:])
    dangling = Path("private-dangling.json")
    dangling.symlink_to("private-missing.json")
    _reject(capsys, *ARGS, "--cells-out", str(dangling))
    assert dangling.is_symlink() and not dangling.exists()
    Path("private-alias.json").hardlink_to(SOURCE)
    _reject(capsys, *ARGS)
    assert SOURCE.read_bytes() == RAW


@pytest.mark.parametrize("change", [
    "bytes", "mode", "hardlink", "source-dir", "output-dir", "source-ancestor", "output-ancestor",
])
def test_rechecks_input_and_output_after_analysis(capsys, monkeypatch, change):
    source = Path("private-input/nested") / SOURCE
    output = Path("private-output/nested") / OUTPUT
    for path in (source, output):
        path.parent.mkdir(mode=0o700, parents=True)
    SOURCE.rename(source)
    analyze = payment_exposure.payment_exposure

    def change_after_analysis(register):
        result = analyze(register)
        if change == "bytes":
            source.write_bytes(RAW + b" ")
        elif change == "mode":
            source.chmod(0o400)
        elif change == "hardlink":
            Path("private-alias.json").hardlink_to(source)
        elif change.endswith("-dir"):
            (source if change == "source-dir" else output).parent.chmod(0o750)
        else:
            ancestor = (source if change == "source-ancestor" else output).parents[1]
            ancestor.rename("private-moved")
            ancestor.symlink_to("private-moved", target_is_directory=True)
        return result

    changed = Mock(side_effect=change_after_analysis)
    monkeypatch.setattr(payment_exposure, "payment_exposure", changed)
    _reject(capsys, str(source), *ARGS[1:], "--cells-out", str(output))
    changed.assert_called_once()
    assert not output.exists()


def test_register_is_reread_even_without_export(capsys, monkeypatch):
    read = Mock(side_effect=[RAW, RAW + b" "])
    monkeypatch.setattr(payment_exposure_cli, "read_regular_file", read)
    _reject(capsys, *ARGS)
    assert read.call_count == 2


@pytest.mark.parametrize("oversized", ["cells", "report"])
def test_output_limit_checked_before_any_publication(capsys, monkeypatch, oversized):
    cells, report = payment_exposure.payment_exposure(json.loads(RAW))
    target = cells if oversized == "cells" else report
    target["extra"] = "x" * (16 * 1024)
    monkeypatch.setattr(payment_exposure, "payment_exposure", Mock(return_value=(cells, report)))
    _reject(capsys, *ARGS)
    _reject(capsys, *ARGS, *SAVE)
    assert not OUTPUT.exists()


def test_does_not_replace_file_created_after_recheck(capsys, monkeypatch):
    publish = payment_exposure_cli._publish

    def competing_writer(path, raw, **kwargs):
        path.write_bytes(b"private-original")
        publish(path, raw, **kwargs)

    monkeypatch.setattr(payment_exposure_cli, "_publish", competing_writer)
    _reject(capsys, *ARGS, *SAVE)
    assert OUTPUT.read_bytes() == b"private-original"
    assert set(Path(".").iterdir()) == {SOURCE, OUTPUT}


def test_post_link_verification_failure_withholds_report(capsys, monkeypatch):
    monkeypatch.setattr("lurescope.audit_io.read_regular_file",
                        Mock(side_effect=OSError("private-output " + PIN)))
    _reject(capsys, *ARGS, *SAVE)
    assert OUTPUT.read_bytes() == CELLS
    assert stat.S_IMODE(OUTPUT.stat().st_mode) == 0o600
