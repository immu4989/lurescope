"""Offline verification of synthetic review plans and independently pinned files."""

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

from lurescope import review_schedule_cli as command

ROOT = Path(__file__).resolve().parents[1]
SCENARIO = Path("private-scenario.json")
PLAN = Path("private-plan.json")
LIMIT = 256 * 1024
RAW = json.dumps({
    "schema": "lure-review-capacity-v1", "within": 1,
    "periods": [
        {"arrived": 2, "base": 0, "standby": 2},
        {"arrived": 2, "base": 2, "standby": 0},
        {"arrived": 0, "base": 0, "standby": 0},
    ],
}, indent=2).encode()
CORE = {
    "schema": "lure-review-plan-v1", "within": 1, "periods": 3, "arrived": 4,
    "feasible": True, "minimum_added": 2, "bottleneck": None,
    "schedule": [
        {"added": 2, "closed": 2, "open": 0},
        {"added": 0, "closed": 2, "open": 0},
        {"added": 0, "closed": 0, "open": 0},
    ],
}
RESULT = {
    "schema": "lurescope-review-plan-check-v1", "verified": True, "feasible": True,
    "within": 1, "periods": 3, "arrived": 4, "minimum_added": 2, "shortfall": None,
}


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _bound(raw=RAW, **changes):
    plan = {**CORE, "scenario_sha256": _digest(raw), **changes}
    return (json.dumps(plan, separators=(",", ":")) + "\n").encode()


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


def _files(raw=RAW, plan=None):
    if plan is None:
        plan = _bound(raw)
    for path, payload in ((SCENARIO, raw), (PLAN, plan)):
        path.touch(mode=0o600)
        path.write_bytes(payload)
    return [str(SCENARIO), str(PLAN), "--expected-scenario-sha256", _digest(raw),
            "--expected-plan-sha256", _digest(plan)]


def _reject(capsys, args):
    assert command.main(args) == 2
    out, err = capsys.readouterr()
    assert not out and err.strip()
    assert not re.search(r"[a-fA-F0-9]{32}", err)
    for marker in ("private-", str(Path.cwd()), "Traceback"):
        assert marker not in err


def test_dispatch_without_site_packages_or_producer():
    script = """
import sys
sys.path.insert(0, sys.argv.pop(1))
from lurescope.cli import main
sys.exit(main())
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", script, ROOT, "verify-review-plan", *_files()],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0 and not result.stderr
    assert json.loads(result.stdout) == RESULT
    assert SCENARIO.read_bytes() == RAW and PLAN.read_bytes() == _bound()
    assert set(Path(".").iterdir()) == {SCENARIO, PLAN}


def test_verified_infeasibility_is_success(capsys):
    raw = json.dumps({**json.loads(RAW), "periods": [
        {"arrived": 0, "base": 3, "standby": 0},
        {"arrived": 3, "base": 1, "standby": 1},
        {"arrived": 0, "base": 0, "standby": 0},
    ]}).encode()
    witness = {"start": 1, "end": 2, "required": 3, "available": 2, "shortfall": 1}
    plan = _bound(raw, arrived=3, feasible=False, minimum_added=None,
                  schedule=None, bottleneck=witness)
    assert command.main(_files(raw, plan)) == 0
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == {
        **RESULT, "feasible": False, "arrived": 3, "minimum_added": None, "shortfall": 1,
    }


def test_help_must_stand_alone(capsys):
    with pytest.raises(SystemExit) as exited:
        command.main(["--help"])
    assert exited.value.code == 0
    out, err = capsys.readouterr()
    assert not err and "--expected-scenario-sha256" in out and "--expected-plan-sha256" in out
    _reject(capsys, ["--help", "--private-option"])


def test_both_exact_pins_required_before_decoding(capsys, monkeypatch):
    args = _files()
    decode = Mock()
    monkeypatch.setattr(command, "strict_json_loads", decode)
    for index in (2, 4):
        flag, pin = args[index:index + 2]
        rest = args[:index] + args[index + 2:]
        _reject(capsys, rest)
        _reject(capsys, [*args, f"{flag}={pin}"])
        _reject(capsys, [*rest, flag[:-1], pin])
        _reject(capsys, [*rest, flag, pin.upper()])
        _reject(capsys, [*rest, flag, "private-pin"])
    _reject(capsys, [*args, "--private-option"])
    for path in (SCENARIO, PLAN):
        before = path.read_bytes()
        path.write_bytes(before + b"\n")
        _reject(capsys, args)
        path.write_bytes(before)
    decode.assert_not_called()


@pytest.mark.parametrize("plan", [
    json.dumps(CORE).encode(), _bound(scenario_sha256=None), _bound(scenario_sha256="0" * 64),
    _bound(scenario_sha256=_digest(RAW).upper()), _bound(RAW + b"\n"),
    _bound(minimum_added=1), _bound(extra="private-content"),
])
def test_independent_pins_cannot_replace_binding_or_verification(capsys, plan):
    _reject(capsys, _files(plan=plan))


@pytest.mark.parametrize("payload", [
    b"", b"[]", b"\xff", b"{", b'{"x":NaN}', b'{"x":"\\ud800"}',
], ids=["empty", "array", "utf8", "syntax", "nonfinite", "surrogate"])
def test_strict_json_for_both_inputs(capsys, payload):
    _reject(capsys, _files(raw=payload))
    _reject(capsys, _files(plan=payload))


def test_duplicate_keys_rejected_even_with_same_values(capsys):
    _reject(capsys, _files(raw=b'{"within":1,' + RAW[1:]))
    prefix = b'{"scenario_sha256":"' + _digest(RAW).encode() + b'",'
    _reject(capsys, _files(plan=prefix + _bound()[1:]))


def test_limit_is_inclusive_for_each_file(capsys):
    raw = RAW.ljust(LIMIT)
    plan = _bound(raw).ljust(LIMIT)
    args = _files(raw, plan)
    assert command.main([str(SCENARIO.absolute()), str(PLAN.absolute()),
                         f"{args[2]}={args[3]}", f"{args[4]}={args[5]}"]) == 0
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == RESULT
    _reject(capsys, _files(raw=raw + b" "))
    _reject(capsys, _files(raw, plan + b" "))


@pytest.mark.parametrize("index", [0, 1], ids=["scenario", "plan"])
@pytest.mark.parametrize("name", [
    "private-file.JSON", "private-file.txt", "private-dir/../private-file.json",
    "private-file.json/", "private:file.json", "private-\nfile.json", r"\\private-host.json",
])
def test_local_json_paths_only(capsys, index, name):
    args = _files()
    Path("private-dir").mkdir()
    Path(args[index]).rename(name.rstrip("/"))
    args[index] = name
    _reject(capsys, args)


@pytest.mark.parametrize("index", [0, 1], ids=["scenario", "plan"])
def test_private_single_link_required_before_decoding(capsys, monkeypatch, index):
    args = _files()
    source = Path(args[index])
    decode = Mock()
    monkeypatch.setattr(command, "strict_json_loads", decode)
    for mode in (0o400, 0o640, 0o604, 0o700):
        source.chmod(mode)
        _reject(capsys, args)
    source.chmod(0o600)
    alias = Path("private-link.json")
    alias.symlink_to(source)
    linked = args.copy()
    linked[index] = str(alias)
    _reject(capsys, linked)
    Path("private-hardlink.json").hardlink_to(source)
    _reject(capsys, args)
    decode.assert_not_called()


@pytest.mark.parametrize("index", [0, 1], ids=["scenario", "plan"])
@pytest.mark.parametrize("change", ["bytes", "mode", "hardlink", "ancestor"])
def test_recheck_both_inputs_after_verification(capsys, monkeypatch, index, change):
    args = _files()
    root = Path("private-dir")
    source = root / "nested" / args[index]
    source.parent.mkdir(parents=True)
    Path(args[index]).rename(source)
    args[index] = str(source)

    def change_input(data, plan):
        if change == "bytes":
            source.write_bytes(source.read_bytes() + b" ")
        elif change == "mode":
            source.chmod(0o400)
        elif change == "hardlink":
            Path("private-alias.json").hardlink_to(source)
        else:
            root.rename("private-moved")
            root.symlink_to("private-moved", target_is_directory=True)
        return RESULT

    verify = Mock(side_effect=change_input)
    monkeypatch.setattr("lurescope.review_schedule.verify_plan", verify)
    _reject(capsys, args)
    verify.assert_called_once_with(json.loads(RAW), CORE)
