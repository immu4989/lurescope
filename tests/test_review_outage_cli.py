"""Offline review-outage CLI contract using synthetic, independently pinned inputs."""

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

from lurescope import cli, review_schedule_cli
from lurescope.review_schedule import verify_plan

ROOT = Path(__file__).resolve().parents[1]
SCENARIO = Path("private-scenario.json")
PLAN = Path("private-plan.json")
LIMIT = 256 * 1024
RAW = json.dumps({
    "schema": "lure-review-capacity-v1", "within": 1,
    "periods": [
        {"arrived": 2, "base": 2, "standby": 0},
        {"arrived": 2, "base": 2, "standby": 0},
        {"arrived": 0, "base": 0, "standby": 2},
    ],
}, indent=2).encode()
CORE = {
    "schema": "lure-review-plan-v1", "periods": 3, "within": 1, "arrived": 4,
    "feasible": True, "minimum_added": 0, "bottleneck": None,
    "schedule": [
        {"added": 0, "closed": 2, "open": 0},
        {"added": 0, "closed": 2, "open": 0},
        {"added": 0, "closed": 0, "open": 0},
    ],
}
MISSED = {"met": False, "first_miss": 2, "due_shortfall": 2, "peak_open": 2, "open_at_end": 2}
MET = {"met": True, "first_miss": None, "due_shortfall": 0, "peak_open": 2, "open_at_end": 0}
EMPTY = {**MET, "peak_open": 0}
FULL = {**MISSED, "first_miss": 1, "peak_open": 4, "open_at_end": 4}
REPORT = {
    "schema": "lurescope-review-outage-v1", "start": 0, "length": 1,
    "periods": 3, "within": 1, "arrived": 4, "committed": MISSED, "surge": MET,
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
            "--expected-plan-sha256", _digest(plan), "--start", "0", "--length", "1"]


def _reject(capsys, args):
    assert cli.main(["review-outage", *args]) == 2
    out, err = capsys.readouterr()
    assert not out and err.strip()
    assert not re.search(r"[0-9a-fA-F]{32}", err)
    for marker in ("private-", str(Path.cwd()), "Traceback"):
        assert marker not in err


def test_dispatch_without_site_packages_reports_miss_as_success():
    script = """
import sys
sys.path.insert(0, sys.argv.pop(1))
from lurescope.cli import main
sys.exit(main())
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", script, ROOT, "review-outage", *_files()],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0 and not result.stderr
    assert json.loads(result.stdout) == REPORT
    assert SCENARIO.read_bytes() == RAW and PLAN.read_bytes() == _bound()
    assert set(Path(".").iterdir()) == {SCENARIO, PLAN}


@pytest.mark.parametrize(("start", "length", "committed", "surge"), [
    ("001", "01", MISSED, MET),
    ("02", "001", EMPTY, EMPTY),
    ("00", "03", FULL, FULL),
])
def test_zero_padded_windows_and_exact_report(capsys, start, length, committed, surge):
    args = _files()
    assert cli.main(["review-outage", *args[:-4], f"--start={start}", f"--length={length}"]) == 0
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == {
        **REPORT, "start": int(start), "length": int(length),
        "committed": committed, "surge": surge,
    }


@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_standalone_help(capsys, flag):
    with pytest.raises(SystemExit) as exited:
        cli.main(["review-outage", flag])
    assert exited.value.code == 0
    out, err = capsys.readouterr()
    assert not err and "review-outage" in out
    for option in ("--expected-scenario-sha256", "--expected-plan-sha256", "--start", "--length"):
        assert option in out


@pytest.fixture
def no_reads(monkeypatch):
    def unexpected_read(path):
        pytest.fail(f"attempted to read {path} before argument validation")

    monkeypatch.setattr(review_schedule_cli, "_read_private", unexpected_read)


def test_required_exact_options_once_before_any_read(capsys, no_reads):
    args = _files()
    for index in (2, 4, 6, 8):
        flag, value = args[index:index + 2]
        rest = args[:index] + args[index + 2:]
        _reject(capsys, rest)
        _reject(capsys, [*rest, flag])
        _reject(capsys, [*rest, flag[:-1], value])
        _reject(capsys, [*args, f"{flag}={value}"])
        if flag.endswith("sha256"):
            for invalid in (value.upper(), value[:-1], "private-pin", "g" * 64):
                _reject(capsys, [*rest, flag, invalid])
    _reject(capsys, args[1:])
    _reject(capsys, [args[0], *args[2:]])
    _reject(capsys, [*args, "--private-option"])
    _reject(capsys, [*args, "private-extra.json"])
    _reject(capsys, ["--help", *args])
    _reject(capsys, [*args, "-h"])


@pytest.mark.parametrize("value", [
    "", "+1", "-1", "-0", " 1", "1 ", "1\n", "0_1", "1.0", "1e0", "١", "１", "private-id",
])
def test_ascii_digits_only_before_any_read(capsys, no_reads, value):
    args = _files()
    for flag in ("--start", "--length"):
        invalid = args.copy()
        invalid[args.index(flag) + 1] = value
        _reject(capsys, invalid)


def test_impossible_counts_before_any_read(capsys, no_reads):
    args = _files()[:-4]
    for start, length in (("0", "000"), ("3660", "1"), ("0", "3661"), ("3659", "2")):
        _reject(capsys, [*args, "--start", start, "--length", length])


def test_misrouted_commands_do_not_echo_private_inputs(capsys, no_reads):
    args = _files()
    for argv in (["review-outag", *args], [*args[2:4], "review-outage", *args],
                 ["--help", "review-outage", *args], ["--port", args[0]]):
        with pytest.raises(SystemExit) as caught:
            cli.main(argv)
        assert caught.value.code == 2
        out, err = capsys.readouterr()
        assert not out and "lurescope --help" in err
        assert all(item not in err for item in (args[0], args[1], args[3], args[5]))


@pytest.mark.parametrize(("start", "length"), [("3", "1"), ("2", "2"), ("0", "4")])
def test_outage_must_fit_the_actual_horizon(capsys, start, length):
    _reject(capsys, [*_files()[:-4], "--start", start, "--length", length])


@pytest.mark.parametrize("path", [SCENARIO, PLAN])
def test_both_exact_file_pins_checked_before_json(capsys, monkeypatch, path):
    args = _files()
    path.write_bytes(path.read_bytes() + b"\n")
    decode = Mock()
    monkeypatch.setattr(review_schedule_cli, "strict_json_loads", decode)
    _reject(capsys, args)
    decode.assert_not_called()


def test_replay_errors_with_private_ids_paths_and_pins_are_redacted(capsys, monkeypatch):
    args = _files()
    detail = f"private-id {'b' * 32} {SCENARIO.absolute()} {PLAN.absolute()} {args[3]} {args[5]}"
    replay = Mock(side_effect=ValueError(detail))
    monkeypatch.setattr("lurescope.review_outage.review_outage", replay)
    _reject(capsys, args)
    replay.assert_called_once()


@pytest.mark.parametrize("plan", [
    json.dumps(CORE).encode(), _bound(scenario_sha256=None), _bound(RAW + b"\n"),
    _bound(scenario_sha256=_digest(RAW).upper()), _bound(minimum_added=1),
    _bound(schedule=[{**CORE["schedule"][0], "closed": 1}, *CORE["schedule"][1:]]),
    _bound(minimum_added=False), _bound(id="a" * 32), _bound(extra="private-content"),
], ids=["unbound", "null", "other-bytes", "uppercase", "cost", "closures", "bool", "id", "extra"])
def test_pins_do_not_replace_scenario_binding_or_plan_verification(capsys, plan):
    _reject(capsys, _files(plan=plan))


def test_even_a_verified_infeasibility_witness_cannot_be_replayed(capsys):
    data = json.loads(RAW)
    data["periods"][0]["base"] = 0
    data["periods"][2]["standby"] = 0
    witness = {"start": 0, "end": 2, "required": 4, "available": 2, "shortfall": 2}
    core = {**CORE, "feasible": False, "minimum_added": None,
            "schedule": None, "bottleneck": witness}
    assert verify_plan(data, core)["feasible"] is False
    raw = json.dumps(data).encode()
    _reject(capsys, _files(raw, _bound(raw, **core)))


@pytest.mark.parametrize("payload", [
    b"", b"[]", b"\xff", b"{", b'{"x":NaN}', b'{"id":"private-id"}',
], ids=["empty", "array", "utf8", "syntax", "nonfinite", "unknown-id"])
def test_strict_json_and_schema_for_both_inputs(capsys, payload):
    _reject(capsys, _files(raw=payload))
    _reject(capsys, _files(plan=payload))


def test_duplicate_keys_rejected_even_when_values_agree(capsys):
    _reject(capsys, _files(raw=RAW.replace(b'"base": 2', b'"base": 2, "base": 2', 1)))
    _reject(capsys, _files(plan=_bound().replace(b'"closed":2', b'"closed":2,"closed":2', 1)))
    prefix = b'{"scenario_sha256":"' + _digest(RAW).encode() + b'",'
    _reject(capsys, _files(plan=prefix + _bound()[1:]))


def test_inclusive_limit_for_each_private_file(capsys):
    raw = RAW.ljust(LIMIT)
    plan = _bound(raw).ljust(LIMIT)
    args = _files(raw, plan)
    assert cli.main(["review-outage", str(SCENARIO.absolute()), str(PLAN.absolute()),
                     f"{args[2]}={args[3]}", f"{args[4]}={args[5]}", *args[6:]]) == 0
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == REPORT
    _reject(capsys, _files(raw=raw + b" "))
    _reject(capsys, _files(raw, plan + b" "))


@pytest.mark.parametrize("index", [0, 1], ids=["scenario", "plan"])
def test_local_json_only_before_any_read(capsys, no_reads, index):
    args = _files()
    for name in ("private-file.txt", "private-file.JSON", "private-dir/../private-file.json",
                 "private-file.json/", "private:name.json", "private-\nfile.json"):
        args[index] = name
        _reject(capsys, args)


@pytest.mark.parametrize("index", [0, 1], ids=["scenario", "plan"])
def test_missing_or_linked_evidence_refused(capsys, index):
    args = _files()
    source = Path(args[index])
    target = Path("private-dir/nested") / source
    target.parent.mkdir(parents=True)
    source.rename(target)
    _reject(capsys, args)
    source.symlink_to(target)
    _reject(capsys, args)
    Path("private-alias").symlink_to("private-dir", target_is_directory=True)
    args[index] = str(Path("private-alias/nested") / source)
    _reject(capsys, args)
    Path("private-hardlink.json").hardlink_to(target)
    args[index] = str(target)
    _reject(capsys, args)


@pytest.mark.parametrize("path", [SCENARIO, PLAN])
def test_permissions_must_be_exactly_0600(capsys, path):
    args = _files()
    for mode in (0o400, 0o640, 0o604, 0o700):
        path.chmod(mode)
        _reject(capsys, args)


@pytest.mark.parametrize("path", [SCENARIO, PLAN])
@pytest.mark.parametrize("change", ["bytes", "permissions"])
def test_recheck_each_input_before_releasing_report(capsys, monkeypatch, path, change):
    args = _files()

    def change_input(data, plan, *, start, length):
        if change == "bytes":
            path.write_bytes(path.read_bytes() + b" ")
        else:
            path.chmod(0o640)
        return REPORT

    replay = Mock(side_effect=change_input)
    monkeypatch.setattr("lurescope.review_outage.review_outage", replay)
    _reject(capsys, args)
    replay.assert_called_once_with(json.loads(RAW), CORE, start=0, length=1)
