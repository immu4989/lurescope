"""Offline review-burst CLI contract for three independently pinned synthetic inputs."""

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
NAMES = ("scenario", "plan", "extra")
PATHS = tuple(Path(f"private-{name}.json") for name in NAMES)
FLAGS = tuple(f"--expected-{name}-sha256" for name in NAMES)
LIMIT = 256 * 1024
MAX_EXTRA = 10_000_000_000_000
RAW = json.dumps({
    "schema": "lure-review-capacity-v1", "within": 1,
    "periods": [
        {"arrived": 2, "base": 2, "standby": 0},
        {"arrived": 2, "base": 2, "standby": 0},
        {"arrived": 0, "base": 1, "standby": 2},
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
MET = {"met": True, "first_miss": None, "due_shortfall": 0, "peak_open": 2, "open_at_end": 0}
REPORT = {
    "schema": "lurescope-review-burst-v1", "periods": 3, "within": 1, "arrived": 4,
    "extra": 2, "first_extra": 0,
    "committed": {"met": False, "first_miss": 2, "due_shortfall": 1,
                  "peak_open": 2, "open_at_end": 1},
    "surge": MET,
}


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _bound(raw=RAW, **changes):
    plan = {**CORE, "scenario_sha256": _digest(raw), **changes}
    return (json.dumps(plan, separators=(",", ":")) + "\n").encode()


def _burst(counts):
    return json.dumps({"schema": "lure-review-burst-v1", "extra": counts}).encode()


EXTRA = _burst([1, 1])


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


def _files(raw=RAW, plan=None, extra=EXTRA):
    args = [str(path) for path in PATHS]
    payloads = (raw, _bound(raw) if plan is None else plan, extra)
    for path, flag, payload in zip(PATHS, FLAGS, payloads, strict=True):
        path.touch(mode=0o600)
        path.write_bytes(payload)
        args.extend([flag, _digest(payload)])
    return args


def _reject(capsys, args):
    assert cli.main(["review-burst", *args]) == 2
    out, err = capsys.readouterr()
    assert not out and err.strip()
    assert not re.search(r"[0-9a-fA-F]{32}", err)
    for marker in ("private-", str(Path.cwd()), "Traceback"):
        assert marker not in err


def _accept(capsys, args, expected):
    assert cli.main(["review-burst", *args]) == 0
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == expected


def test_multi_period_miss_is_success_without_site_packages_or_side_effects():
    args = _files()
    before = {path: path.read_bytes() for path in PATHS}
    script = """
import sys
sys.path.insert(0, sys.argv.pop(1))
from lurescope.cli import main
sys.exit(main())
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", script, ROOT, "review-burst", *args],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0 and not result.stderr
    assert json.loads(result.stdout) == REPORT
    assert {path: path.read_bytes() for path in Path(".").iterdir()} == before


def test_late_first_extra_and_all_deadlines_met(capsys):
    met = {**MET, "peak_open": 1}
    _accept(capsys, _files(extra=_burst([0, 1])), {
        **REPORT, "extra": 1, "first_extra": 1, "committed": met, "surge": met,
    })


def test_maximum_total_and_continuation_after_both_modes_miss(capsys):
    miss = {**REPORT["committed"], "first_miss": 1, "peak_open": MAX_EXTRA}
    _accept(capsys, _files(extra=_burst([3, MAX_EXTRA - 3])), {
        **REPORT, "extra": MAX_EXTRA,
        "committed": {**miss, "open_at_end": MAX_EXTRA - 1},
        "surge": {**miss, "open_at_end": MAX_EXTRA - 3},
    })


@pytest.fixture
def no_reads(monkeypatch):
    def unexpected_read(path):
        pytest.fail(f"attempted to read {path} before argument validation")

    monkeypatch.setattr(review_schedule_cli, "_read_private", unexpected_read)


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_help_only_when_standalone(capsys, no_reads, flag):
    with pytest.raises(SystemExit) as exited:
        cli.main(["review-burst", flag])
    assert exited.value.code == 0
    out, err = capsys.readouterr()
    assert not err and "review-burst" in out and "EXTRA.json" in out
    assert all(option in out for option in FLAGS)
    _reject(capsys, [flag, *_files()])


@pytest.mark.parametrize("flag", FLAGS, ids=NAMES)
def test_exact_lowercase_pins_required_once_before_reads(capsys, no_reads, flag):
    args = _files()
    index = args.index(flag)
    pin = args[index + 1]
    rest = args[:index] + args[index + 2:]
    _reject(capsys, rest)
    _reject(capsys, [*rest, flag])
    _reject(capsys, [*rest, flag[:-1], pin])
    _reject(capsys, [*args, f"{flag}={pin}"])
    for invalid in (pin.upper(), pin[:-1], "g" * 64, "private-pin"):
        _reject(capsys, [*rest, flag, invalid])


def test_three_local_json_paths_and_no_outage_options(capsys, no_reads):
    args = _files()
    for i in range(len(PATHS)):
        _reject(capsys, args[:i] + args[i + 1:])
        for name in ("private-file.JSON", "private-dir/../private-file.json",
                     "private:file.json", "private-\nfile.json", "private-file.json/"):
            _reject(capsys, [*args[:i], name, *args[i + 1:]])
    _reject(capsys, [*args, "private-fourth.json"])
    _reject(capsys, [*args, "--start", "0", "--length", "1"])
    _reject(capsys, [*args, "--private-option"])


@pytest.mark.parametrize("path", PATHS, ids=NAMES)
def test_all_exact_byte_pins_checked_before_any_decode(capsys, monkeypatch, path):
    args = _files()
    path.write_bytes(path.read_bytes() + b"\n")
    decode = Mock()
    monkeypatch.setattr(review_schedule_cli, "strict_json_loads", decode)
    _reject(capsys, args)
    decode.assert_not_called()


def test_replay_errors_redact_paths_pins_and_content(capsys, monkeypatch):
    args = _files()
    detail = f"private-id {'a' * 32} {Path.cwd()} {args} private-extra-content"
    replay = Mock(side_effect=ValueError(detail))
    monkeypatch.setattr("lurescope.review_burst.review_burst", replay)
    _reject(capsys, args)
    replay.assert_called_once_with(json.loads(RAW), CORE, json.loads(EXTRA))


@pytest.mark.parametrize("plan", [
    json.dumps(CORE).encode(), _bound(RAW + b"\n"), _bound(minimum_added=1),
    _bound(schedule=[{**CORE["schedule"][0], "closed": 1}, *CORE["schedule"][1:]]),
    _bound(extra_sha256=_digest(EXTRA)),
], ids=["unbound", "other-bytes", "cost", "closures", "extra-pin-in-plan"])
def test_repinned_plan_must_bind_scenario_and_verify(capsys, plan):
    _reject(capsys, _files(plan=plan))


def test_verified_infeasibility_cannot_be_replayed(capsys):
    data = json.loads(RAW)
    data["periods"][0]["base"] = 0
    data["periods"][2]["standby"] = 0
    witness = {"start": 0, "end": 2, "required": 4, "available": 3, "shortfall": 1}
    core = {**CORE, "feasible": False, "minimum_added": None,
            "schedule": None, "bottleneck": witness}
    assert verify_plan(data, core)["feasible"] is False
    raw = json.dumps(data).encode()
    _reject(capsys, _files(raw, _bound(raw, **core)))


@pytest.mark.parametrize("payload", [
    b"", b"\xff", b"{", b"[]", EXTRA.replace(b"[1, 1]", b"[NaN, 1]"),
    EXTRA.replace(b"-v1", b"-v2"), b'{"id":"private-id",' + EXTRA[1:],
    _burst([1]), _burst([1, 1, 0]), _burst([True, 1]), _burst([1.0, 1]),
    _burst([-1, 2]), _burst([0, 0]), _burst([1, MAX_EXTRA]),
], ids=["empty", "utf8", "syntax", "array", "nonfinite", "schema", "unknown-field",
        "short", "long", "bool", "float", "negative", "zero", "total-over-limit"])
def test_repinned_extra_must_be_a_valid_burst(capsys, payload):
    _reject(capsys, _files(extra=payload))


def test_duplicate_keys_rejected_in_all_three_inputs_even_if_identical(capsys):
    _reject(capsys, _files(raw=b'{"within":1,' + RAW[1:]))
    prefix = b'{"scenario_sha256":"' + _digest(RAW).encode() + b'",'
    _reject(capsys, _files(plan=prefix + _bound()[1:]))
    _reject(capsys, _files(extra=b'{"extra":[1,1],' + EXTRA[1:]))


def test_inclusive_size_limit_per_file_and_equals_form_pins(capsys):
    raw = RAW.ljust(LIMIT)
    plan = _bound(raw).ljust(LIMIT)
    extra = EXTRA.ljust(LIMIT)
    args = _files(raw, plan, extra)
    pins = [f"{flag}={args[args.index(flag) + 1]}" for flag in FLAGS]
    _accept(capsys, [*(str(path.absolute()) for path in PATHS), *pins], REPORT)
    _reject(capsys, _files(raw=raw + b" "))
    _reject(capsys, _files(plan=_bound().ljust(LIMIT + 1)))
    _reject(capsys, _files(extra=extra + b" "))


@pytest.mark.parametrize("path", PATHS, ids=NAMES)
def test_each_input_requires_exactly_0600_and_a_single_local_file(capsys, path):
    args = _files()
    for mode in (0o400, 0o640, 0o604, 0o700):
        path.chmod(mode)
        _reject(capsys, args)
    path.chmod(0o600)
    target = Path("private-dir/nested") / path
    target.parent.mkdir(parents=True)
    path.rename(target)
    _reject(capsys, args)
    path.symlink_to(target)
    _reject(capsys, args)
    index = args.index(str(path))
    Path("private-alias").symlink_to("private-dir", target_is_directory=True)
    args[index] = str(Path("private-alias/nested") / path)
    _reject(capsys, args)
    Path("private-hardlink.json").hardlink_to(target)
    args[index] = str(target)
    _reject(capsys, args)


@pytest.mark.parametrize("path", PATHS, ids=NAMES)
@pytest.mark.parametrize("change", ["bytes", "permissions", "hardlink"])
def test_recheck_every_input_after_replay_before_output(capsys, monkeypatch, path, change):
    # All three files end in a newline. A byte swap preserves size and decoded JSON.
    args = _files(raw=RAW + b"\n", extra=EXTRA + b"\n")

    def change_input(data, plan, extra):
        if change == "bytes":
            path.write_bytes(path.read_bytes()[:-1] + b" ")
        elif change == "permissions":
            path.chmod(0o640)
        else:
            Path("private-alias.json").hardlink_to(path)
        return REPORT

    replay = Mock(side_effect=change_input)
    monkeypatch.setattr("lurescope.review_burst.review_burst", replay)
    _reject(capsys, args)
    replay.assert_called_once_with(json.loads(RAW), CORE, json.loads(EXTRA))
