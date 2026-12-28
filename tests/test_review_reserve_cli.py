"""Verify synthetic advance reservations against independent file pins and an expected K."""

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

from lurescope import cli, review_schedule_cli

ROOT = Path(__file__).resolve().parents[1]
COMMAND = "verify-review-reserve"
SCENARIO = Path("private-scenario.json")
PLAN = Path("private-plan.json")
FLAGS = ("--expected-scenario-sha256", "--expected-plan-sha256", "--extra")
LIMIT = 256 * 1024
MAX_EXTRA = 10_000_000_000_000
RAW = json.dumps({
    "schema": "lure-review-capacity-v1", "within": 1,
    "periods": [
        {"arrived": 2, "base": 2, "standby": 0},
        {"arrived": 2, "base": 2, "standby": 2},
        {"arrived": 0, "base": 0, "standby": 0},
    ],
}, indent=2).encode()
CORE = {
    "schema": "lure-review-reserve-v1", "periods": 3, "within": 1, "arrived": 4,
    "extra": 2, "feasible": True, "minimum_reserved": 2, "reserved": [0, 2, 0],
    "lower_bound": [[0, 1, 2]], "bottleneck": None,
}
RECEIPT = {
    "schema": "lurescope-review-reserve-check-v1", "verified": True,
    "periods": 3, "within": 1, "arrived": 4, "extra": 2, "feasible": True,
    "minimum_reserved": 2, "guaranteed_extra": 2, "first_binding_deadline": 2,
    "shortfall": 0,
}


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _bound(raw=RAW, **changes):
    plan = {**CORE, "scenario_sha256": _digest(raw), **changes}
    return (json.dumps(plan, separators=(",", ":")) + "\n").encode()


def _infeasible(extra, **changes):
    witness = {"start": 1, "end": 2, "required": 2 + extra, "available": 4,
               "shortfall": extra - 2, **changes}
    return _bound(extra=extra, feasible=False, minimum_reserved=None, reserved=None,
                  lower_bound=None, bottleneck=witness)


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


def _files(raw=RAW, plan=None, extra="2"):
    if plan is None:
        plan = _bound(raw)
    for path, payload in ((SCENARIO, raw), (PLAN, plan)):
        path.touch(mode=0o600)
        path.write_bytes(payload)
    return [str(SCENARIO), str(PLAN), "--expected-scenario-sha256", _digest(raw),
            "--expected-plan-sha256", _digest(plan), "--extra", extra]


def _accept(capsys, args, expected):
    assert cli.main([COMMAND, *args]) == 0
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == expected


def _reject(capsys, args):
    assert cli.main([COMMAND, *args]) == 2
    out, err = capsys.readouterr()
    assert not out and err.strip()
    assert not re.search(r"[a-fA-F0-9]{32}", err)
    for marker in ("private-", str(Path.cwd()), "Traceback"):
        assert marker not in err


def test_offline_dispatch_releases_only_receipt_without_touching_inputs():
    script = """
import sys
sys.path.insert(0, sys.argv.pop(1))
from lurescope.cli import main
sys.exit(main())
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", script, ROOT, COMMAND, *_files()],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0 and not result.stderr
    assert json.loads(result.stdout) == RECEIPT
    assert {p: p.read_bytes() for p in Path(".").iterdir()} == {SCENARIO: RAW, PLAN: _bound()}


def test_zero_padding_does_not_hit_python_conversion_limit(capsys):
    _accept(capsys, _files(extra="0" * 5000 + "2"), RECEIPT)


@pytest.mark.parametrize("extra", [3, MAX_EXTRA])
def test_verified_infeasibility_is_success_even_at_maximum(capsys, extra):
    args = _files(plan=_infeasible(extra), extra=f"00{extra}")
    _accept(capsys, args, {
        **RECEIPT, "extra": extra, "feasible": False, "minimum_reserved": None,
        "guaranteed_extra": None, "first_binding_deadline": None, "shortfall": extra - 2,
    })


def test_zero_request_is_distinct_from_actual_guarantee(capsys):
    data = json.loads(RAW)
    data["periods"][2]["base"] = 2
    raw = json.dumps(data).encode()
    plan = _bound(raw, extra=0, minimum_reserved=0, reserved=[0, 0, 0], lower_bound=[])
    args = _files(raw, plan, extra="000")
    _accept(capsys, args, {
        **RECEIPT, "extra": 0, "minimum_reserved": 0, "first_binding_deadline": 1,
    })
    # Both deadlines have slack 2. Coverage alone cannot authenticate the requested K.
    _reject(capsys, [*args[:-1], "2"])
    _reject(capsys, [*args, "--extra=0"])


@pytest.mark.parametrize(("plan", "extra"), [
    (_bound(), "1"), (_bound(), "3"), (_infeasible(3), "2"), (_infeasible(3), "4"),
], ids=["smaller", "larger", "feasible-instead", "different-shortfall"])
def test_even_correctly_bound_and_pinned_proofs_require_independent_k(capsys, plan, extra):
    _reject(capsys, _files(plan=plan, extra=extra))


@pytest.mark.parametrize("extra", [0, 1])
def test_numeric_equality_cannot_turn_a_boolean_into_k(capsys, extra):
    plan = _bound(extra=bool(extra), minimum_reserved=extra, reserved=[0, extra, 0],
                  lower_bound=[[0, 1, 2]] if extra else [])
    _reject(capsys, _files(plan=plan, extra=str(extra)))


def test_valid_cost_proof_cannot_cover_a_reservation_before_the_last_arrival(capsys):
    data = json.loads(RAW)
    data["periods"][0]["standby"] = 2
    raw = json.dumps(data).encode()
    # The bound still proves two slots are necessary, but period 0 cannot serve period 1.
    _accept(capsys, _files(raw), RECEIPT)
    _reject(capsys, _files(raw, _bound(raw, reserved=[2, 0, 0])))


@pytest.mark.parametrize("plan", [
    _infeasible(2), _infeasible(3, available=3, shortfall=2),
    _infeasible(3, required=6, shortfall=2), _infeasible(3, shortfall=True),
    _infeasible(3, start=0), _infeasible(3, end=1),
], ids=["no-shortfall", "capacity", "demand", "bool", "start", "deadline"])
def test_repinned_witness_must_prove_a_real_shortfall(capsys, plan):
    _reject(capsys, _files(plan=plan, extra=str(json.loads(plan)["extra"])))


@pytest.mark.parametrize("plan", [
    json.dumps(CORE).encode(), _bound(scenario_sha256=None), _bound(RAW + b"\n"),
    _bound(scenario_sha256=_digest(RAW).upper()), _bound(extra=2.0),
    _bound(lower_bound=[]), _bound(minimum_reserved=1), _bound(note="private-content"),
], ids=["unbound", "null", "other-bytes", "uppercase", "float", "proof", "cost", "unknown-field"])
def test_repinned_plan_must_bind_exact_scenario_and_verify(capsys, plan):
    _reject(capsys, _files(plan=plan))


@pytest.fixture
def no_reads(monkeypatch):
    def unexpected_read(path):
        pytest.fail(f"attempted to read {path} before argument validation")

    monkeypatch.setattr(review_schedule_cli, "_read_private", unexpected_read)


@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_only_standalone_help_can_bypass_required_arguments(capsys, no_reads, flag):
    with pytest.raises(SystemExit) as exited:
        cli.main([COMMAND, flag])
    assert exited.value.code == 0
    out, err = capsys.readouterr()
    assert not err and COMMAND in out and all(option in out for option in FLAGS)
    _reject(capsys, [flag, *_files()])


@pytest.mark.parametrize("flag", FLAGS)
def test_require_each_exact_option_once_before_reads(capsys, no_reads, flag):
    args = _files()
    i = args.index(flag)
    value = args[i + 1]
    rest = args[:i] + args[i + 2:]
    _reject(capsys, rest)
    _reject(capsys, [*rest, flag])
    _reject(capsys, [*rest, flag[:-1], value])
    _reject(capsys, [*args, f"{flag}={value}"])
    if flag.endswith("sha256"):
        for invalid in (value.upper(), value[:-1], "g" * 64, "private-pin"):
            _reject(capsys, [*rest, flag, invalid])


@pytest.mark.parametrize("value", [
    "", "+2", "-2", "-0", " 2", "2 ", "2\n", "0_2", "2.0", "2e0", "٢", "２",
    "private-count", str(MAX_EXTRA + 1),
])
def test_extra_requires_bounded_ascii_decimal_before_reads(capsys, no_reads, value):
    _reject(capsys, _files(extra=value))


@pytest.mark.parametrize("index", [0, 1], ids=["scenario", "plan"])
def test_two_local_json_paths_before_reads(capsys, no_reads, index):
    args = _files()
    _reject(capsys, args[:index] + args[index + 1:])
    _reject(capsys, [*args, "private-extra.json"])
    _reject(capsys, [*args, "--private-option"])
    for name in ("private-file.JSON", "private-dir/../private-file.json",
                 "private:file.json", "private-\nfile.json", "private-file.json/"):
        args[index] = name
        _reject(capsys, args)


def test_misrouted_command_redacts_paths_and_pins(capsys, no_reads):
    args = _files()
    with pytest.raises(SystemExit) as exited:
        cli.main([COMMAND[:-1], *args])
    assert exited.value.code == 2
    out, err = capsys.readouterr()
    assert not out and "lurescope --help" in err
    assert all(item not in err for item in (args[0], args[1], args[3], args[5]))


@pytest.mark.parametrize("path", [SCENARIO, PLAN])
def test_both_exact_pins_checked_before_any_decode(capsys, monkeypatch, path):
    args = _files()
    path.write_bytes(path.read_bytes() + b"\n")
    decode = Mock()
    monkeypatch.setattr(review_schedule_cli, "strict_json_loads", decode)
    _reject(capsys, args)
    decode.assert_not_called()


def test_verifier_errors_cannot_expose_private_details(capsys, monkeypatch):
    args = _files()
    detail = f"private-id {'a' * 32} {Path.cwd()} {args} private-content"
    verify = Mock(side_effect=ValueError(detail))
    monkeypatch.setattr("lurescope.review_reserve.verify_reserve", verify)
    _reject(capsys, args)
    verify.assert_called_once_with(json.loads(RAW), CORE)


@pytest.mark.parametrize("payload", [b"", b"[]", b"\xff", b"{", b'{"x":NaN}'])
def test_strict_json_for_both_inputs(capsys, payload):
    _reject(capsys, _files(raw=payload))
    _reject(capsys, _files(plan=payload))


def test_duplicate_keys_rejected_even_if_identical(capsys):
    _reject(capsys, _files(raw=b'{"within":1,' + RAW[1:]))
    _reject(capsys, _files(plan=b'{"extra":2,' + _bound()[1:]))
    prefix = b'{"scenario_sha256":"' + _digest(RAW).encode() + b'",'
    _reject(capsys, _files(plan=prefix + _bound()[1:]))


def test_inclusive_limit_absolute_paths_and_equals_options(capsys):
    raw = RAW.ljust(LIMIT)
    plan = _bound(raw).ljust(LIMIT)
    args = _files(raw, plan, extra="002")
    options = [f"{flag}={args[args.index(flag) + 1]}" for flag in FLAGS]
    _accept(capsys, [str(SCENARIO.absolute()), str(PLAN.absolute()), *options], RECEIPT)
    _reject(capsys, _files(raw=raw + b" "))
    _reject(capsys, _files(raw, plan + b" "))


@pytest.mark.parametrize("path", [SCENARIO, PLAN])
def test_private_single_link_required_before_any_decode(capsys, monkeypatch, path):
    args = _files()
    decode = Mock()
    monkeypatch.setattr(review_schedule_cli, "strict_json_loads", decode)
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
    decode.assert_not_called()


@pytest.mark.parametrize("path", [SCENARIO, PLAN])
@pytest.mark.parametrize("change", ["bytes", "mode", "hardlink", "ancestor"])
def test_recheck_both_inputs_after_verification_before_output(capsys, monkeypatch, path, change):
    args = _files(raw=RAW + b"\n")
    root = Path("private-dir")
    source = root / "nested" / path
    source.parent.mkdir(parents=True)
    path.rename(source)
    args[args.index(str(path))] = str(source)

    def change_input(data, plan):
        if change == "bytes":
            # Both files end in a newline. Preserve file size and decoded JSON.
            source.write_bytes(source.read_bytes()[:-1] + b" ")
        elif change == "mode":
            source.chmod(0o640)
        elif change == "hardlink":
            Path("private-alias.json").hardlink_to(source)
        else:
            root.rename("private-moved")
            root.symlink_to("private-moved", target_is_directory=True)
        return RECEIPT

    verify = Mock(side_effect=change_input)
    monkeypatch.setattr("lurescope.review_reserve.verify_reserve", verify)
    _reject(capsys, args)
    verify.assert_called_once_with(json.loads(RAW), CORE)
