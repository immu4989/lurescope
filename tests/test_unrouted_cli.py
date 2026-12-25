"""Offline routing and disclosure checks for the private Shadow audit CLI."""

import hashlib
import json
import sys
from pathlib import Path
from unittest.mock import Mock, call

import pytest

import lurescope
from lurescope.cli import main

PROTOCOL, PLAN, DRAW, REPORT = (char * 64 for char in "abcd")
PREVIOUS, LABELS = "e" * 64, "f" * 64
BUNDLE = "private-bundle"
PLAN_ARGS = [BUNDLE, "--sample", "2", "--protocol-sha256", PROTOCOL, "--out", "private-plan"]
PINNED_PLAN = [BUNDLE, "--plan", "private-plan", "--expected-plan-sha256", PLAN]
PINNED_DRAW = [*PINNED_PLAN, "--draw", "private-draw", "--expected-draw-sha256", DRAW]
RECORD_ARGS = [*PINNED_DRAW, "--out", "private-new-log"]
RESUME = ["--previous", "private-old-log", "--expected-previous-sha256", PREVIOUS]
REPORT_ARGS = [*PINNED_DRAW, "--labels", "private-log", "--expected-labels-sha256", LABELS,
               "--out", "private-report"]
PINS = {"expected_plan_sha256": PLAN, "expected_draw_sha256": DRAW}
BOUND = {
    "schema": "lurebench-finite-audit-v1",
    "population": 3, "sample": 2, "confirmed": 0, "unresolved": 1,
    "cleared": 1, "possible": 1, "confidence_bps": 9500, "upper_total": 2,
    "upper_fraction": {"numerator": 2, "denominator": 3},
}


@pytest.fixture
def api(monkeypatch):
    stub = Mock(spec=["plan", "draw", "verify_draw", "record", "report", "verify"])
    monkeypatch.setattr(lurescope, "unrouted", stub, raising=False)
    monkeypatch.setitem(sys.modules, "lurescope.unrouted", stub)
    monkeypatch.setitem(sys.modules, "lurebench", None)
    monkeypatch.setitem(sys.modules, "lurebench.finite_audit", None)
    return stub


def _success(argv, api, expected, receipt, capsys):
    assert main(["audit-unrouted", *argv]) == 0
    assert api.method_calls == [expected]
    output = capsys.readouterr()
    assert not output.err
    assert json.loads(output.out) == receipt


@pytest.mark.parametrize("extra,bps", [([], 9500), (["--confidence-bps=9999"], 9999)])
def test_plan(api, capsys, extra, bps):
    receipt = api.plan.return_value = {"population": 3, "sample": 2, "plan_sha256": PLAN}
    expected = call.plan(
        Path(BUNDLE), Path("private-plan"), sample=2, protocol_sha256=PROTOCOL, confidence_bps=bps
    )
    _success(["plan", *PLAN_ARGS, *extra], api, expected, receipt, capsys)


def test_draw_and_read_only_replay(api, capsys):
    receipt = {"population": 3, "sample": 2, "draw_sha256": DRAW}
    api.draw.return_value = api.verify_draw.return_value = receipt
    paths = (Path(BUNDLE), Path("private-plan"), Path("private-draw"))
    _success(
        ["draw", *PINNED_PLAN, "--out", "private-draw"],
        api, call.draw(*paths, expected_plan_sha256=PLAN), receipt, capsys,
    )
    api.reset_mock()
    _success(["verify-draw", *PINNED_DRAW], api, call.verify_draw(*paths, **PINS), receipt, capsys)


@pytest.mark.parametrize("resume", [False, True])
def test_record_new_or_pinned_previous_log(api, capsys, resume):
    receipt = api.record.return_value = {
        "sample": 2, "recorded": 1, "missing": 1, "labels_sha256": LABELS,
    }
    expected = call.record(
        Path(BUNDLE), Path("private-plan"), Path("private-draw"), Path("private-new-log"),
        **PINS, previous=Path("private-old-log") if resume else None,
        expected_previous_sha256=PREVIOUS if resume else None,
    )
    argv = ["record", *RECORD_ARGS, *(RESUME if resume else [])]
    _success(argv, api, expected, receipt, capsys)


@pytest.mark.parametrize("command", ["report", "verify"])
def test_report_requires_explicit_log_and_all_three_pins(api, capsys, command):
    receipt = getattr(api, command).return_value = {"report_sha256": REPORT, "bound": BOUND}
    expected = getattr(call, command)(
        Path(BUNDLE), Path("private-plan"), Path("private-draw"), Path("private-log"),
        Path("private-report"), expected_labels_sha256=LABELS, **PINS,
    )
    _success([command, *REPORT_ARGS], api, expected, receipt, capsys)


@pytest.mark.parametrize(
    "command", ["", "plan", "draw", "verify-draw", "record", "report", "verify"]
)
def test_help_needs_neither_audit_module_nor_producer(command, monkeypatch, capsys):
    monkeypatch.delattr(lurescope, "unrouted", raising=False)
    for name in ("lurescope.unrouted", "lurebench", "lurebench.finite_audit"):
        monkeypatch.setitem(sys.modules, name, None)
    with pytest.raises(SystemExit) as exited:
        main(["audit-unrouted", *command.split(), "--help"])
    assert exited.value.code == 0
    output = capsys.readouterr()
    assert "lurescope audit-unrouted" in output.out and not output.err


def _rejected(argv, capsys):
    assert main(["audit-unrouted", *argv]) == 2
    output = capsys.readouterr()
    assert not output.out and output.err
    for secret in ("private-", PROTOCOL, PLAN, DRAW, PREVIOUS, "Traceback"):
        assert secret not in output.err
    return output.err


@pytest.mark.parametrize("argv", [
    [], ["private-command"], ["--private-flag", "plan", *PLAN_ARGS], ["--hel"],
    ["plan", *PLAN_ARGS, "private-extra"], ["plan", *PLAN_ARGS, "--private-flag"],
    ["plan", *PLAN_ARGS, "--confidence-bps", "private-number"],
    ["plan", *PLAN_ARGS, "--confidence-bps", "0"],
    ["plan", *PLAN_ARGS, "--confidence-bps", "10000"],
    ["plan", *PLAN_ARGS, "--confidence-bps", "9500", "--confidence-bps=9500"],
    ["plan", *PLAN_ARGS, "--conf", "9500"],
    ["draw", *PINNED_PLAN], ["verify-draw", *PINNED_DRAW, "--out", "private-file"],
    ["verify", *REPORT_ARGS[:-2]], ["report", *PINNED_DRAW, "--out", "private-report"],
])
def test_invalid_arguments_never_reach_api_or_echo_input(argv, api, capsys):
    _rejected(argv, capsys)
    assert not api.method_calls


@pytest.mark.parametrize("command,options", [
    ("plan", PLAN_ARGS), ("record", [*RECORD_ARGS, *RESUME]), ("report", REPORT_ARGS),
])
def test_value_options_required_exactly_once_and_in_full(command, options, api, capsys):
    for i in range(1, len(options), 2):
        option, value = options[i:i + 2]
        _rejected([command, *options, f"{option}={value}"], capsys)
        _rejected([command, *options[:i], *options[i + 2:]], capsys)
        _rejected([command, *options[:i], option[:-1], *options[i + 1:]], capsys)
    assert not api.method_calls


@pytest.mark.parametrize("extra", [
    [*RESUME[:-1], PREVIOUS.upper()], ["--labels", "private-log"],
])
def test_record_rejects_invalid_resume_or_report_options(extra, api, capsys):
    _rejected(["record", *RECORD_ARGS, *extra], capsys)
    assert not api.method_calls


@pytest.mark.parametrize("error", [OSError, ValueError, EOFError, KeyboardInterrupt])
def test_record_failure_or_cancellation_has_no_receipt(api, capsys, error):
    api.record.side_effect = error("private-case " + PREVIOUS)
    _rejected(["record", *RECORD_ARGS, *RESUME], capsys)
    api.record.assert_called_once()


@pytest.mark.parametrize("option,value", [
    ("--sample", "0"), ("--sample", "1001"), ("--sample", "1_0"),
    ("--protocol-sha256", PROTOCOL.upper()), ("--expected-plan-sha256", PLAN + "\n"),
    ("--expected-draw-sha256", DRAW[:-1]), ("--labels", ""),
])
def test_invalid_values_fail_before_dispatch(option, value, api, capsys):
    argv = ["plan", *PLAN_ARGS] if option in PLAN_ARGS else ["verify", *REPORT_ARGS]
    argv[argv.index(option) + 1] = value
    _rejected(argv, capsys)
    assert not api.method_calls


@pytest.mark.parametrize("error", [ValueError, OSError, RuntimeError, ImportError])
def test_replay_errors_redacted_and_missing_support_distinct(api, capsys, error):
    api.verify.side_effect = error("private-row " + DRAW)
    message = _rejected(["verify", *REPORT_ARGS], capsys)
    api.verify.assert_called_once()
    assert ("LureBench" in message) == (error is ImportError)


@pytest.mark.parametrize("paired", [False, True])
def test_synthetic_cli_workflow(tmp_path, monkeypatch, capsys, paired):
    if paired:
        pytest.importorskip("lurebench.finite_audit")
    else:
        monkeypatch.setitem(sys.modules, "lurebench.finite_audit", None)
    from test_label_review import cohort

    bundle, log, _, _ = cohort(tmp_path, count=3)
    log.chmod(0o600)
    plan, draw, report = (tmp_path / f"private-{name}" for name in ("plan", "draw", "report"))

    def run(command, *args):
        assert main(["audit-unrouted", command, str(bundle), *map(str, args)]) == 0
        output = capsys.readouterr()
        assert not output.err
        assert all(secret not in output.out for secret in (str(tmp_path), "case-", PROTOCOL))
        return json.loads(output.out)

    planned = run("plan", "--sample", "2", "--protocol-sha256", PROTOCOL, "--out", plan)
    plan_pin = hashlib.sha256(plan.read_bytes()).hexdigest()
    assert planned == {"population": 3, "sample": 2, "plan_sha256": plan_pin}
    design = ["--plan", plan, "--expected-plan-sha256", plan_pin]
    drawn = run("draw", *design, "--out", draw)
    draw_pin = hashlib.sha256(draw.read_bytes()).hexdigest()
    assert drawn == {"population": 3, "sample": 2, "draw_sha256": draw_pin}
    selection = [*design, "--draw", draw, "--expected-draw-sha256", draw_pin]
    assert run("verify-draw", *selection) == drawn
    evidence = [*selection, "--labels", log, "--expected-labels-sha256",
                hashlib.sha256(log.read_bytes()).hexdigest(), "--out", report]
    if not paired:
        message = _rejected(["report", str(bundle), *map(str, evidence)], capsys)
        assert "LureBench" in message and not report.exists()
        return
    result = run("report", *evidence)
    assert result["bound"]["unresolved"] == 2
    assert result["report_sha256"] == hashlib.sha256(report.read_bytes()).hexdigest()
    assert run("verify", *evidence) == result
