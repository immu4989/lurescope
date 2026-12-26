"""Offline CLI contract for the routed review log and read-only assessment."""

import json
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

import lurescope
from lurescope.cli import main

PLAN, DRAW, PREVIOUS, REPORT, ROUTED = (digit * 64 for digit in "abcde")
BUNDLE = "private-bundle"
INPUTS = [BUNDLE, "--plan", "private-plan", "--draw", "private-draw"]
RECORD = [
    "record-routed", *INPUTS, "--expected-plan-sha256", PLAN, "--expected-draw-sha256", DRAW,
    "--out", "private-routed",
]
RESUME = ["--previous", "private-old", "--expected-previous-sha256", PREVIOUS]
ROUTING = [
    "routing", *INPUTS, "--labels", "private-sample", "--report", "private-report",
    "--expected-report-sha256", REPORT, "--routed-labels", "private-routed",
    "--expected-routed-labels-sha256", ROUTED,
]


@pytest.fixture
def api(monkeypatch):
    stub = Mock(spec=["record", "routing"])
    monkeypatch.setattr(lurescope, "unrouted", stub, raising=False)
    monkeypatch.setitem(sys.modules, "lurescope.unrouted", stub)
    monkeypatch.setitem(sys.modules, "lurebench", None)
    return stub


def _success(argv, receipt, capsys):
    assert main(["audit-unrouted", *argv]) == 0
    captured = capsys.readouterr()
    assert not captured.err
    assert json.loads(captured.out) == receipt


@pytest.mark.parametrize("resume", [False, True])
def test_record_routed_uses_separate_queue(api, capsys, resume):
    receipt = api.record.return_value = {
        "sample": 0, "recorded": 0, "missing": 0, "labels_sha256": ROUTED,
    }
    _success([*RECORD, *(RESUME if resume else [])], receipt, capsys)
    api.record.assert_called_once_with(
        Path(BUNDLE), Path("private-plan"), Path("private-draw"), Path("private-routed"),
        expected_plan_sha256=PLAN, expected_draw_sha256=DRAW, routed=True,
        previous=Path("private-old") if resume else None,
        expected_previous_sha256=PREVIOUS if resume else None,
    )


def test_routing_uses_only_report_and_routed_pins(api, capsys):
    receipt = api.routing.return_value = {
        "schema": "lurescope-routing-assessment-v1", "sources_authenticated": False,
        "result": {"rates": {"precision": {"low": None, "high": None, "undefined_possible": True}}},
    }
    _success(ROUTING, receipt, capsys)
    api.routing.assert_called_once_with(
        Path(BUNDLE), Path("private-plan"), Path("private-draw"), Path("private-sample"),
        Path("private-report"), Path("private-routed"),
        expected_report_sha256=REPORT, expected_routed_labels_sha256=ROUTED,
    )


def _rejected(argv, capsys):
    assert main(["audit-unrouted", *argv]) == 2
    captured = capsys.readouterr()
    assert not captured.out and captured.err
    for secret in ("private-", "Traceback", ROUTED, *filter(None, argv[1:])):
        assert secret not in captured.err


@pytest.mark.parametrize("argv", [[*RECORD, *RESUME], ROUTING])
def test_required_paths_and_pins_are_strict_singletons(argv, api, capsys):
    _rejected([argv[0], *argv[2:]], capsys)
    for i in range(2, len(argv), 2):
        option, value = argv[i:i + 2]
        _rejected([*argv[:i], *argv[i + 2:]], capsys)
        _rejected([*argv, f"{option}={value}"], capsys)
        _rejected([*argv[:i], option[:-1], *argv[i + 1:]], capsys)
        if option.endswith("-sha256"):
            invalid = (value.upper(), value[:-1], "g" * 64, value + "\n")
        else:
            invalid = ("", "private-\x00path")
        for bad in invalid:
            _rejected([*argv[:i + 1], bad, *argv[i + 2:]], capsys)
    assert not api.method_calls


@pytest.mark.parametrize("extra", [
    ["--out", "private-output"], ["--expected-plan-sha256", PLAN],
    ["--expected-draw-sha256", DRAW], ["--expected-labels-sha256", PREVIOUS],
    ["--previous", "private-old"], ["--private-option"], ["private-extra"],
])
def test_routing_rejects_extra_options(extra, api, capsys):
    _rejected([*ROUTING, *extra], capsys)
    assert not api.method_calls


@pytest.mark.parametrize("argv,method", [(RECORD, "record"), (ROUTING, "routing")])
@pytest.mark.parametrize(
    "error", [ValueError, OSError, RuntimeError, ImportError, EOFError, KeyboardInterrupt]
)
def test_private_errors_are_redacted(argv, method, error, api, capsys):
    operation = getattr(api, method)
    operation.side_effect = error("private-case " + ROUTED)
    _rejected(argv, capsys)
    operation.assert_called_once()


@pytest.mark.parametrize("command", ["record-routed", "routing"])
def test_help_does_not_import_audit_or_producer(command, monkeypatch, capsys):
    monkeypatch.delattr(lurescope, "unrouted", raising=False)
    for module in ("lurescope.unrouted", "lurebench"):
        monkeypatch.setitem(sys.modules, module, None)
    with pytest.raises(SystemExit) as exited:
        main(["audit-unrouted", command, "--help"])
    assert exited.value.code == 0
    captured = capsys.readouterr()
    assert not captured.err and command in captured.out
    if command == "routing":
        assert "--expected-routed-labels-sha256" in captured.out
        assert "--out" not in captured.out and "--expected-plan-sha256" not in captured.out
