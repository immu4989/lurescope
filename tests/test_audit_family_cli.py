"""Synthetic routing and privacy checks for the aggregate-only family CLI."""

import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock, call

import pytest

import lurescope
from lurescope.cli import main

FIRST, SECOND, FAMILY, SUMMARY = (char * 64 for char in "badc")
SITES = [(Path("private-z"), FIRST), (Path("private-a"), SECOND)]
PLANS = ["--plan", "private-z", FIRST, "--plan", "private-a", SECOND]
REPORTS = ["--report", "private-z", FIRST, "--report", "private-a", SECOND]
PINNED = ["--family", "private-family", "--expected-family-sha256", FAMILY]
REGISTER = ["register", *PLANS, "--out", "private-family"]
REPORT = ["report", *PINNED, *REPORTS, "--out", "private-summary"]
BUDGET = {
    "sites": 2, "confidence_bps": 9500, "site_confidence_bps": 9750,
    "coverage_floor_bps": 9500, "unused_alpha_bps": 0,
}


@pytest.fixture
def api(monkeypatch):
    stub = Mock(spec=["register", "report", "verify"])
    monkeypatch.setattr(lurescope, "audit_family", stub, raising=False)
    monkeypatch.setitem(sys.modules, "lurescope.audit_family", stub)
    return stub


def _success(argv, receipt, capsys):
    assert main(["audit-family", *argv]) == 0
    captured = capsys.readouterr()
    assert not captured.err
    assert json.loads(captured.out) == receipt


def test_register_default_and_ordered_pins(api, capsys):
    receipt = api.register.return_value = {"family_sha256": FAMILY, "budget": BUDGET}
    _success(REGISTER, receipt, capsys)
    assert api.method_calls == [call.register(SITES, Path("private-family"), confidence_bps=9500)]


def test_register_max_sites_and_last_allocatable_basis_point(api, capsys):
    sites = [(Path(f"private-{i}"), f"{i:064x}") for i in range(32)]
    plans = [arg for path, pin in sites for arg in ("--plan", str(path), pin)]
    receipt = api.register.return_value = {
        "family_sha256": FAMILY,
        "budget": {"sites": 32, "confidence_bps": 9968, "site_confidence_bps": 9999,
                   "coverage_floor_bps": 9968, "unused_alpha_bps": 0},
    }
    _success(["register", *plans, "--confidence-bps=9968", "--out", "private-new"],
             receipt, capsys)
    assert api.method_calls == [call.register(sites, Path("private-new"), confidence_bps=9968)]


@pytest.mark.parametrize("command", ["report", "verify"])
def test_pinned_reports_in_registration_order(command, api, capsys):
    receipt = getattr(api, command).return_value = {
        "summary_sha256": SUMMARY, "budget": BUDGET, "sources_verified": False,
        "totals": {
            "population": 7, "sample": 5, "confirmed": 1, "unresolved": 1, "cleared": 3,
            "possible": 2, "upper_total": 4, "upper_fraction": {"numerator": 4, "denominator": 7},
        },
    }
    _success([command, *REPORT[1:]], receipt, capsys)
    assert api.method_calls == [getattr(call, command)(
        Path("private-family"), SITES, Path("private-summary"), expected_family_sha256=FAMILY
    )]


def _rejected(argv, capsys):
    assert main(["audit-family", *argv]) == 2
    captured = capsys.readouterr()
    assert not captured.out and captured.err
    for secret in ("private-", FIRST, SECOND, FAMILY, "Traceback"):
        assert secret not in captured.err


@pytest.mark.parametrize("command", ["register", "report", "verify"])
@pytest.mark.parametrize("count", [0, 1, 33])
def test_site_count_checked_before_dispatch(command, count, api, capsys):
    option = "--plan" if command == "register" else "--report"
    args = [command] if command == "register" else [command, *PINNED]
    for i in range(count):
        args.extend([option, f"private-{i}", f"{i:064x}"])
    _rejected([*args, "--out", "private-out"], capsys)
    assert not api.method_calls


@pytest.mark.parametrize("value", [
    "0", "9999", "10000", "-1", "+1", "1.0", "9_500", "９５００", " 9500", "private-value",
])
def test_invalid_or_unallocatable_confidence(value, api, capsys):
    _rejected([*REGISTER, "--confidence-bps", value], capsys)
    assert not api.method_calls


@pytest.mark.parametrize("argv", [
    [], ["private-command"], ["--private-flag", *REGISTER], ["--hel"],
    [*REGISTER, "private-extra"], [*REPORT, "--private-flag"],
    [*REGISTER, "--confidence-bps", "9500", "--confidence-bps=9500"],
    [*REGISTER, "--conf", "9500"], [*REPORT, "--confidence-bps", "9500"],
    [*REGISTER, "--plan", "private-file"], [*REPORT, "--report", "private-file"],
    [*REGISTER, "--plan", "private-file", FIRST], [*REPORT, "--report", "private-file", SECOND],
    [*REGISTER, *REPORTS], ["verify", *PINNED, *PLANS, "--out", "private-summary"],
])
def test_malformed_arguments_never_dispatch(argv, api, capsys):
    _rejected(argv, capsys)
    assert not api.method_calls


@pytest.mark.parametrize("argv", [REGISTER, REPORT, ["verify", *REPORT[1:]]])
def test_singletons_required_once_and_option_names_literal(argv, api, capsys):
    for i, option in enumerate(argv):
        if option.startswith("--"):
            _rejected([*argv[:i], option[:-1], *argv[i + 1:]], capsys)
        if option in {"--family", "--expected-family-sha256", "--out"}:
            _rejected([*argv[:i], *argv[i + 2:]], capsys)
            _rejected([*argv, f"{option}={argv[i + 1]}"], capsys)
    assert not api.method_calls


@pytest.mark.parametrize("argv,option", [(REGISTER, "--plan"), (REPORT, "--report"),
                                         (REPORT, "--expected-family-sha256")])
def test_strict_pins(argv, option, api, capsys):
    index = argv.index(option) + (1 if option == "--expected-family-sha256" else 2)
    for pin in (FIRST.upper(), FIRST[:-1], FIRST + "0", FIRST + "\n", "g" * 64, ""):
        _rejected([*argv[:index], pin, *argv[index + 1:]], capsys)
    assert not api.method_calls


@pytest.mark.parametrize("argv,option", [(REGISTER, "--plan"), (REPORT, "--report"),
                                         (REPORT, "--family"), (REGISTER, "--out")])
def test_invalid_paths(argv, option, api, capsys):
    index = argv.index(option) + 1
    for path in ("", "private-\x00path"):
        _rejected([*argv[:index], path, *argv[index + 1:]], capsys)
    assert not api.method_calls


@pytest.mark.parametrize(
    "error", [ValueError, OSError, ImportError, RuntimeError, KeyboardInterrupt]
)
def test_failure_never_discloses_exception_or_prints_receipt(error, api, capsys):
    api.verify.side_effect = error("private-path " + FAMILY)
    _rejected(["verify", *REPORT[1:]], capsys)
    api.verify.assert_called_once()


@pytest.mark.parametrize("command", ["", "register", "report", "verify"])
def test_help_without_family_api(command, monkeypatch, capsys):
    monkeypatch.delattr(lurescope, "audit_family", raising=False)
    monkeypatch.setitem(sys.modules, "lurescope.audit_family", None)
    with pytest.raises(SystemExit) as exited:
        main(["audit-family", *command.split(), "--help"])
    assert exited.value.code == 0
    output = capsys.readouterr()
    assert "lurescope audit-family" in output.out and not output.err


def test_isolated_cli_workflow_without_producer(tmp_path):
    from test_audit_family_io import _digest, _encode, _site

    root = Path(__file__).resolve().parents[1]
    script = """
import sys
sys.path.insert(0, sys.argv.pop(1))
from lurescope.cli import main
assert 'lurescope.audit_family_cli' not in sys.modules
assert 'lurescope.audit_family' not in sys.modules
status = main()
assert 'lurebench' not in sys.modules
assert 'lurescope.shadow' not in sys.modules
assert 'lurescope.unrouted' not in sys.modules
sys.exit(status)
"""

    def run(*args, expected=0):
        result = subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-c", script, str(root), "audit-family", *args],
            cwd=tmp_path, capture_output=True, text=True,
        )
        assert result.returncode == expected
        for secret in (str(tmp_path), "private-", "Traceback"):
            assert secret not in result.stdout + result.stderr
        if expected:
            assert result.stderr and not result.stdout
            return
        assert not result.stderr
        return json.loads(result.stdout)

    def member(kind, index, document):
        path = tmp_path / f"private-{kind}-{index}"
        raw = _encode(document)
        path.write_bytes(raw)
        path.chmod(0o600)
        return [f"--{kind}", path, _digest(raw)]

    family, summary = tmp_path / "private-family", tmp_path / "private-summary"
    plan1, report1 = _site(1)
    plan2, report2 = _site(2)
    registered = run("register", *member("plan", 1, plan1), *member("plan", 2, plan2),
                     "--out", family)
    pin = _digest(family.read_bytes())
    assert registered == {"family_sha256": pin, "budget": BUDGET}
    pinned = ["--family", family, "--expected-family-sha256", pin]
    first, second = member("report", 1, report1), member("report", 2, report2)
    args = [*pinned, *first, *second, "--out", summary]
    receipt = run("report", *args)
    original = summary.read_bytes()
    assert receipt == {
        "summary_sha256": _digest(original), "budget": BUDGET, "sources_verified": False,
        "totals": {
            "population": 5, "sample": 3, "confirmed": 0, "unresolved": 0, "cleared": 3,
            "possible": 0, "upper_total": 2, "upper_fraction": {"numerator": 2, "denominator": 5},
        },
    }
    assert run("verify", *args) == receipt
    run("verify", *pinned, *second, *first, "--out", summary, expected=2)
    assert summary.read_bytes() == original
