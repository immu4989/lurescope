"""The opt-in pilot report is independent of both v5 and the installed producer."""

import json
import logging
import re
import sys
from io import StringIO
from types import SimpleNamespace

import pytest

from lurescope import compatibility, compatibility_pilot
from lurescope.cli import main

REPLICATION = "lurebench.pilot_replication"
COMPARISON = "lurebench.pilot_comparison"
NAMES = ("pilot-replication", "pilot-addendum", "pilot-comparison")
PRIVATE = "/private/example ENV=hidden " + "ab" * 16


def test_preconfigured_logging_cannot_publish_probe_output(monkeypatch, capsys):
    stream = StringIO()
    root = logging.getLogger()
    handler = logging.StreamHandler(stream)
    original = logging.getLogRecordFactory()
    before = list(root.handlers)

    def noisy(*args):
        logging.warning(PRIVATE)
        return {}

    monkeypatch.setitem(sys.modules, REPLICATION, None)
    monkeypatch.setitem(sys.modules, COMPARISON, SimpleNamespace(comparison_report=noisy))
    root.addHandler(handler)
    try:
        _check(compatibility.check_pilot_compatibility(), ("missing", "missing", "failed"))
    finally:
        root.removeHandler(handler)
    assert not stream.getvalue() and capsys.readouterr() == ("", "")
    assert logging.getLogRecordFactory() is original and root.handlers == before


def test_missing_local_helpers_do_not_expose_import_traceback(monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "lurescope.compatibility_pilot", None)
    assert main(["check-compatibility", "--pilot"]) == 1
    out, err = capsys.readouterr()
    assert not err
    _check(json.loads(out), ("failed",) * 3)


def _check(report, statuses):
    assert set(report) == {"profile", "compatible", "checks", "scope", "filesystem", "limitations"}
    assert report["profile"] == "lurescope-pilot-capabilities-v1"
    assert report["checks"] == [
        {"capability": name, "status": status}
        for name, status in zip(NAMES, statuses, strict=True)
    ]
    assert report["compatible"] is all(status == "supported" for status in statuses)
    assert "memory" in report["scope"] and "import" in report["filesystem"]
    assert report["limitations"]
    raw = json.dumps(report)
    assert not re.search(r"/private|ENV=hidden|[a-f0-9]{32}|study_id|plan_sha256|RuntimeError", raw)


def _broken(*args, **kwargs):
    print(PRIVATE)
    print(PRIVATE, file=sys.stderr)
    raise RuntimeError(PRIVATE)


@pytest.mark.parametrize("replication,comparison,statuses", [
    (None, None, ("missing", "missing", "missing")),
    (SimpleNamespace(replication_accounting=pytest.fail), None, ("missing", "missing", "missing")),
    (SimpleNamespace(replication_report=pytest.fail, replication_accounting=None,
                     addendum_report=_broken),
     SimpleNamespace(), ("missing", "failed", "missing")),
    (SimpleNamespace(replication_report=lambda *a: {}, replication_accounting=_broken),
     SimpleNamespace(comparison_report=_broken), ("failed", "missing", "failed")),
])
def test_partial_and_unsafe_producers(monkeypatch, capsys, replication, comparison, statuses):
    monkeypatch.setitem(sys.modules, REPLICATION, replication)
    monkeypatch.setitem(sys.modules, COMPARISON, comparison)
    _check(compatibility.check_pilot_compatibility(), statuses)
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("index,error", [
    (None, None), (0, ImportError), (1, RuntimeError), (2, ModuleNotFoundError),
])
def test_cli_imports_independently_and_requires_all_three(monkeypatch, capsys, index, error):
    imports = []

    def load(name):
        imports.append(name)
        if len(imports) - 1 == index:
            raise error(PRIVATE)
        return SimpleNamespace(replication_report=pytest.fail, replication_accounting=pytest.fail,
                               addendum_report=pytest.fail, comparison_report=pytest.fail)

    # Simulate passing behavioral probes even on the older, locked producer.
    for probe in ("replication", "addendum", "comparison"):
        monkeypatch.setattr(compatibility_pilot, probe, lambda module: None)
    monkeypatch.setattr(compatibility, "importlib", SimpleNamespace(import_module=load))
    monkeypatch.setattr(compatibility, "check_compatibility", pytest.fail)
    assert main(["check-compatibility", "--pilot"]) == (0 if index is None else 1)
    assert imports == [REPLICATION, REPLICATION, COMPARISON]
    out, err = capsys.readouterr()
    assert not err
    statuses = ["supported"] * 3
    if index is not None:
        statuses[index] = "missing" if issubclass(error, ImportError) else "failed"
    _check(json.loads(out), statuses)


@pytest.mark.parametrize("args", [
    ["--pilo"], ["--pilot", "--pilot"], ["--pilot=yes"], ["--pilot", PRIVATE],
])
def test_bad_arguments_are_redacted_before_probing(monkeypatch, capsys, args):
    monkeypatch.setattr(compatibility, "check_compatibility", pytest.fail)
    monkeypatch.setattr(compatibility, "check_pilot_compatibility", pytest.fail)
    with pytest.raises(SystemExit) as exc:
        main(["check-compatibility", *args])
    assert exc.value.code == 2
    out, err = capsys.readouterr()
    assert not out and err and not re.search(r"/private|ENV=hidden|[a-f0-9]{32}", err)


def test_help_advertises_opt_in_but_default_is_still_v5(monkeypatch, capsys):
    monkeypatch.setattr(compatibility, "check_pilot_compatibility", pytest.fail)
    with pytest.raises(SystemExit) as exc:
        main(["check-compatibility", "--help"])
    assert exc.value.code == 0
    assert "--pilot" in capsys.readouterr().out

    def missing(name):
        raise ModuleNotFoundError(name)

    monkeypatch.setattr(compatibility, "importlib", SimpleNamespace(import_module=missing))
    assert compatibility.main([]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["profile"] == "lurescope-producer-capabilities-v5"
    assert len(report["checks"]) == 14
    assert not set(NAMES).intersection(check["capability"] for check in report["checks"])
