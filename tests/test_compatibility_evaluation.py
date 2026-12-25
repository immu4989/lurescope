"""Finite release probes must detect regressions, not just import newer APIs."""

import importlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from lurescope import compatibility
from lurescope import compatibility_evaluation as probes

CASES = (
    ("trials", probes.trial_accounting),
    ("trial_comparison", probes.trial_comparison),
    ("trial_handoff", probes.trial_handoff),
)


def producer(name):
    try:
        module = importlib.import_module(f"lurebench.{name}")
        admission = importlib.import_module("lurebench.trial_handoff").admit_trial_handoff_request
    except (ImportError, AttributeError):
        pytest.skip("needs matching repeated-trial producer")
    if not callable(admission):
        pytest.skip("needs callable trial-handoff admission")
    return module


@pytest.mark.parametrize("name,probe", CASES)
def test_missing_symbols_reject_before_temporary_files(name, probe, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("missing capability created evidence")

    monkeypatch.setattr(probes.tempfile, "TemporaryDirectory", forbidden)
    with pytest.raises(compatibility._MissingCapability):
        probe(SimpleNamespace())


@pytest.mark.parametrize("actual,expected", [(True, 1), (1.0, 1), (None, 0)])
def test_reference_equality_does_not_coerce_wire_types(actual, expected):
    with pytest.raises(ValueError):
        probes._equal(actual, expected)


@pytest.mark.parametrize("name,probe", CASES)
@pytest.mark.parametrize("fail", [False, True])
def test_real_probes_clean_up_on_success_and_failure(name, probe, fail, monkeypatch):
    module = producer(name)
    directories = []
    original = probes.tempfile.TemporaryDirectory

    def tracked(*args, **kwargs):
        temporary = original(*args, **kwargs)
        directories.append(Path(temporary.name))
        assert directories[-1].stat().st_mode & 0o777 == 0o700
        return temporary

    monkeypatch.setattr(probes.tempfile, "TemporaryDirectory", tracked)
    if fail:

        def broken(*args, **kwargs):
            raise ValueError("synthetic failure")

        monkeypatch.setattr(probes, "_dataset", broken)
        with pytest.raises(ValueError, match="synthetic failure"):
            probe(module)
    else:
        probe(module)
    assert sum(path.name.startswith("lurescope-capability-") for path in directories) == 1
    assert all(not path.exists() for path in directories)


@pytest.mark.parametrize(
    "name,probe,function",
    [
        ("trials", probes.trial_accounting, "verify_trial_report"),
        ("trial_comparison", probes.trial_comparison, "verify_trial_comparison"),
        ("trial_handoff", probes.trial_handoff, "verify_trial_handoff_outcomes"),
    ],
)
def test_tamper_blind_verifiers_cannot_pass(name, probe, function, monkeypatch):
    module = producer(name)
    monkeypatch.setattr(module, function, lambda *args, **kwargs: {"matches_replay": True})
    with pytest.raises(ValueError, match="finite reference"):
        probe(module)


def test_pending_cannot_be_reported_as_completed(monkeypatch):
    module = producer("trials")
    original = module.write_trial_report

    def wrong(*args, **kwargs):
        report = original(*args, **kwargs)
        report["state"] = "completed"
        return report

    monkeypatch.setattr(module, "write_trial_report", wrong)
    with pytest.raises(ValueError, match="finite reference"):
        probes.trial_accounting(module)


def test_opposite_case_changes_cannot_cancel(monkeypatch):
    module = producer("trial_comparison")
    original = module.write_trial_comparison

    def wrong(*args, **kwargs):
        report = original(*args, **kwargs)
        if kwargs.get("count_changes"):
            report["count_change_summary"]["wrong"] = {
                "increased": 0,
                "decreased": 0,
                "unchanged": 2,
                "unresolved": 0,
            }
        return report

    monkeypatch.setattr(module, "write_trial_comparison", wrong)
    with pytest.raises(ValueError, match="finite reference"):
        probes.trial_comparison(module)


def test_shared_request_cannot_expose_extra_record_fields(monkeypatch):
    module = producer("trial_handoff")
    original = module.admit_trial_handoff_request

    def wrong(*args, **kwargs):
        request, template = original(*args, **kwargs)
        request["records"][0]["label"] = 1
        return request, template

    monkeypatch.setattr(module, "admit_trial_handoff_request", wrong)
    with pytest.raises(ValueError, match="extra record fields"):
        probes.trial_handoff(module)


def test_older_four_successes_cannot_hide_missing_evaluation_capabilities(monkeypatch):
    monkeypatch.setattr(
        compatibility,
        "_PROBES",
        tuple(
            (name, "math", (lambda module: None) if index < 4 else probe)
            for index, (name, _, probe) in enumerate(compatibility._PROBES)
        ),
    )
    report = compatibility.check_compatibility()
    assert report["profile"] == "lurescope-producer-capabilities-v5"
    assert not report["compatible"]
    assert [row["status"] for row in report["checks"]] == ["supported"] * 4 + ["missing"] * 10
