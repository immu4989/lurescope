"""Mutated real producers must not pass the operational-group release probes."""
import importlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from lurescope import compatibility
from lurescope import compatibility_groups as probes

CASES = (
    ("trial_slices", probes.trial_groups, "write_trial_slices", "verify_trial_slices"),
    ("trial_slice_comparison", probes.trial_group_comparison,
     "write_trial_slice_comparison", "verify_trial_slice_comparison"),
)


def producer(name):
    try:
        return importlib.import_module("lurebench." + name)
    except ImportError:
        pytest.skip("requires matching operational-group producer")


@pytest.mark.parametrize("name,probe,writer,verifier", CASES)
def test_absent_symbols_reject_before_creating_evidence(name, probe, writer, verifier, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("missing capability created evidence")
    monkeypatch.setattr(probes.tempfile, "TemporaryDirectory", forbidden)
    with pytest.raises(compatibility._MissingCapability):
        probe(SimpleNamespace())


@pytest.mark.parametrize("name,probe,writer,verifier", CASES)
@pytest.mark.parametrize("failure", [False, True])
def test_private_temporary_evidence_is_cleaned_on_success_and_failure(
    name, probe, writer, verifier, failure, monkeypatch,
):
    module = producer(name)
    directories = []
    original = probes.tempfile.TemporaryDirectory

    def tracked(*args, **kwargs):
        result = original(*args, **kwargs)
        directory = Path(result.name)
        assert directory.stat().st_mode & 0o777 == 0o700
        directories.append(directory)
        return result

    monkeypatch.setattr(probes.tempfile, "TemporaryDirectory", tracked)
    if failure:
        def broken(*args, **kwargs):
            raise ValueError("private fixture failure")
        monkeypatch.setattr(probes, "_dataset", broken)
        with pytest.raises(ValueError, match="private fixture failure"):
            probe(module)
    else:
        probe(module)
    assert sum(path.name.startswith("lurescope-capability-") for path in directories) == 1
    assert all(not path.exists() for path in directories)


@pytest.mark.parametrize("name,probe,writer,verifier", CASES)
@pytest.mark.parametrize("mutation", ["drop", "coverage", "empty", "binding", "private", "state"])
def test_malformed_or_misleading_reports_fail(name, probe, writer, verifier, mutation, monkeypatch):
    module = producer(name)
    original = getattr(module, writer)

    def changed(*args, **kwargs):
        report = original(*args, **kwargs)
        if mutation == "drop":
            report["groups"].pop()
        elif mutation == "coverage":
            report["coverage"]["all_records_in_declared_values"] = True
        elif mutation == "empty":
            group = report["groups"][1]
            summary = group if name == "trial_slices" else group["candidate"]
            summary["attempts"]["answered_only_accuracy"]["value"] = 1.0
        elif mutation == "binding":
            report["sources"]["dataset_sha256"] = "0" * 64
        elif mutation == "private":
            report["id"] = "private-0"
        else:
            report["state"] = "completed"
        return report

    monkeypatch.setattr(module, writer, changed)
    with pytest.raises(ValueError):
        probe(module)


@pytest.mark.parametrize("name,probe,writer,verifier", CASES)
@pytest.mark.parametrize("mutation", ["always_true", "touch_source", "ignore_source"])
def test_replay_must_be_read_only_and_bind_all_source_bytes(
    name, probe, writer, verifier, mutation, monkeypatch,
):
    module = producer(name)
    original = getattr(module, verifier)
    saved = None

    def changed(*args, **kwargs):
        nonlocal saved
        result = (original(*args, **kwargs) if mutation != "always_true"
                  else {"matches_replay": True})
        if mutation == "touch_source":
            args[0].write_bytes(args[0].read_bytes())
        if mutation == "ignore_source":
            if saved is None:
                saved = args[-1].read_bytes()
            result["matches_replay"] = args[-1].read_bytes() == saved
        return result

    monkeypatch.setattr(module, verifier, changed)
    with pytest.raises(ValueError):
        probe(module)


@pytest.mark.parametrize("mutation", ["cancel", "class", "pending", "recovery"])
def test_group_change_reference_preserves_harms_uncertainty_and_nonresponses(mutation, monkeypatch):
    module = producer("trial_slice_comparison")
    original = module.write_trial_slice_comparison

    def changed(*args, **kwargs):
        report = original(*args, **kwargs)
        group = report["groups"][0]
        if mutation == "cancel":
            group["count_change_summary"]["wrong"].update(increased=0, decreased=0, unchanged=2)
        elif mutation == "class":
            group["count_changes_by_expected_class"]["negative"]["directions"]["wrong"].update(
                increased=0, decreased=1)
        elif mutation == "pending":
            report["groups"][2]["count_change_summary"]["wrong"].update(unresolved=0, unchanged=1)
        else:
            report["groups"][4]["count_change_summary"]["correct"].update(increased=1, unchanged=0)
        return report

    monkeypatch.setattr(module, "write_trial_slice_comparison", changed)
    with pytest.raises(ValueError, match="finite reference"):
        probes.trial_group_comparison(module)


def test_injected_language_defaults_do_not_pass(monkeypatch):
    module = producer("trial_slices")
    original = module.evaluate_trial_slices

    def changed(*args, **kwargs):
        report = original(*args, **kwargs)
        if report["field"] == "language":
            report["coverage"].update(declared=5, missing=0)
        return report

    monkeypatch.setattr(module, "evaluate_trial_slices", changed)
    with pytest.raises(ValueError, match="finite reference"):
        probes.trial_groups(module)


def test_seven_older_successes_cannot_hide_missing_group_support(monkeypatch):
    monkeypatch.setattr(compatibility, "_PROBES", tuple(
        (name, "math", (lambda module: None) if index < 7 else probe)
        for index, (name, _, probe) in enumerate(compatibility._PROBES)
    ))
    report = compatibility.check_compatibility()
    assert report["profile"] == "lurescope-producer-capabilities-v3"
    assert not report["compatible"]
    assert [row["status"] for row in report["checks"]] == ["supported"] * 7 + ["missing"] * 2


@pytest.mark.parametrize("mismatch", ["partition", "threshold"])
def test_individually_valid_but_mismatched_studies_must_reject(mismatch, monkeypatch):
    module = producer("trial_slice_comparison")
    original = module.compare_trial_slices

    def permissive(*args):
        if mismatch == "partition":
            changed = json.loads(args[3].read_bytes())["values"] != json.loads(
                args[6].read_bytes())["values"]
        else:
            changed = json.loads(args[1].read_bytes())["threshold"] != json.loads(
                args[4].read_bytes())["threshold"]
        if changed:
            return {}  # An unsafe comparator silently accepting the different study.
        return original(*args)

    monkeypatch.setattr(module, "compare_trial_slices", permissive)
    with pytest.raises(ValueError, match="invalid evaluation evidence was accepted"):
        probes.trial_group_comparison(module)
