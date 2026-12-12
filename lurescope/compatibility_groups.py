"""Finite operational-group compatibility checks using private synthetic evidence.

The reference counts are hand-derived, not copied from producer statistics.
No models, providers, real messages or inferred demographic attributes are used.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import tempfile
from pathlib import Path

from .compatibility_evaluation import _equal, _fill, _need, _raw, _rejects, _study, _trials, _write


def _dataset(root):
    records = []
    for index, group in enumerate(("A", "A", None, {"private": "invalid"}, "private-unlisted")):
        label = index % 2
        row = {"id": f"private-{index}", "text": "Synthetic shared private fixture.",
               "label": label, "source": "ai" if label else "human",
               "typology": "phishing" if label else "benign", "meta": {"group": group}}
        if index != 2:
            row["language"] = "en"
        records.append(row)
    target = root / "dataset.jsonl"
    _write(target, b"".join(_raw(row) for row in records))
    return target


def _slices(module, dataset, plan, target, *, field="meta.group", values=None):
    module.prepare_trial_slices(dataset, plan, target, field=field,
                                values=["A", "empty"] if values is None else values)
    return target


def _coverage(report):
    _equal(report["coverage"], {"declared": 2, "missing": 1, "invalid": 1, "unlisted": 1,
                                "all_records_in_declared_values": False,
                                "empty_declared_values": 1})
    _equal([[g["kind"], g["value"], g["study"]["records"]] for g in report["groups"]],
           [["declared", "A", 2], ["declared", "empty", 0], ["missing", None, 1],
            ["invalid", None, 1], ["unlisted", None, 1]])
    _equal(report["state"], "incomplete")
    _equal(report["groups"][1]["state"], "no_records")
    for token in (b"private-", b"Synthetic shared private", b'"id"'):
        if token in _raw(report):
            raise ValueError("group summary exposes private fixture fields")


def _bindings(report, names, sources):
    _equal(report["sources"], {
        name + "_sha256": hashlib.sha256(path.read_bytes()).hexdigest()
        for name, path in zip(names, sources, strict=True)
    })


def _replay(verify, sources, target):
    before = {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in (*sources, target)}
    _equal(verify(*sources, target)["matches_replay"], True)
    if before != {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in before}:
        raise ValueError("group replay modified its inputs")
    target.write_bytes(before[target][0] + b" ")
    _equal(verify(*sources, target)["matches_replay"], False)
    target.write_bytes(before[target][0])
    for path in sources:
        original = path.read_bytes()
        path.write_bytes(original + b"\n")
        try:
            try:
                result = verify(*sources, target)
            except ValueError:
                pass  # A changed bound dataset/plan may be rejected before replay.
            else:
                _equal(result["matches_replay"], False)
        finally:
            path.write_bytes(original)


def trial_groups(module):
    _need(module, "prepare_trial_slices", "evaluate_trial_slices", "write_trial_slices",
          "verify_trial_slices")
    trials = _trials()
    with tempfile.TemporaryDirectory(prefix="lurescope-capability-groups-") as temporary:
        root = Path(temporary)
        dataset = _dataset(root)
        plan, outcomes = _study(trials, dataset, root / "study", 2)
        _fill(outcomes, (0.1, 0.1, 0.1, 0.1, "error", "pending", 0.9, "abstained", 0.9, 0.9))
        slices = _slices(module, dataset, plan, root / "slices.json")
        sources = dataset, plan, slices, outcomes
        target = root / "report.json"
        report = module.write_trial_slices(*sources, target)
        _equal(report["schema"], "lurebench-trial-slice-report-v1")
        _coverage(report)
        _bindings(report, ("dataset", "plan", "slice_plan", "outcomes"), sources)
        _equal(report["overall"]["study"]["unique_texts"], 1)
        _equal(report["overall"]["attempts"]["outcomes"],
               {"scored": 7, "error": 1, "abstained": 1, "pending": 1})
        _equal(report["overall"]["attempts"]["confusion"], {"tp": 1, "tn": 2, "fp": 2, "fn": 2})
        _equal(report["overall"]["attempts"]["answered_only_accuracy"],
               {"numerator": 3, "denominator": 7, "value": 3 / 7})
        empty, missing = report["groups"][1:3]
        _equal(empty["attempts"]["answered_only_accuracy"],
               {"numerator": 0, "denominator": 0, "value": None})
        _equal(empty["case_reliability"]["any_wrong_response"]["lower"], None)
        _equal(missing["attempts"]["outcomes"],
               {"scored": 0, "error": 1, "abstained": 0, "pending": 1})
        _equal(missing["case_reliability"]["any_wrong_response"],
               {"lower_count": 0, "upper_count": 1, "denominator": 1, "lower": 0.0, "upper": 1.0})
        _replay(module.verify_trial_slices, sources, target)
        language = _slices(module, dataset, plan, root / "language.json",
                           field="language", values=["en"])
        raw_fields = module.evaluate_trial_slices(dataset, plan, language, outcomes)
        _equal(raw_fields["coverage"]["declared"], 4)
        _equal(raw_fields["coverage"]["missing"], 1)


def trial_group_comparison(module):
    _need(module, "compare_trial_slices", "write_trial_slice_comparison",
          "verify_trial_slice_comparison")
    slices = importlib.import_module("lurebench.trial_slices")
    _need(slices, "prepare_trial_slices")
    trials = _trials()
    with tempfile.TemporaryDirectory(prefix="lurescope-capability-group-change-") as temporary:
        root = Path(temporary)
        dataset = _dataset(root)
        sources = [dataset]
        patterns = ((0.1, 0.1, 0.1, 0.1, "error", "pending", 0.9, "abstained", 0.9, 0.9),
                    (0.9, 0.9, 0.9, 0.9, "error", "pending", 0.9, "abstained", "error", "error"))
        for name, pattern in zip(("baseline", "candidate"), patterns, strict=True):
            plan, outcomes = _study(trials, dataset, root / name, 2)
            _fill(outcomes, pattern)
            declaration = _slices(slices, dataset, plan, root / (name + "-slices.json"))
            sources.extend((plan, outcomes, declaration))
        target = root / "comparison.json"
        report = module.write_trial_slice_comparison(*sources, target)
        _equal(report["schema"], "lurebench-trial-slice-comparison-v1")
        _coverage(report)
        _bindings(report, ("dataset", "baseline_plan", "baseline_outcomes", "baseline_slices",
                           "candidate_plan", "candidate_outcomes", "candidate_slices"), sources)
        group, empty, missing, _, unlisted = report["groups"]
        for side in ("baseline", "candidate"):
            _equal(group[side]["attempts"]["answered_only_accuracy"]["value"], 0.5)
            _equal(empty[side]["attempts"]["answered_only_accuracy"]["value"], None)
        _equal(group["case_changes"]["new_any_wrong_response"], 1)
        _equal(group["case_changes"]["removed_any_wrong_response"], 1)
        _equal(group["count_change_summary"]["wrong"],
               {"increased": 1, "decreased": 1, "unchanged": 0, "unresolved": 0})
        _equal(group["count_changes_by_expected_class"]["negative"]["directions"]["wrong"],
               {"increased": 1, "decreased": 0, "unchanged": 0, "unresolved": 0})
        _equal(group["count_changes_by_expected_class"]["positive"]["directions"]["wrong"],
               {"increased": 0, "decreased": 1, "unchanged": 0, "unresolved": 0})
        _equal(missing["count_change_summary"]["wrong"],
               {"increased": 0, "decreased": 0, "unchanged": 0, "unresolved": 1})
        _equal(unlisted["case_changes"]["removed_any_wrong_response"], 1)
        _equal(unlisted["candidate"]["attempts"]["answered_only_accuracy"],
               {"numerator": 0, "denominator": 0, "value": None})
        _equal(unlisted["count_change_summary"]["correct"],
               {"increased": 0, "decreased": 0, "unchanged": 1, "unresolved": 0})
        _replay(module.verify_trial_slice_comparison, sources, target)
        declaration = json.loads(sources[6].read_bytes())
        declaration["values"].reverse()
        sources[6].write_bytes(_raw(declaration))
        _rejects(module.compare_trial_slices, *sources)
        declaration["values"].reverse()
        # Each candidate input is valid and rebound; a different operating
        # threshold must still not be treated as a like-for-like comparison.
        plan = json.loads(sources[4].read_bytes())
        plan["threshold"] = 0.7
        sources[4].write_bytes(_raw(plan))
        digest = hashlib.sha256(sources[4].read_bytes()).hexdigest()
        declaration["trial_plan_sha256"] = digest
        sources[6].write_bytes(_raw(declaration))
        outcomes = json.loads(sources[5].read_bytes())
        outcomes["plan_sha256"] = digest
        sources[5].write_bytes(_raw(outcomes))
        _rejects(module.compare_trial_slices, *sources)
