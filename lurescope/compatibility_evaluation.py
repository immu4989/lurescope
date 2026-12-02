"""Finite synthetic producer probes for the private repeated-trial workflow.

All evidence is created in private temporary directories and removed afterwards.
These are behavior checks, not model execution, dependency authentication or a
complete conformance suite. Fixed scores below are not detector measurements.
"""

from __future__ import annotations

import copy
import hashlib
import importlib
import json
import os
import tempfile
from pathlib import Path


def _need(module, *names):
    # Lazy import avoids a cycle when a probe is tested directly.
    from .compatibility import _require

    _require(module, *names)


def _raw(value):
    return (
        json.dumps(
            value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        )
        + "\n"
    ).encode("utf-8")


def _equal(actual, expected):
    # Wire-type equality: true/1 and 1.0/1 are not interchangeable evidence.
    if _raw(actual) != _raw(expected):
        raise ValueError("evaluation capability result differs from its finite reference")


def _rejects(function, *args):
    try:
        function(*args)
    except ValueError:
        return
    raise ValueError("invalid evaluation evidence was accepted")


def _write(path, raw):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(raw)


def _dataset(root):
    dataset = root / "private.jsonl"
    records = [
        {
            "id": f"private-case-{label}",
            "text": "Synthetic shared text; not an actual message.",
            "label": label,
            "source": "ai" if label else "human",
            "typology": "phishing" if label else "benign",
            "meta": {"owner": "private-owner"},
        }
        for label in (0, 1)
    ]
    _write(dataset, b"".join(_raw(row) for row in records))
    return dataset


def _trials():
    module = importlib.import_module("lurebench.trials")
    _need(module, "prepare_trials", "evaluate_trials", "write_trial_report", "verify_trial_report")
    return module


def _study(module, dataset, directory, trials):
    module.prepare_trials(
        dataset,
        directory,
        task="fraud",
        name="compatibility-synthetic",
        context="fixed-fixtures-no-model",
        trials=trials,
        threshold=0.5,
    )
    return directory / "plan.json", directory / "outcomes.json"


def _fill(path, pattern):
    value = json.loads(path.read_bytes())
    for row, item in zip(value["outcomes"], pattern, strict=True):
        scored = type(item) is float
        row.update(
            status="scored" if scored else item,
            score=item if scored else None,
            error_code="timeout" if item == "error" else None,
        )
    path.write_bytes(_raw(value))


def trial_accounting(module):
    _need(module, "prepare_trials", "evaluate_trials", "write_trial_report", "verify_trial_report")
    with tempfile.TemporaryDirectory(prefix="lurescope-capability-trials-") as temporary:
        root = Path(temporary)
        dataset = _dataset(root)
        plan, outcomes = _study(module, dataset, root / "study", 3)
        _fill(outcomes, (0.1, "error", "pending", 0.9, "abstained", 0.1))
        target = root / "report.json"
        result = module.write_trial_report(dataset, plan, outcomes, target)
        _equal(result["schema"], "lurebench-trial-report-v1")
        _equal(result["state"], "incomplete")
        _equal(
            result["study"],
            {
                "records": 2,
                "unique_texts": 1,
                "trials_per_record": 3,
                "positive_records": 1,
                "negative_records": 1,
            },
        )
        _equal(
            result["attempts"]["outcomes"], {"scored": 3, "error": 1, "abstained": 1, "pending": 1}
        )
        _equal(result["attempts"]["confusion"], {"tp": 1, "fp": 0, "tn": 1, "fn": 1})
        _equal(
            result["attempts"]["answered_only_accuracy"],
            {"numerator": 2, "denominator": 3, "value": 2 / 3},
        )
        _equal(
            result["case_reliability"]["decision_flip"],
            {"lower_count": 1, "upper_count": 2, "denominator": 2, "lower": 0.5, "upper": 1.0},
        )
        before = target.read_bytes(), target.stat().st_mtime_ns
        _equal(module.verify_trial_report(dataset, plan, outcomes, target)["matches_replay"], True)
        if before != (target.read_bytes(), target.stat().st_mtime_ns):
            raise ValueError("trial replay modified retained evidence")
        target.write_bytes(target.read_bytes() + b" ")
        _equal(module.verify_trial_report(dataset, plan, outcomes, target)["matches_replay"], False)
        saved = json.loads(outcomes.read_bytes())
        invalid = copy.deepcopy(saved)
        invalid["outcomes"][1] = copy.deepcopy(invalid["outcomes"][0])
        outcomes.write_bytes(_raw(invalid))
        _rejects(module.evaluate_trials, dataset, plan, outcomes)
        invalid = copy.deepcopy(saved)
        invalid["outcomes"].pop()
        outcomes.write_bytes(_raw(invalid))
        _rejects(module.evaluate_trials, dataset, plan, outcomes)
        outcomes.write_bytes(_raw(saved))
        _fill(outcomes, ("error",) * 6)
        failed = module.evaluate_trials(dataset, plan, outcomes)
        _equal(failed["state"], "completed_with_errors")
        _equal(
            failed["attempts"]["answered_only_accuracy"],
            {"numerator": 0, "denominator": 0, "value": None},
        )


def trial_comparison(module):
    _need(module, "compare_trials", "write_trial_comparison", "verify_trial_comparison")
    trials = _trials()
    with tempfile.TemporaryDirectory(prefix="lurescope-capability-comparison-") as temporary:
        root = Path(temporary)
        dataset = _dataset(root)
        baseline = _study(trials, dataset, root / "baseline", 4)
        candidate = _study(trials, dataset, root / "candidate", 4)
        _fill(baseline[1], (0.1, 0.1, 0.1, 0.9) * 2)
        _fill(candidate[1], (0.1, 0.9, 0.9, 0.9) * 2)
        sources = (dataset, *baseline, *candidate)
        v1 = root / "v1.json"
        result = module.write_trial_comparison(*sources, v1)
        _equal(result["schema"], "lurebench-trial-comparison-v1")
        if "count_change_summary" in result:
            raise ValueError("default trial comparison wire version changed")
        _equal(module.verify_trial_comparison(*sources, v1)["matches_replay"], True)
        v2 = root / "v2.json"
        result = module.write_trial_comparison(*sources, v2, count_changes=True)
        _equal(result["schema"], "lurebench-trial-comparison-v2")
        _equal(result["baseline"]["attempts"]["answered_only_accuracy"]["value"], 0.5)
        _equal(result["candidate"]["attempts"]["answered_only_accuracy"]["value"], 0.5)
        if any(result["case_changes"].values()):
            raise ValueError("binary patterns changed in an equal-pattern reference")
        _equal(
            result["count_change_summary"]["wrong"],
            {"increased": 1, "decreased": 1, "unchanged": 0, "unresolved": 0},
        )
        _equal(
            result["cases"][0]["count_changes"]["wrong"],
            {"lower": 2, "upper": 2, "direction": "increased"},
        )
        _equal(
            result["cases"][1]["count_changes"]["wrong"],
            {"lower": -2, "upper": -2, "direction": "decreased"},
        )
        _equal(module.verify_trial_comparison(*sources, v2)["matches_replay"], True)
        changed = json.loads(v2.read_bytes())
        changed["cases"][0]["count_changes"]["wrong"]["lower"] = 0
        v2.write_bytes(_raw(changed))
        _equal(module.verify_trial_comparison(*sources, v2)["matches_replay"], False)
        _fill(candidate[1], (0.1, 0.9, 0.9, "pending", 0.1, 0.9, 0.9, 0.9))
        pending = module.compare_trials(*sources, count_changes=True)
        _equal(pending["state"], "incomplete")
        _equal(
            pending["cases"][0]["count_changes"]["wrong"],
            {"lower": 1, "upper": 2, "direction": "increased"},
        )


def trial_handoff(module):
    _need(
        module,
        "prepare_trial_handoff",
        "verify_trial_handoff",
        "admit_trial_handoff_request",
        "convert_trial_handoff",
        "verify_trial_handoff_outcomes",
    )
    trials = _trials()
    with tempfile.TemporaryDirectory(prefix="lurescope-capability-handoff-") as temporary:
        root = Path(temporary)
        dataset = _dataset(root)
        plan, _ = _study(trials, dataset, root / "study", 3)
        handoff = root / "handoff"
        module.prepare_trial_handoff(dataset, plan, handoff)
        _equal(module.verify_trial_handoff(dataset, plan, handoff)["matches_replay"], True)
        request_raw = (handoff / "share/request.json").read_bytes()
        template_raw = (handoff / "share/response-template.json").read_bytes()
        request, template = module.admit_trial_handoff_request(request_raw, template_raw)
        if set(request) != {
            "schema",
            "task",
            "positive_class",
            "score_semantics",
            "detector",
            "trials",
            "records",
        }:
            raise ValueError("shared request has unexpected fields")
        if any(set(row) != {"id", "text"} for row in request["records"]):
            raise ValueError("shared request exposes extra record fields")
        if any(
            token in request_raw + template_raw
            for token in (b"private-case", b"private-owner", b"dataset_sha256")
        ):
            raise ValueError("shared export leaked private fixture fields")
        changed = copy.deepcopy(request)
        changed["records"][0]["label"] = 1
        invalid_request = _raw(changed)
        rebound = copy.deepcopy(template)
        rebound["request_sha256"] = hashlib.sha256(invalid_request).hexdigest()
        _rejects(module.admit_trial_handoff_request, invalid_request, _raw(rebound))
        invalid = copy.deepcopy(template)
        invalid["outcomes"][1] = copy.deepcopy(invalid["outcomes"][0])
        _rejects(module.admit_trial_handoff_request, request_raw, _raw(invalid))
        response = root / "response.json"
        _write(response, template_raw)
        _fill(response, (0.1, "error", "pending", 0.9, "abstained", 0.1))
        value = json.loads(response.read_bytes())
        value["outcomes"].reverse()
        response.write_bytes(_raw(value))
        converted = root / "converted"
        report = module.convert_trial_handoff(dataset, plan, handoff, response, converted)
        _equal(report["schema"], "lurebench-trial-handoff-conversion-v1")
        _equal(report["state"], "incomplete")
        _equal(report["counts"], {"scored": 3, "error": 1, "pending": 1, "abstained": 1})
        rows = json.loads((converted / "outcomes.json").read_bytes())["outcomes"]
        _equal(
            [[row["id"], row["trial"]] for row in rows],
            [[f"private-case-{label}", trial] for label in (0, 1) for trial in (1, 2, 3)],
        )
        assessed = trials.evaluate_trials(dataset, plan, converted / "outcomes.json")
        _equal(assessed["attempts"]["outcomes"], report["counts"])
        _equal(
            module.verify_trial_handoff_outcomes(dataset, plan, handoff, response, converted)[
                "matches_replay"
            ],
            True,
        )
        target = converted / "conversion.json"
        before = target.read_bytes(), target.stat().st_mtime_ns
        module.verify_trial_handoff_outcomes(dataset, plan, handoff, response, converted)
        if before != (target.read_bytes(), target.stat().st_mtime_ns):
            raise ValueError("handoff replay modified retained evidence")
        target.write_bytes(target.read_bytes() + b" ")
        _equal(
            module.verify_trial_handoff_outcomes(dataset, plan, handoff, response, converted)[
                "matches_replay"
            ],
            False,
        )
        dataset.write_bytes(dataset.read_bytes() + b"\n")
        _rejects(module.verify_trial_handoff, dataset, plan, handoff)
