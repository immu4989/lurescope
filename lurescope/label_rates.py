"""Independently inspect conditional finite reference-class rate differences.

The nested reference report is admitted by the existing independent consumer.
Every rate is then recomputed here, without producer imports or source replay.
Extrema condition on a nonempty class and are separate marginal possibilities,
not simultaneous claims about reference assignments or pending completions.
"""

from __future__ import annotations

import json

from .label_sensitivity import MAX_REPORT_BYTES as MAX_REPORT_BYTES
from .label_sensitivity import (
    _decode,
    _fields,
    _require_equal,
    validate_label_sensitivity_report,
)

REPORT_SCHEMA = "lurebench-label-rates-v1"
ANALYSIS_SCHEMA = "lurebench-label-rates-analysis-v1"
INSPECTION_SCHEMA = "lurescope-label-rates-inspection-v1"
DENOMINATOR_POLICY = "all_scheduled_slots_in_nonempty_reference_class"

_METRICS = (
    ("false_positive_response", 0, "positive"),
    ("false_negative_response", 1, "negative"),
    ("benign_no_decision", 0, "no_decision"),
    ("fraud_no_decision", 1, "no_decision"),
)
_LIMITATIONS = [
    "finite_reference_rate_sensitivity_not_confidence_or_population_inference",
    "same_reference_class_and_denominator_for_both_systems",
    "all_scheduled_slots_not_answered_only_confusion_matrix_rates",
    "undefined_reference_classes_are_not_zero_rates",
    "metric_reference_and_completion_extrema_are_marginal_not_joint",
    "reviewer_agreement_and_supplied_outcomes_are_not_authenticated_truth",
    "no_relabeling_threshold_selection_new_inference_or_deployment_decision",
    "raw_reference_report_remains_private_not_anonymized",
]


def _extreme(
    required_sum: int,
    required_records: int,
    optional: list[int],
    trials: int,
    *,
    lower: bool,
) -> dict | None:
    """Optimize one endpoint with exact prefix ratios in O(n log n).

    At fixed optional cardinality, the sorted prefix optimizes the numerator
    while its positive denominator is fixed. Visiting every cardinality thus
    finds the global extremum. Denominators increase with cardinality; only
    strictly better cross products replace the best endpoint, so ratio ties
    keep the smallest denominator. Fractions are deliberately not reduced.
    """
    numerator = required_sum
    denominator = trials * required_records
    best = (
        {"numerator": numerator, "denominator": denominator}
        if denominator
        else None
    )
    for contribution in sorted(optional, reverse=not lower):
        numerator += contribution
        denominator += trials
        if best is not None:
            comparison = numerator * best["denominator"] - best["numerator"] * denominator
            if (lower and comparison >= 0) or (not lower and comparison <= 0):
                continue
        best = {"numerator": numerator, "denominator": denominator}
    return best


def _interval(lower: dict | None, upper: dict | None) -> dict:
    if lower is None:
        direction = "undefined"
    elif lower["numerator"] > 0:
        direction = "increased"
    elif upper["numerator"] < 0:
        direction = "decreased"
    elif lower["numerator"] == upper["numerator"] == 0:
        direction = "unchanged"
    else:
        direction = "unresolved"
    return {"lower": lower, "upper": upper, "direction": direction}


def _metric(cases: list[dict], trials: int, reference: int, outcome: str) -> dict:
    required = excluded = original_records = original_sum = 0
    # Components are recorded, completion-lower, completion-upper.
    required_sums = [0, 0, 0]
    optional = [[], [], []]
    for case in cases:
        baseline, candidate = case["baseline"], case["candidate"]
        if outcome == "no_decision":
            difference = sum(
                candidate[name] - baseline[name]
                for name in ("abstained", "error", "pending")
            )
            # Pending is already counted as no-decision. Candidate pending
            # can leave that count to minimize the difference; baseline
            # pending can leave it to maximize the difference.
            contributions = (
                difference,
                difference - candidate["pending"],
                difference + baseline["pending"],
            )
        else:
            difference = candidate[outcome] - baseline[outcome]
            contributions = (
                difference,
                difference - baseline["pending"],
                difference + candidate["pending"],
            )
        # Stored labels need not be among the allowed references. Original
        # may therefore be undefined or fall outside the allowed bounds.
        if case["original_label"] == reference:
            original_records += 1
            original_sum += difference
        if case["allowed_labels"] == [reference]:
            required += 1
            for index, contribution in enumerate(contributions):
                required_sums[index] += contribution
        elif case["allowed_labels"] == [0, 1]:
            for index, contribution in enumerate(contributions):
                optional[index].append(contribution)
        else:
            excluded += 1

    optional_records = len(optional[0])
    presence = (
        "always_present"
        if required
        else "sometimes_absent"
        if optional_records
        else "always_absent"
    )
    result = {
        "reference_label": reference,
        "outcome": outcome,
        "class_records": {
            "required": required, "optional": optional_records, "excluded": excluded,
        },
        "class_presence": presence,
        "original": (
            {"numerator": original_sum, "denominator": trials * original_records}
            if original_records
            else None
        ),
    }
    for mode, lower_index, upper_index in (("observed", 0, 0), ("completion", 1, 2)):
        result[mode] = _interval(
            _extreme(
                required_sums[lower_index], required, optional[lower_index], trials, lower=True,
            ),
            _extreme(
                required_sums[upper_index], required, optional[upper_index], trials, lower=False,
            ),
        )
    return result


def validate_label_rates_report(raw: bytes) -> dict:
    """Validate an at-most-8-MiB report and exactly recompute its rate analysis.

    Raise ``ValueError`` for malformed, unsupported, oversized, or contradictory
    input, including incorrect unreduced endpoints and non-minimal tie choices.
    Validation performs no I/O, model execution, or input mutation. Success is
    only ``reported_unverified``; source and reviewer authenticity are unproved.
    """
    report = _fields(_decode(raw), ("schema", "reference_report", "analysis", "limitations"))
    _require_equal(report["schema"], REPORT_SCHEMA)
    _require_equal(report["limitations"], _LIMITATIONS)
    try:
        # Keep Unicode compact, so reserialization does not inflate an admitted
        # UTF-8 report beyond the existing nested consumer's byte boundary.
        nested_raw = json.dumps(
            report["reference_report"], ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("label rates reference report contains invalid Unicode") from None
    nested_inspection = validate_label_sensitivity_report(nested_raw)
    admitted = report["reference_report"]["analysis"]
    trials = admitted["trials_per_record"]
    analysis = {
        "schema": ANALYSIS_SCHEMA,
        "records": admitted["records"],
        "trials_per_record": trials,
        "total_observations_per_system": admitted["total_observations_per_system"],
        "denominator_policy": DENOMINATOR_POLICY,
        "metrics": {
            name: _metric(admitted["cases"], trials, reference, outcome)
            for name, reference, outcome in _METRICS
        },
    }
    _require_equal(report["analysis"], analysis)
    return {
        "schema": INSPECTION_SCHEMA,
        "status": "reported_unverified",
        "source_verified": False,
        "records": admitted["records"],
        "analysis": analysis,
        "review_coverage": nested_inspection["review_coverage"],
    }
