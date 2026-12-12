"""Independently inspect a finite reference-label sensitivity report.

Only the supplied JSON and its internal arithmetic are checked. Neither hashes
nor review counts establish source membership, authentic reviews, or execution.
No producer calculation, model execution, filesystem, or network access is used.
"""

from __future__ import annotations

import json
import re
import unicodedata

from .json_limits import check_json_structure

MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_CASES = 10_000
MAX_TRIALS = 100
MAX_OBSERVATIONS = 50_000
REPORT_SCHEMA = "lurebench-label-sensitivity-v1"
ANALYSIS_SCHEMA = "lurebench-label-sensitivity-analysis-v1"
INSPECTION_SCHEMA = "lurescope-label-sensitivity-inspection-v1"

_COUNTS = ("positive", "negative", "abstained", "error", "pending")
_SYSTEMS = ("baseline", "candidate")
_METRICS = ("correct", "wrong")
_INTERVALS = ("observed", "completion")
_STATES = ("benign", "fraud", "uncertain", "unreviewed")
_CATEGORIES = ("agreed_benign", "agreed_fraud", "disagreed", "uncertain", "unreviewed")
_SOURCES = (
    "dataset_sha256",
    "baseline_plan_sha256",
    "baseline_outcomes_sha256",
    "candidate_plan_sha256",
    "candidate_outcomes_sha256",
    "evidence_sha256",
)
_LIMITATIONS = [
    "finite_reference_sensitivity_not_confidence_intervals_or_population_inference",
    "reviewer_agreement_is_a_working_assumption_not_authenticated_truth",
    "one_reference_per_case_shared_across_systems_and_trials",
    "pending_completion_bounds_are_marginal_not_joint_or_paired_randomness",
    "raw_identifiers_counts_and_hashes_are_private_not_anonymized",
    "source_replay_is_not_execution_authentication_or_deployment_approval",
    "no_relabeling_calibration_threshold_selection_or_new_model_calls",
    "trusted_quiescent_inputs_not_atomic_capture_or_hostile_filesystem_safety",
]


def _fields(value: object, names: tuple[str, ...]) -> dict:
    if type(value) is not dict or len(value) != len(names) or set(value) != set(names):
        raise ValueError("label sensitivity object has missing or unknown fields")
    return value


def _integer(value: object, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("label sensitivity integer is invalid or exceeds its limit")
    return value


def _require_equal(actual: object, expected: object) -> None:
    """Compare exact shapes and values without Python's bool/int equivalence.

    Recursion follows the small, locally constructed expected shape, never an
    untrusted input's depth. This also rejects extra fields in derived metrics.
    """
    if type(actual) is not type(expected):
        raise ValueError("label sensitivity value has the wrong type")
    if isinstance(expected, dict):
        if actual.keys() != expected.keys():
            raise ValueError("label sensitivity object has missing or unknown fields")
        for key, value in expected.items():
            _require_equal(actual[key], value)
    elif isinstance(expected, list):
        if len(actual) != len(expected):
            raise ValueError("label sensitivity list has the wrong length")
        for item, value in zip(actual, expected, strict=True):
            _require_equal(item, value)
    elif actual != expected:
        raise ValueError("label sensitivity value contradicts the report contract")


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("label sensitivity JSON contains a duplicate key")
        result[key] = value
    return result


def _reject_number(_value: str) -> None:
    # Every numerical field in this version is an integer, including bounds.
    raise ValueError("label sensitivity JSON requires finite integer numbers")


def _json_integer(value: str) -> int:
    # All valid scalars are within +/- 50,000. Bound conversion work before
    # constructing an integer, independently of the interpreter's digit limit.
    if len(value) > 6:
        raise ValueError("label sensitivity JSON integer exceeds its limit")
    return int(value)


def _decode(raw: bytes) -> dict:
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_REPORT_BYTES:
        raise ValueError("label sensitivity report requires bounded nonempty bytes")
    try:
        text = raw.decode("utf-8")
        # Bound container depth, token length, and allocation before decoding.
        check_json_structure(text)
        return json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_number,
            parse_float=_reject_number,
            parse_int=_json_integer,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("label sensitivity report is not strict UTF-8 JSON") from None


def _bound(lower: int, upper: int) -> dict:
    direction = (
        "increased"
        if lower > 0
        else "decreased"
        if upper < 0
        else "unchanged"
        if lower == upper == 0
        else "unresolved"
    )
    return {"lower": lower, "upper": upper, "direction": direction}


def _case_statistics(case: dict) -> dict:
    baseline, candidate = case["baseline"], case["candidate"]
    original, observed, completion = {}, {}, {}
    for metric in _METRICS:
        # The same reference selects the count in BOTH systems. No pairing of
        # pending slots or independent reference choice per system is assumed.
        differences = {}
        for reference in (0, 1):
            positive = (reference == 1) == (metric == "correct")
            count = "positive" if positive else "negative"
            differences[reference] = candidate[count] - baseline[count]
        original[metric] = differences[case["original_label"]]
        permitted = [differences[reference] for reference in case["allowed_labels"]]
        lower, upper = min(permitted), max(permitted)
        observed[metric] = _bound(lower, upper)
        completion[metric] = _bound(
            lower - baseline["pending"], upper + candidate["pending"]
        )
    return {"original": original, "observed": observed, "completion": completion}


def _validate_case(case: object, trials: int, identifiers: set[str]) -> dict:
    case = _fields(
        case,
        (
            "id", "original_label", "allowed_labels", "baseline", "candidate",
            "original", "observed", "completion",
        ),
    )
    case_id = case["id"]
    if (
        type(case_id) is not str
        or not 0 < len(case_id) <= 256
        or not case_id.strip()
        or any(unicodedata.category(char) in ("Cc", "Cs") for char in case_id)
        or case_id in identifiers
    ):
        raise ValueError("label sensitivity case identifier is invalid or duplicated")
    identifiers.add(case_id)
    _integer(case["original_label"], 0, 1)
    labels = case["allowed_labels"]
    if (
        type(labels) is not list
        or len(labels) not in (1, 2)
        or any(type(label) is not int for label in labels)
        or labels not in ([0], [1], [0, 1])
    ):
        raise ValueError("label sensitivity allowed references are invalid")
    for system in _SYSTEMS:
        counts = _fields(case[system], _COUNTS)
        if sum(_integer(counts[name], 0, trials) for name in _COUNTS) != trials:
            raise ValueError("label sensitivity case has inconsistent trial totals")
    return case


def _validate_coverage(value: object, records: int, references: dict) -> dict:
    coverage = _fields(value, ("records", *_CATEGORIES, "pairs"))
    pair_names = tuple(f"{first}/{second}" for first in _STATES for second in _STATES)
    pairs = _fields(coverage["pairs"], pair_names)
    expected = {"records": records, **dict.fromkeys(_CATEGORIES, 0), "pairs": {}}
    for first in _STATES:
        for second in _STATES:
            key = f"{first}/{second}"
            count = _integer(pairs[key], 0, records)
            expected["pairs"][key] = count
            if "unreviewed" in (first, second):
                category = "unreviewed"
            elif "uncertain" in (first, second):
                category = "uncertain"
            elif first != second:
                category = "disagreed"
            else:
                category = "agreed_" + first
            expected[category] += count
    if sum(expected["pairs"].values()) != records:
        raise ValueError("label sensitivity review pairs do not cover the cohort")
    _require_equal(coverage, expected)
    if (
        references[(0,)] != expected["agreed_benign"]
        or references[(1,)] != expected["agreed_fraud"]
        or references[(0, 1)]
        != expected["disagreed"] + expected["uncertain"] + expected["unreviewed"]
    ):
        raise ValueError("label sensitivity review counts contradict allowed references")
    return expected


def validate_label_sensitivity_report(raw: bytes) -> dict:
    """Validate bounded raw JSON and recompute all reported integer arithmetic.

    Raise ``ValueError`` for malformed, unsupported, oversized, or contradictory
    reports. Success is only ``reported_unverified``: source hashes are checked
    for syntax, not replayed, and individual review membership cannot be proved.
    The supplied bytes are not changed and there are no external side effects.
    """
    report = _fields(
        _decode(raw),
        (
            "schema", "task", "reference_policy", "sources", "review_coverage",
            "analysis", "limitations",
        ),
    )
    _require_equal(report["schema"], REPORT_SCHEMA)
    _require_equal(report["task"], "fraud")
    _require_equal(report["reference_policy"], "two-reviewer-agreement-v1")
    _require_equal(report["limitations"], _LIMITATIONS)
    sources = _fields(report["sources"], _SOURCES)
    for digest in sources.values():
        if type(digest) is not str or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ValueError("label sensitivity source digest is invalid")

    analysis = _fields(
        report["analysis"],
        (
            "schema", "records", "trials_per_record", "total_observations_per_system",
            "outcomes", "original", "observed", "completion", "cases",
        ),
    )
    _require_equal(analysis["schema"], ANALYSIS_SCHEMA)
    records = _integer(analysis["records"], 1, MAX_CASES)
    trials = _integer(analysis["trials_per_record"], 1, MAX_TRIALS)
    total = _integer(analysis["total_observations_per_system"], 1, MAX_OBSERVATIONS)
    if total != records * trials:
        raise ValueError("label sensitivity cohort has inconsistent total observations")
    cases = analysis["cases"]
    if type(cases) is not list or len(cases) != records:
        raise ValueError("label sensitivity case count does not match the cohort")

    identifiers = set()
    references = {(0,): 0, (1,): 0, (0, 1): 0}
    outcomes = {system: dict.fromkeys(_COUNTS, 0) for system in _SYSTEMS}
    original = dict.fromkeys(_METRICS, 0)
    edges = {mode: {metric: [0, 0] for metric in _METRICS} for mode in _INTERVALS}
    for value in cases:
        case = _validate_case(value, trials, identifiers)
        references[tuple(case["allowed_labels"])] += 1
        statistics = _case_statistics(case)
        for name, expected in statistics.items():
            _require_equal(case[name], expected)
        for system in _SYSTEMS:
            for name in _COUNTS:
                outcomes[system][name] += case[system][name]
        for metric in _METRICS:
            original[metric] += statistics["original"][metric]
            for mode in _INTERVALS:
                edges[mode][metric][0] += statistics[mode][metric]["lower"]
                edges[mode][metric][1] += statistics[mode][metric]["upper"]

    totals = {"original": original}
    for mode in _INTERVALS:
        totals[mode] = {metric: _bound(*edges[mode][metric]) for metric in _METRICS}
    _require_equal(analysis["outcomes"], outcomes)
    for name, expected in totals.items():
        _require_equal(analysis[name], expected)
    coverage = _validate_coverage(report["review_coverage"], records, references)
    return {
        "schema": INSPECTION_SCHEMA,
        "status": "reported_unverified",
        "source_verified": False,
        "records": records,
        **totals,
        "review_coverage": coverage,
    }
