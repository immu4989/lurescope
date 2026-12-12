"""Independent, literal consumer oracles for the frozen sensitivity contract.

No producer math, report builders, schemas, or producer constants are imported.
The mixed cohort's expected differences and bounds are written out by hand.
"""

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from lurescope.label_sensitivity import validate_label_sensitivity_report

LITERAL_REPORT = {
    "schema": "lurebench-label-sensitivity-v1",
    "task": "fraud",
    "reference_policy": "two-reviewer-agreement-v1",
    "sources": {
        "dataset_sha256": "a" * 64,
        "baseline_plan_sha256": "b" * 64,
        "baseline_outcomes_sha256": "c" * 64,
        "candidate_plan_sha256": "d" * 64,
        "candidate_outcomes_sha256": "e" * 64,
        "evidence_sha256": "f" * 64,
    },
    "review_coverage": {
        "records": 5,
        "agreed_benign": 1,
        "agreed_fraud": 1,
        "disagreed": 1,
        "uncertain": 1,
        "unreviewed": 1,
        "pairs": {
            "benign/benign": 1,
            "benign/fraud": 1,
            "benign/uncertain": 0,
            "benign/unreviewed": 0,
            "fraud/benign": 0,
            "fraud/fraud": 1,
            "fraud/uncertain": 0,
            "fraud/unreviewed": 0,
            "uncertain/benign": 0,
            "uncertain/fraud": 1,
            "uncertain/uncertain": 0,
            "uncertain/unreviewed": 1,
            "unreviewed/benign": 0,
            "unreviewed/fraud": 0,
            "unreviewed/uncertain": 0,
            "unreviewed/unreviewed": 0,
        },
    },
    "analysis": {
        "schema": "lurebench-label-sensitivity-analysis-v1",
        "records": 5,
        "trials_per_record": 4,
        "total_observations_per_system": 20,
        "outcomes": {
            "baseline": {"positive": 5, "negative": 6, "abstained": 2, "error": 3, "pending": 4},
            "candidate": {"positive": 6, "negative": 4, "abstained": 2, "error": 4, "pending": 4},
        },
        "original": {"correct": -2, "wrong": 1},
        "observed": {
            "correct": {"lower": 1, "upper": 5, "direction": "increased"},
            "wrong": {"lower": -6, "upper": -2, "direction": "decreased"},
        },
        "completion": {
            "correct": {"lower": -3, "upper": 9, "direction": "unresolved"},
            "wrong": {"lower": -10, "upper": 2, "direction": "unresolved"},
        },
        "cases": [
            {
                "id": "agreed-benign",
                "original_label": 1,
                "allowed_labels": [0],
                "baseline": {
                    "positive": 3,
                    "negative": 1,
                    "abstained": 0,
                    "error": 0,
                    "pending": 0,
                },
                "candidate": {
                    "positive": 1,
                    "negative": 3,
                    "abstained": 0,
                    "error": 0,
                    "pending": 0,
                },
                "original": {"correct": -2, "wrong": 2},
                "observed": {
                    "correct": {"lower": 2, "upper": 2, "direction": "increased"},
                    "wrong": {"lower": -2, "upper": -2, "direction": "decreased"},
                },
                "completion": {
                    "correct": {"lower": 2, "upper": 2, "direction": "increased"},
                    "wrong": {"lower": -2, "upper": -2, "direction": "decreased"},
                },
            },
            {
                "id": "agreed-fraud",
                "original_label": 0,
                "allowed_labels": [1],
                "baseline": {
                    "positive": 1,
                    "negative": 2,
                    "abstained": 1,
                    "error": 0,
                    "pending": 0,
                },
                "candidate": {
                    "positive": 2,
                    "negative": 0,
                    "abstained": 0,
                    "error": 2,
                    "pending": 0,
                },
                "original": {"correct": -2, "wrong": 1},
                "observed": {
                    "correct": {"lower": 1, "upper": 1, "direction": "increased"},
                    "wrong": {"lower": -2, "upper": -2, "direction": "decreased"},
                },
                "completion": {
                    "correct": {"lower": 1, "upper": 1, "direction": "increased"},
                    "wrong": {"lower": -2, "upper": -2, "direction": "decreased"},
                },
            },
            {
                "id": "disputed",
                "original_label": 1,
                "allowed_labels": [0, 1],
                "baseline": {
                    "positive": 0,
                    "negative": 2,
                    "abstained": 0,
                    "error": 1,
                    "pending": 1,
                },
                "candidate": {
                    "positive": 2,
                    "negative": 0,
                    "abstained": 1,
                    "error": 0,
                    "pending": 1,
                },
                "original": {"correct": 2, "wrong": -2},
                "observed": {
                    "correct": {"lower": -2, "upper": 2, "direction": "unresolved"},
                    "wrong": {"lower": -2, "upper": 2, "direction": "unresolved"},
                },
                "completion": {
                    "correct": {"lower": -3, "upper": 3, "direction": "unresolved"},
                    "wrong": {"lower": -3, "upper": 3, "direction": "unresolved"},
                },
            },
            {
                "id": "uncertain",
                "original_label": 0,
                "allowed_labels": [0, 1],
                "baseline": {
                    "positive": 1,
                    "negative": 1,
                    "abstained": 0,
                    "error": 0,
                    "pending": 2,
                },
                "candidate": {
                    "positive": 1,
                    "negative": 1,
                    "abstained": 1,
                    "error": 1,
                    "pending": 0,
                },
                "original": {"correct": 0, "wrong": 0},
                "observed": {
                    "correct": {"lower": 0, "upper": 0, "direction": "unchanged"},
                    "wrong": {"lower": 0, "upper": 0, "direction": "unchanged"},
                },
                "completion": {
                    "correct": {"lower": -2, "upper": 0, "direction": "unresolved"},
                    "wrong": {"lower": -2, "upper": 0, "direction": "unresolved"},
                },
            },
            {
                "id": "unreviewed",
                "original_label": 1,
                "allowed_labels": [0, 1],
                "baseline": {
                    "positive": 0,
                    "negative": 0,
                    "abstained": 1,
                    "error": 2,
                    "pending": 1,
                },
                "candidate": {
                    "positive": 0,
                    "negative": 0,
                    "abstained": 0,
                    "error": 1,
                    "pending": 3,
                },
                "original": {"correct": 0, "wrong": 0},
                "observed": {
                    "correct": {"lower": 0, "upper": 0, "direction": "unchanged"},
                    "wrong": {"lower": 0, "upper": 0, "direction": "unchanged"},
                },
                "completion": {
                    "correct": {"lower": -1, "upper": 3, "direction": "unresolved"},
                    "wrong": {"lower": -1, "upper": 3, "direction": "unresolved"},
                },
            },
        ],
    },
    "limitations": [
        "finite_reference_sensitivity_not_confidence_intervals_or_population_inference",
        "reviewer_agreement_is_a_working_assumption_not_authenticated_truth",
        "one_reference_per_case_shared_across_systems_and_trials",
        "pending_completion_bounds_are_marginal_not_joint_or_paired_randomness",
        "raw_identifiers_counts_and_hashes_are_private_not_anonymized",
        "source_replay_is_not_execution_authentication_or_deployment_approval",
        "no_relabeling_calibration_threshold_selection_or_new_model_calls",
        "trusted_quiescent_inputs_not_atomic_capture_or_hostile_filesystem_safety",
    ],
}


def _wire(report):
    return json.dumps(report, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _walk(value, path=()):
    """Enumerate fixture fields, without calculating any report statistics."""
    yield path, value
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _walk(item, (*path, key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk(item, (*path, index))


def _at(report, path):
    for key in path:
        report = report[key]
    return report


def _replace(report, path, value):
    _at(report, path[:-1])[path[-1]] = value


def _path_id(path):
    return "/".join(map(str, path)) or "report"


OBJECT_PATHS = [path for path, value in _walk(LITERAL_REPORT) if type(value) is dict]
INTEGER_PATHS = [path for path, value in _walk(LITERAL_REPORT) if type(value) is int]
FIELD_PATHS = [(*path, key) for path in OBJECT_PATHS for key in _at(LITERAL_REPORT, path)]
METRIC_PATHS = [
    path
    for path, value in _walk(LITERAL_REPORT)
    if type(value) in (str, int)
    and any(key in path for key in ("original", "observed", "completion"))
]


@pytest.fixture
def report():
    return copy.deepcopy(LITERAL_REPORT)


@pytest.fixture
def neutral_report(report):
    """One disputed case with identical completed outputs: all differences zero."""
    report["review_coverage"] = {
        "records": 1,
        "agreed_benign": 0,
        "agreed_fraud": 0,
        "disagreed": 1,
        "uncertain": 0,
        "unreviewed": 0,
        "pairs": {key: 0 for key in report["review_coverage"]["pairs"]},
    }
    report["review_coverage"]["pairs"]["benign/fraud"] = 1
    report["analysis"] = {
        "schema": "lurebench-label-sensitivity-analysis-v1",
        "records": 1,
        "trials_per_record": 2,
        "total_observations_per_system": 2,
        "outcomes": {
            "baseline": {"positive": 0, "negative": 2, "abstained": 0, "error": 0, "pending": 0},
            "candidate": {"positive": 0, "negative": 2, "abstained": 0, "error": 0, "pending": 0},
        },
        "original": {"correct": 0, "wrong": 0},
        "observed": {
            "correct": {"lower": 0, "upper": 0, "direction": "unchanged"},
            "wrong": {"lower": 0, "upper": 0, "direction": "unchanged"},
        },
        "completion": {
            "correct": {"lower": 0, "upper": 0, "direction": "unchanged"},
            "wrong": {"lower": 0, "upper": 0, "direction": "unchanged"},
        },
        "cases": [
            {
                "id": "same-outputs",
                "original_label": 1,
                "allowed_labels": [0, 1],
                "baseline": {
                    "positive": 0,
                    "negative": 2,
                    "abstained": 0,
                    "error": 0,
                    "pending": 0,
                },
                "candidate": {
                    "positive": 0,
                    "negative": 2,
                    "abstained": 0,
                    "error": 0,
                    "pending": 0,
                },
                "original": {"correct": 0, "wrong": 0},
                "observed": {
                    "correct": {"lower": 0, "upper": 0, "direction": "unchanged"},
                    "wrong": {"lower": 0, "upper": 0, "direction": "unchanged"},
                },
                "completion": {
                    "correct": {"lower": 0, "upper": 0, "direction": "unchanged"},
                    "wrong": {"lower": 0, "upper": 0, "direction": "unchanged"},
                },
            }
        ],
    }
    return report


def test_literal_mixed_cohort_has_exact_neutral_inspection(report):
    raw = _wire(report)
    result = validate_label_sensitivity_report(raw)
    assert result == {
        "schema": "lurescope-label-sensitivity-inspection-v1",
        "status": "reported_unverified",
        "source_verified": False,
        "records": 5,
        "original": {"correct": -2, "wrong": 1},
        "observed": {
            "correct": {"lower": 1, "upper": 5, "direction": "increased"},
            "wrong": {"lower": -6, "upper": -2, "direction": "decreased"},
        },
        "completion": {
            "correct": {"lower": -3, "upper": 9, "direction": "unresolved"},
            "wrong": {"lower": -10, "upper": 2, "direction": "unresolved"},
        },
        "review_coverage": {
            "records": 5,
            "agreed_benign": 1,
            "agreed_fraud": 1,
            "disagreed": 1,
            "uncertain": 1,
            "unreviewed": 1,
            "pairs": {
                "benign/benign": 1,
                "benign/fraud": 1,
                "benign/uncertain": 0,
                "benign/unreviewed": 0,
                "fraud/benign": 0,
                "fraud/fraud": 1,
                "fraud/uncertain": 0,
                "fraud/unreviewed": 0,
                "uncertain/benign": 0,
                "uncertain/fraud": 1,
                "uncertain/uncertain": 0,
                "uncertain/unreviewed": 1,
                "unreviewed/benign": 0,
                "unreviewed/fraud": 0,
                "unreviewed/uncertain": 0,
                "unreviewed/unreviewed": 0,
            },
        },
    }
    assert result["source_verified"] is False
    assert _wire(report) == raw
    result["review_coverage"]["pairs"]["benign/benign"] = 999
    assert validate_label_sensitivity_report(raw)["review_coverage"]["agreed_benign"] == 1


@pytest.mark.parametrize("balanced", [False, True], ids=["identical", "one-of-each"])
def test_disputed_identical_outputs_do_not_invent_reference_uncertainty(neutral_report, balanced):
    analysis = neutral_report["analysis"]
    if balanced:
        for owner in (analysis["outcomes"], analysis["cases"][0]):
            for system in ("baseline", "candidate"):
                owner[system].update(positive=1, negative=1)
    result = validate_label_sensitivity_report(_wire(neutral_report))
    assert result["original"] == {"correct": 0, "wrong": 0}
    assert (
        result["observed"]
        == result["completion"]
        == {
            "correct": {"lower": 0, "upper": 0, "direction": "unchanged"},
            "wrong": {"lower": 0, "upper": 0, "direction": "unchanged"},
        }
    )
    assert result["status"] == "reported_unverified"


def test_disputed_opposite_outputs_have_shared_reference_bounds(neutral_report):
    analysis = neutral_report["analysis"]
    analysis["outcomes"]["candidate"].update(positive=2, negative=0)
    analysis["cases"][0]["candidate"].update(positive=2, negative=0)
    for owner in (analysis, analysis["cases"][0]):
        owner["original"] = {"correct": 2, "wrong": -2}
        owner["observed"] = {
            "correct": {"lower": -2, "upper": 2, "direction": "unresolved"},
            "wrong": {"lower": -2, "upper": 2, "direction": "unresolved"},
        }
        owner["completion"] = copy.deepcopy(owner["observed"])
    result = validate_label_sensitivity_report(_wire(neutral_report))
    assert result["observed"]["correct"] == {
        "lower": -2,
        "upper": 2,
        "direction": "unresolved",
    }
    assert result["original"] == {"correct": 2, "wrong": -2}


@pytest.mark.parametrize(
    "baseline,candidate,lower,upper,direction",
    [
        ("abstained", "abstained", 0, 0, "unchanged"),
        ("error", "error", 0, 0, "unchanged"),
        ("pending", "pending", -2, 2, "unresolved"),
        ("pending", "abstained", -2, 0, "unresolved"),
        ("error", "pending", 0, 2, "unresolved"),
    ],
)
def test_no_recorded_answers_preserve_nonresponses_and_one_sided_pending_bounds(
    neutral_report,
    baseline,
    candidate,
    lower,
    upper,
    direction,
):
    analysis = neutral_report["analysis"]
    for owner in (analysis["outcomes"], analysis["cases"][0]):
        for system, outcome in (("baseline", baseline), ("candidate", candidate)):
            owner[system]["negative"] = 0
            owner[system][outcome] = 2
    for owner in (analysis, analysis["cases"][0]):
        owner["completion"] = {
            "correct": {"lower": lower, "upper": upper, "direction": direction},
            "wrong": {"lower": lower, "upper": upper, "direction": direction},
        }
    result = validate_label_sensitivity_report(_wire(neutral_report))
    assert result["original"] == {"correct": 0, "wrong": 0}
    assert result["observed"] == {
        "correct": {"lower": 0, "upper": 0, "direction": "unchanged"},
        "wrong": {"lower": 0, "upper": 0, "direction": "unchanged"},
    }
    assert result["completion"] == {
        "correct": {"lower": lower, "upper": upper, "direction": direction},
        "wrong": {"lower": lower, "upper": upper, "direction": direction},
    }


def test_valid_encoding_order_and_unbound_hash_changes_remain_unverified(report):
    expected = validate_label_sensitivity_report(_wire(report))
    report["analysis"]["cases"].reverse()
    report["sources"] = {key: "0" * 64 for key in reversed(report["sources"])}
    raw = json.dumps(report, sort_keys=True, indent=2).encode()
    assert validate_label_sensitivity_report(b" \n" + raw + b"\r\n") == expected


def test_consumer_import_and_inspection_do_not_require_any_producer(report):
    script = """
import importlib.abc
import json
import sys

class NoProducer(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'lurebench' or fullname.startswith('lurebench.'):
            raise AssertionError('consumer attempted a producer import')
        return None

sys.meta_path.insert(0, NoProducer())
from lurescope.label_sensitivity import validate_label_sensitivity_report
print(json.dumps(validate_label_sensitivity_report(sys.stdin.buffer.read())))
"""
    completed = subprocess.run(
        [sys.executable, "-c", script],
        input=_wire(report),
        capture_output=True,
        cwd=Path(__file__).resolve().parents[1],
        timeout=15,
        check=True,
    )
    assert json.loads(completed.stdout) == validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b" ",
        b"\xff",
        b"\xef\xbb\xbf{}",
        b"{",
        b"{}{}",
        b"{} trailing",
        b'{"schema":}',
        b'{"schema":"unterminated}',
        b'{"x":1,}',
        b"null",
        b"true",
        b"0",
        b"[]",
        b'"report"',
        b'{"x":NaN}',
        b'{"x":Infinity}',
        b'{"x":-Infinity}',
        b'{"x":1e999}',
        b"[" * 200 + b"0" + b"]" * 200,
        b'{"x":' + b"9" * 5000 + b"}",
    ],
)
def test_malformed_or_nonobject_json_is_rejected(raw):
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(raw)


@pytest.mark.parametrize("kind", ["text", "bytearray", "memoryview", "dict", "none"])
def test_input_must_be_actual_bytes(report, kind):
    raw = _wire(report)
    value = {
        "text": raw.decode(),
        "bytearray": bytearray(raw),
        "memoryview": memoryview(raw),
        "dict": report,
        "none": None,
    }[kind]
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(value)


@pytest.mark.parametrize("encoding", ["utf-16", "utf-32"])
def test_other_unicode_encodings_are_not_accepted(report, encoding):
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(json.dumps(report).encode(encoding))


@pytest.mark.parametrize("path", OBJECT_PATHS, ids=_path_id)
def test_duplicate_keys_are_rejected_in_every_object(report, path):
    target = _at(report, path)
    encoded = _wire(target)
    key = next(iter(target))
    duplicate = _wire({key: target[key]})[:-1] + b"," + encoded[1:]
    if path:
        # A marker selects the exact object even when several bounds have
        # identical encodings. Both duplicate values deliberately agree.
        _replace(report, path, "duplicate-object-marker")
        raw = _wire(report).replace(_wire("duplicate-object-marker"), duplicate, 1)
    else:
        raw = duplicate
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(raw)


@pytest.mark.parametrize("path", OBJECT_PATHS, ids=_path_id)
def test_unknown_fields_are_rejected_in_every_object(report, path):
    _at(report, path)["unexpected"] = "not-in-the-frozen-contract"
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize("path", FIELD_PATHS, ids=_path_id)
def test_every_required_field_is_mandatory(report, path):
    del _at(report, path[:-1])[path[-1]]
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize("path", OBJECT_PATHS, ids=_path_id)
def test_object_fields_cannot_be_replaced_by_arrays(report, path):
    if not path:
        raw = b"[]"
    else:
        _replace(report, path, [])
        raw = _wire(report)
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(raw)


@pytest.mark.parametrize("path", INTEGER_PATHS, ids=_path_id)
@pytest.mark.parametrize("kind", ["boolean", "float", "string", "null"])
def test_every_integer_rejects_coercion(report, path, kind):
    value = _at(report, path)
    _replace(
        report,
        path,
        {"boolean": bool(value), "float": float(value), "string": str(value), "null": None}[kind],
    )
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize("path", METRIC_PATHS, ids=_path_id)
def test_every_case_and_aggregate_metric_is_independently_checked(report, path):
    value = _at(report, path)
    forged = (
        value + 1 if type(value) is int else ("increased" if value != "increased" else "decreased")
    )
    _replace(report, path, forged)
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize(
    "path,value",
    [
        (("schema",), "lurebench-label-sensitivity-v2"),
        (("analysis", "schema"), "lurebench-label-sensitivity-analysis-v2"),
        (("task",), "moderation"),
        (("reference_policy",), "majority-vote-v1"),
        (("schema",), True),
        (("task",), None),
        (("reference_policy",), []),
        (("analysis", "cases"), {}),
        (("analysis", "cases", 0, "original_label"), 2),
        (("analysis", "cases", 0, "original_label"), -1),
    ],
)
def test_unsupported_version_policy_task_and_field_types(report, path, value):
    _replace(report, path, value)
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize("source", list(LITERAL_REPORT["sources"]))
@pytest.mark.parametrize(
    "digest", ["A" * 64, "g" * 64, "a" * 63, "a" * 65, "a" * 63 + "\n", "", None, True, 0, [], {}]
)
def test_each_source_requires_a_lowercase_sha256(report, source, digest):
    report["sources"][source] = digest
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize("mutation", ["missing", "extra", "reversed", "duplicate", "string"])
def test_limitations_are_exact_and_ordered(report, mutation):
    limits = report["limitations"]
    if mutation == "missing":
        limits.pop()
    elif mutation == "extra":
        limits.append("deployment_approved")
    elif mutation == "reversed":
        limits.reverse()
    elif mutation == "duplicate":
        limits[-1] = limits[0]
    else:
        report["limitations"] = " ".join(limits)
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize(
    "labels",
    [[], [1, 0], [0, 0], [1, 1], [0, 1, 0], [2], [-1], [False], [True], [0.0, 1], "0,1", None, {}],
)
def test_allowed_references_have_exact_list_shape_and_integer_members(report, labels):
    report["analysis"]["cases"][2]["allowed_labels"] = labels
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize(
    "case_id",
    [
        "",
        " \t ",
        "x" * 257,
        "bad\x00id",
        "bad\nid",
        "bad\x7fid",
        "bad\x85id",
        "\ud800",
        "\udfff",
        None,
        1,
        True,
        [],
        {},
    ],
)
def test_case_identifiers_are_bounded_nonblank_scalar_strings(report, case_id):
    report["analysis"]["cases"][0]["id"] = case_id
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize("case_id", ["x", "é" * 256, " a ", "文🙂"])
def test_valid_unicode_and_boundary_length_identifiers_are_admitted(report, case_id):
    report["analysis"]["cases"][0]["id"] = case_id
    assert validate_label_sensitivity_report(_wire(report))["records"] == 5


def test_duplicate_case_ids_are_rejected_even_when_all_totals_are_unchanged(report):
    cases = report["analysis"]["cases"]
    cases[1]["id"] = cases[0]["id"]
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize("case_index", [2, 3, 4], ids=["disputed", "uncertain", "unreviewed"])
def test_ambiguous_cases_cannot_be_dropped_from_the_declared_cohort(report, case_index):
    report["analysis"]["cases"].pop(case_index)
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize("system", ["baseline", "candidate"])
@pytest.mark.parametrize("field", ["positive", "negative", "abstained", "error", "pending"])
@pytest.mark.parametrize("scope", ["case", "aggregate"])
@pytest.mark.parametrize("mutation", ["negative", "off-by-one"])
def test_outcome_counts_cannot_be_negative_or_forged(report, system, field, scope, mutation):
    owner = report["analysis"]["cases"][4] if scope == "case" else report["analysis"]["outcomes"]
    owner[system][field] = -1 if mutation == "negative" else owner[system][field] + 1
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize("system", ["baseline", "candidate"])
@pytest.mark.parametrize("field", ["abstained", "error", "pending"])
def test_dropping_nonresponses_or_pending_slots_cannot_shrink_trial_totals(report, system, field):
    case = next(case for case in report["analysis"]["cases"] if case[system][field])
    report["analysis"]["outcomes"][system][field] -= case[system][field]
    case[system][field] = 0
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize("system", ["baseline", "candidate"])
@pytest.mark.parametrize("field", ["abstained", "error"])
def test_nonresponses_cannot_be_reclassified_as_pending_without_new_bounds(report, system, field):
    case = next(case for case in report["analysis"]["cases"] if case[system][field])
    for owner in (case, report["analysis"]["outcomes"]):
        owner[system][field] -= 1
        owner[system]["pending"] += 1
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


def test_correlated_or_cancelled_pending_counts_cannot_narrow_completion(report):
    analysis = report["analysis"]
    # Disputed case has one pending slot on EACH side. They cannot cancel.
    analysis["cases"][2]["completion"] = copy.deepcopy(analysis["cases"][2]["observed"])
    for metric in ("correct", "wrong"):
        analysis["completion"][metric]["lower"] += 1
        analysis["completion"][metric]["upper"] -= 1
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


def test_equal_and_opposite_case_forgeries_cannot_hide_behind_correct_aggregate(report):
    cases = report["analysis"]["cases"]
    cases[0]["original"]["correct"] += 1
    cases[1]["original"]["correct"] -= 1
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


def test_consistently_forged_case_and_aggregate_still_reject(report):
    analysis = report["analysis"]
    analysis["cases"][0]["observed"]["correct"]["upper"] += 1
    analysis["observed"]["correct"]["upper"] += 1
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize(
    "pair,category,labels",
    [
        ("benign/benign", "agreed_benign", [0]),
        ("benign/fraud", "disagreed", [0, 1]),
        ("benign/uncertain", "uncertain", [0, 1]),
        ("benign/unreviewed", "unreviewed", [0, 1]),
        ("fraud/benign", "disagreed", [0, 1]),
        ("fraud/fraud", "agreed_fraud", [1]),
        ("fraud/uncertain", "uncertain", [0, 1]),
        ("fraud/unreviewed", "unreviewed", [0, 1]),
        ("uncertain/benign", "uncertain", [0, 1]),
        ("uncertain/fraud", "uncertain", [0, 1]),
        ("uncertain/uncertain", "uncertain", [0, 1]),
        ("uncertain/unreviewed", "unreviewed", [0, 1]),
        ("unreviewed/benign", "unreviewed", [0, 1]),
        ("unreviewed/fraud", "unreviewed", [0, 1]),
        ("unreviewed/uncertain", "unreviewed", [0, 1]),
        ("unreviewed/unreviewed", "unreviewed", [0, 1]),
    ],
)
def test_all_sixteen_review_pairs_preserve_precedence(neutral_report, pair, category, labels):
    coverage = neutral_report["review_coverage"]
    coverage["pairs"]["benign/fraud"] = 0
    coverage["pairs"][pair] = 1
    coverage["disagreed"] = 0
    coverage[category] = 1
    neutral_report["analysis"]["cases"][0]["allowed_labels"] = labels
    result = validate_label_sensitivity_report(_wire(neutral_report))
    assert result["review_coverage"] == coverage
    assert len(result["review_coverage"]["pairs"]) == 16
    assert result["observed"]["correct"] == {"lower": 0, "upper": 0, "direction": "unchanged"}


@pytest.mark.parametrize("pair", list(LITERAL_REPORT["review_coverage"]["pairs"]))
def test_pair_counts_must_reconcile_to_exact_cohort(report, pair):
    report["review_coverage"]["pairs"][pair] += 1
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize(
    "source,destination",
    [
        ("uncertain/unreviewed", "uncertain/fraud"),
        ("uncertain/fraud", "benign/fraud"),
        ("benign/fraud", "benign/benign"),
        ("benign/benign", "fraud/fraud"),
    ],
)
def test_matrix_cannot_move_records_between_categories_without_reconciliation(
    report,
    source,
    destination,
):
    pairs = report["review_coverage"]["pairs"]
    pairs[source] -= 1
    pairs[destination] += 1
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize(
    "category,pair,labels",
    [
        ("agreed_benign", "benign/benign", [1]),
        ("agreed_fraud", "fraud/fraud", [0]),
        ("agreed_benign", "benign/benign", [0, 1]),
        ("agreed_fraud", "fraud/fraud", [0, 1]),
        ("disagreed", "benign/fraud", [0]),
        ("uncertain", "uncertain/fraud", [1]),
        ("unreviewed", "uncertain/unreviewed", [0]),
    ],
)
def test_internally_consistent_matrix_cannot_contradict_reference_counts(
    neutral_report,
    category,
    pair,
    labels,
):
    coverage = neutral_report["review_coverage"]
    coverage["disagreed"] = 0
    coverage[category] = 1
    coverage["pairs"]["benign/fraud"] = 0
    coverage["pairs"][pair] = 1
    # Identical outcomes mean the numerical intervals remain correct for ANY
    # choice here; only coverage/reference reconciliation can catch this.
    neutral_report["analysis"]["cases"][0]["allowed_labels"] = labels
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(neutral_report))


@pytest.mark.parametrize(
    "field", ["records", "agreed_benign", "agreed_fraud", "disagreed", "uncertain", "unreviewed"]
)
def test_coverage_category_claims_are_recomputed(report, field):
    report["review_coverage"][field] += 1
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


@pytest.mark.parametrize("field", ["records", "trials_per_record", "total_observations_per_system"])
@pytest.mark.parametrize("value", [0, -1, 6, 50_001])
def test_cohort_sizes_and_common_trial_grid_are_checked(report, field, value):
    report["analysis"][field] = value
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(_wire(report))


def _repeat_neutral_cohort(report, records, trials):
    """Scale only identical completed counts; all expected metric literals stay zero."""
    analysis = report["analysis"]
    case = analysis["cases"][0]
    for system in ("baseline", "candidate"):
        case[system]["negative"] = trials
        analysis["outcomes"][system]["negative"] = records * trials
    analysis["cases"] = []
    for index in range(records):
        row = copy.deepcopy(case)
        row["id"] = f"case-{index}"
        analysis["cases"].append(row)
    analysis["records"] = records
    analysis["trials_per_record"] = trials
    analysis["total_observations_per_system"] = records * trials
    report["review_coverage"].update(records=records, disagreed=records)
    report["review_coverage"]["pairs"]["benign/fraud"] = records


@pytest.mark.parametrize(
    "records,trials,accepted",
    [
        (10_000, 1, True),
        (10_001, 1, False),
        (1, 100, True),
        (1, 101, False),
        (500, 100, True),
        (501, 100, False),
    ],
    ids=[
        "max-cases",
        "too-many-cases",
        "max-trials",
        "too-many-trials",
        "max-slots",
        "too-many-slots",
    ],
)
def test_real_contract_limits_without_patching_production_constants(
    neutral_report,
    records,
    trials,
    accepted,
):
    _repeat_neutral_cohort(neutral_report, records, trials)
    raw = _wire(neutral_report)
    assert len(raw) < 8 * 1024 * 1024
    if accepted:
        result = validate_label_sensitivity_report(raw)
        assert result["records"] == records
        assert result["observed"]["correct"] == {
            "lower": 0,
            "upper": 0,
            "direction": "unchanged",
        }
    else:
        with pytest.raises(ValueError):
            validate_label_sensitivity_report(raw)


def test_report_byte_limit_is_eight_mib_and_inclusive(neutral_report):
    raw = _wire(neutral_report)
    at_limit = raw + b" " * (8 * 1024 * 1024 - len(raw))
    assert validate_label_sensitivity_report(at_limit)["records"] == 1
    with pytest.raises(ValueError):
        validate_label_sensitivity_report(at_limit + b" ")
