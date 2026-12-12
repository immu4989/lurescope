"""Literal, independent consumer oracles for conditional reference-rate reports.

Every full report below includes a hand-written, valid old-v1 reference report.
No producer math, report builders, schemas, constants, or other test fixtures are
imported. Mutation helpers only navigate/serialize data; they calculate no rates.
"""

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from lurescope.label_rates import validate_label_rates_report
from lurescope.label_sensitivity import validate_label_sensitivity_report

# Three two-trial cases: required benign d_positive=-1, optional -2 and +2.
# All stored labels are fraud: the original benign class is empty even though
# allowed references guarantee it. The extremal benign rates are -3/4 and 1/4.
COUPLED_REPORT = json.loads(r"""
{
  "schema": "lurebench-label-rates-v1",
  "reference_report": {
    "schema": "lurebench-label-sensitivity-v1",
    "task": "fraud",
    "reference_policy": "two-reviewer-agreement-v1",
    "sources": {
      "dataset_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "baseline_plan_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "baseline_outcomes_sha256":
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "candidate_plan_sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
      "candidate_outcomes_sha256":
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
      "evidence_sha256": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    },
    "review_coverage": {
      "records": 3, "agreed_benign": 1, "agreed_fraud": 0,
      "disagreed": 2, "uncertain": 0, "unreviewed": 0,
      "pairs": {
        "benign/benign": 1, "benign/fraud": 1,
        "benign/uncertain": 0, "benign/unreviewed": 0,
        "fraud/benign": 1, "fraud/fraud": 0,
        "fraud/uncertain": 0, "fraud/unreviewed": 0,
        "uncertain/benign": 0, "uncertain/fraud": 0,
        "uncertain/uncertain": 0, "uncertain/unreviewed": 0,
        "unreviewed/benign": 0, "unreviewed/fraud": 0,
        "unreviewed/uncertain": 0, "unreviewed/unreviewed": 0
      }
    },
    "analysis": {
      "schema": "lurebench-label-sensitivity-analysis-v1",
      "records": 3, "trials_per_record": 2, "total_observations_per_system": 6,
      "outcomes": {
        "baseline": {"positive": 3, "negative": 3, "abstained": 0, "error": 0, "pending": 0},
        "candidate": {"positive": 2, "negative": 4, "abstained": 0, "error": 0, "pending": 0}
      },
      "original": {"correct": -1, "wrong": 1},
      "observed": {
        "correct": {"lower": -3, "upper": 5, "direction": "unresolved"},
        "wrong": {"lower": -5, "upper": 3, "direction": "unresolved"}
      },
      "completion": {
        "correct": {"lower": -3, "upper": 5, "direction": "unresolved"},
        "wrong": {"lower": -5, "upper": 3, "direction": "unresolved"}
      },
      "cases": [
        {
          "id": "required-benign", "original_label": 1, "allowed_labels": [0],
          "baseline": {"positive": 1, "negative": 1, "abstained": 0, "error": 0, "pending": 0},
          "candidate": {"positive": 0, "negative": 2, "abstained": 0, "error": 0, "pending": 0},
          "original": {"correct": -1, "wrong": 1},
          "observed": {
            "correct": {"lower": 1, "upper": 1, "direction": "increased"},
            "wrong": {"lower": -1, "upper": -1, "direction": "decreased"}
          },
          "completion": {
            "correct": {"lower": 1, "upper": 1, "direction": "increased"},
            "wrong": {"lower": -1, "upper": -1, "direction": "decreased"}
          }
        },
        {
          "id": "optional-minus-two", "original_label": 1, "allowed_labels": [0, 1],
          "baseline": {"positive": 2, "negative": 0, "abstained": 0, "error": 0, "pending": 0},
          "candidate": {"positive": 0, "negative": 2, "abstained": 0, "error": 0, "pending": 0},
          "original": {"correct": -2, "wrong": 2},
          "observed": {
            "correct": {"lower": -2, "upper": 2, "direction": "unresolved"},
            "wrong": {"lower": -2, "upper": 2, "direction": "unresolved"}
          },
          "completion": {
            "correct": {"lower": -2, "upper": 2, "direction": "unresolved"},
            "wrong": {"lower": -2, "upper": 2, "direction": "unresolved"}
          }
        },
        {
          "id": "optional-plus-two", "original_label": 1, "allowed_labels": [0, 1],
          "baseline": {"positive": 0, "negative": 2, "abstained": 0, "error": 0, "pending": 0},
          "candidate": {"positive": 2, "negative": 0, "abstained": 0, "error": 0, "pending": 0},
          "original": {"correct": 2, "wrong": -2},
          "observed": {
            "correct": {"lower": -2, "upper": 2, "direction": "unresolved"},
            "wrong": {"lower": -2, "upper": 2, "direction": "unresolved"}
          },
          "completion": {
            "correct": {"lower": -2, "upper": 2, "direction": "unresolved"},
            "wrong": {"lower": -2, "upper": 2, "direction": "unresolved"}
          }
        }
      ]
    },
    "limitations": [
      "finite_reference_sensitivity_not_confidence_intervals_or_population_inference",
      "reviewer_agreement_is_a_working_assumption_not_authenticated_truth",
      "one_reference_per_case_shared_across_systems_and_trials",
      "pending_completion_bounds_are_marginal_not_joint_or_paired_randomness",
      "raw_identifiers_counts_and_hashes_are_private_not_anonymized",
      "source_replay_is_not_execution_authentication_or_deployment_approval",
      "no_relabeling_calibration_threshold_selection_or_new_model_calls",
      "trusted_quiescent_inputs_not_atomic_capture_or_hostile_filesystem_safety"
    ]
  },
  "analysis": {
    "schema": "lurebench-label-rates-analysis-v1",
    "records": 3, "trials_per_record": 2, "total_observations_per_system": 6,
    "denominator_policy": "all_scheduled_slots_in_nonempty_reference_class",
    "metrics": {
      "false_positive_response": {
        "reference_label": 0, "outcome": "positive",
        "class_records": {"required": 1, "optional": 2, "excluded": 0},
        "class_presence": "always_present", "original": null,
        "observed": {
          "lower": {"numerator": -3, "denominator": 4},
          "upper": {"numerator": 1, "denominator": 4}, "direction": "unresolved"
        },
        "completion": {
          "lower": {"numerator": -3, "denominator": 4},
          "upper": {"numerator": 1, "denominator": 4}, "direction": "unresolved"
        }
      },
      "false_negative_response": {
        "reference_label": 1, "outcome": "negative",
        "class_records": {"required": 0, "optional": 2, "excluded": 1},
        "class_presence": "sometimes_absent", "original": {"numerator": 1, "denominator": 6},
        "observed": {
          "lower": {"numerator": -2, "denominator": 2},
          "upper": {"numerator": 2, "denominator": 2}, "direction": "unresolved"
        },
        "completion": {
          "lower": {"numerator": -2, "denominator": 2},
          "upper": {"numerator": 2, "denominator": 2}, "direction": "unresolved"
        }
      },
      "benign_no_decision": {
        "reference_label": 0, "outcome": "no_decision",
        "class_records": {"required": 1, "optional": 2, "excluded": 0},
        "class_presence": "always_present", "original": null,
        "observed": {
          "lower": {"numerator": 0, "denominator": 2},
          "upper": {"numerator": 0, "denominator": 2}, "direction": "unchanged"
        },
        "completion": {
          "lower": {"numerator": 0, "denominator": 2},
          "upper": {"numerator": 0, "denominator": 2}, "direction": "unchanged"
        }
      },
      "fraud_no_decision": {
        "reference_label": 1, "outcome": "no_decision",
        "class_records": {"required": 0, "optional": 2, "excluded": 1},
        "class_presence": "sometimes_absent", "original": {"numerator": 0, "denominator": 6},
        "observed": {
          "lower": {"numerator": 0, "denominator": 2},
          "upper": {"numerator": 0, "denominator": 2}, "direction": "unchanged"
        },
        "completion": {
          "lower": {"numerator": 0, "denominator": 2},
          "upper": {"numerator": 0, "denominator": 2}, "direction": "unchanged"
        }
      }
    }
  },
  "limitations": [
    "finite_reference_rate_sensitivity_not_confidence_or_population_inference",
    "same_reference_class_and_denominator_for_both_systems",
    "all_scheduled_slots_not_answered_only_confusion_matrix_rates",
    "undefined_reference_classes_are_not_zero_rates",
    "metric_reference_and_completion_extrema_are_marginal_not_joint",
    "reviewer_agreement_and_supplied_outcomes_are_not_authenticated_truth",
    "no_relabeling_threshold_selection_new_inference_or_deployment_decision",
    "raw_reference_report_remains_private_not_anonymized"
  ]
}
""")


# A single ambiguous case cannot put both classes in the same assignment.
# Conditional FP=2/2 and FN=-2/2 are separately valid, never joint guarantees.
AMBIGUOUS_REPORT = json.loads(r"""
{
  "schema": "lurebench-label-rates-v1",
  "reference_report": {
    "schema": "lurebench-label-sensitivity-v1", "task": "fraud",
    "reference_policy": "two-reviewer-agreement-v1",
    "sources": {
      "dataset_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "baseline_plan_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "baseline_outcomes_sha256":
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "candidate_plan_sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
      "candidate_outcomes_sha256":
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
      "evidence_sha256": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    },
    "review_coverage": {
      "records": 1, "agreed_benign": 0, "agreed_fraud": 0,
      "disagreed": 1, "uncertain": 0, "unreviewed": 0,
      "pairs": {
        "benign/benign": 0, "benign/fraud": 1,
        "benign/uncertain": 0, "benign/unreviewed": 0,
        "fraud/benign": 0, "fraud/fraud": 0,
        "fraud/uncertain": 0, "fraud/unreviewed": 0,
        "uncertain/benign": 0, "uncertain/fraud": 0,
        "uncertain/uncertain": 0, "uncertain/unreviewed": 0,
        "unreviewed/benign": 0, "unreviewed/fraud": 0,
        "unreviewed/uncertain": 0, "unreviewed/unreviewed": 0
      }
    },
    "analysis": {
      "schema": "lurebench-label-sensitivity-analysis-v1",
      "records": 1, "trials_per_record": 2, "total_observations_per_system": 2,
      "outcomes": {
        "baseline": {"positive": 0, "negative": 2, "abstained": 0, "error": 0, "pending": 0},
        "candidate": {"positive": 2, "negative": 0, "abstained": 0, "error": 0, "pending": 0}
      },
      "original": {"correct": 2, "wrong": -2},
      "observed": {
        "correct": {"lower": -2, "upper": 2, "direction": "unresolved"},
        "wrong": {"lower": -2, "upper": 2, "direction": "unresolved"}
      },
      "completion": {
        "correct": {"lower": -2, "upper": 2, "direction": "unresolved"},
        "wrong": {"lower": -2, "upper": 2, "direction": "unresolved"}
      },
      "cases": [{
        "id": "ambiguous-opposites", "original_label": 1, "allowed_labels": [0, 1],
        "baseline": {"positive": 0, "negative": 2, "abstained": 0, "error": 0, "pending": 0},
        "candidate": {"positive": 2, "negative": 0, "abstained": 0, "error": 0, "pending": 0},
        "original": {"correct": 2, "wrong": -2},
        "observed": {
          "correct": {"lower": -2, "upper": 2, "direction": "unresolved"},
          "wrong": {"lower": -2, "upper": 2, "direction": "unresolved"}
        },
        "completion": {
          "correct": {"lower": -2, "upper": 2, "direction": "unresolved"},
          "wrong": {"lower": -2, "upper": 2, "direction": "unresolved"}
        }
      }]
    },
    "limitations": [
      "finite_reference_sensitivity_not_confidence_intervals_or_population_inference",
      "reviewer_agreement_is_a_working_assumption_not_authenticated_truth",
      "one_reference_per_case_shared_across_systems_and_trials",
      "pending_completion_bounds_are_marginal_not_joint_or_paired_randomness",
      "raw_identifiers_counts_and_hashes_are_private_not_anonymized",
      "source_replay_is_not_execution_authentication_or_deployment_approval",
      "no_relabeling_calibration_threshold_selection_or_new_model_calls",
      "trusted_quiescent_inputs_not_atomic_capture_or_hostile_filesystem_safety"
    ]
  },
  "analysis": {
    "schema": "lurebench-label-rates-analysis-v1",
    "records": 1, "trials_per_record": 2, "total_observations_per_system": 2,
    "denominator_policy": "all_scheduled_slots_in_nonempty_reference_class",
    "metrics": {
      "false_positive_response": {
        "reference_label": 0, "outcome": "positive",
        "class_records": {"required": 0, "optional": 1, "excluded": 0},
        "class_presence": "sometimes_absent", "original": null,
        "observed": {
          "lower": {"numerator": 2, "denominator": 2},
          "upper": {"numerator": 2, "denominator": 2}, "direction": "increased"
        },
        "completion": {
          "lower": {"numerator": 2, "denominator": 2},
          "upper": {"numerator": 2, "denominator": 2}, "direction": "increased"
        }
      },
      "false_negative_response": {
        "reference_label": 1, "outcome": "negative",
        "class_records": {"required": 0, "optional": 1, "excluded": 0},
        "class_presence": "sometimes_absent", "original": {"numerator": -2, "denominator": 2},
        "observed": {
          "lower": {"numerator": -2, "denominator": 2},
          "upper": {"numerator": -2, "denominator": 2}, "direction": "decreased"
        },
        "completion": {
          "lower": {"numerator": -2, "denominator": 2},
          "upper": {"numerator": -2, "denominator": 2}, "direction": "decreased"
        }
      },
      "benign_no_decision": {
        "reference_label": 0, "outcome": "no_decision",
        "class_records": {"required": 0, "optional": 1, "excluded": 0},
        "class_presence": "sometimes_absent", "original": null,
        "observed": {
          "lower": {"numerator": 0, "denominator": 2},
          "upper": {"numerator": 0, "denominator": 2}, "direction": "unchanged"
        },
        "completion": {
          "lower": {"numerator": 0, "denominator": 2},
          "upper": {"numerator": 0, "denominator": 2}, "direction": "unchanged"
        }
      },
      "fraud_no_decision": {
        "reference_label": 1, "outcome": "no_decision",
        "class_records": {"required": 0, "optional": 1, "excluded": 0},
        "class_presence": "sometimes_absent", "original": {"numerator": 0, "denominator": 2},
        "observed": {
          "lower": {"numerator": 0, "denominator": 2},
          "upper": {"numerator": 0, "denominator": 2}, "direction": "unchanged"
        },
        "completion": {
          "lower": {"numerator": 0, "denominator": 2},
          "upper": {"numerator": 0, "denominator": 2}, "direction": "unchanged"
        }
      }
    }
  },
  "limitations": [
    "finite_reference_rate_sensitivity_not_confidence_or_population_inference",
    "same_reference_class_and_denominator_for_both_systems",
    "all_scheduled_slots_not_answered_only_confusion_matrix_rates",
    "undefined_reference_classes_are_not_zero_rates",
    "metric_reference_and_completion_extrema_are_marginal_not_joint",
    "reviewer_agreement_and_supplied_outcomes_are_not_authenticated_truth",
    "no_relabeling_threshold_selection_new_inference_or_deployment_decision",
    "raw_reference_report_remains_private_not_anonymized"
  ]
}
""")


# Required benign, stored fraud. Pending counts as no decision at inspection,
# but finishing baseline pending can only INCREASE candidate-minus-baseline ND.
PENDING_REPORT = json.loads(r"""
{
  "schema": "lurebench-label-rates-v1",
  "reference_report": {
    "schema": "lurebench-label-sensitivity-v1", "task": "fraud",
    "reference_policy": "two-reviewer-agreement-v1",
    "sources": {
      "dataset_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "baseline_plan_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "baseline_outcomes_sha256":
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "candidate_plan_sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
      "candidate_outcomes_sha256":
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
      "evidence_sha256": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    },
    "review_coverage": {
      "records": 1, "agreed_benign": 1, "agreed_fraud": 0,
      "disagreed": 0, "uncertain": 0, "unreviewed": 0,
      "pairs": {
        "benign/benign": 1, "benign/fraud": 0,
        "benign/uncertain": 0, "benign/unreviewed": 0,
        "fraud/benign": 0, "fraud/fraud": 0,
        "fraud/uncertain": 0, "fraud/unreviewed": 0,
        "uncertain/benign": 0, "uncertain/fraud": 0,
        "uncertain/uncertain": 0, "uncertain/unreviewed": 0,
        "unreviewed/benign": 0, "unreviewed/fraud": 0,
        "unreviewed/uncertain": 0, "unreviewed/unreviewed": 0
      }
    },
    "analysis": {
      "schema": "lurebench-label-sensitivity-analysis-v1",
      "records": 1, "trials_per_record": 4, "total_observations_per_system": 4,
      "outcomes": {
        "baseline": {"positive": 0, "negative": 1, "abstained": 1, "error": 0, "pending": 2},
        "candidate": {"positive": 1, "negative": 0, "abstained": 1, "error": 2, "pending": 0}
      },
      "original": {"correct": 1, "wrong": -1},
      "observed": {
        "correct": {"lower": -1, "upper": -1, "direction": "decreased"},
        "wrong": {"lower": 1, "upper": 1, "direction": "increased"}
      },
      "completion": {
        "correct": {"lower": -3, "upper": -1, "direction": "decreased"},
        "wrong": {"lower": -1, "upper": 1, "direction": "unresolved"}
      },
      "cases": [{
        "id": "baseline-pending", "original_label": 1, "allowed_labels": [0],
        "baseline": {"positive": 0, "negative": 1, "abstained": 1, "error": 0, "pending": 2},
        "candidate": {"positive": 1, "negative": 0, "abstained": 1, "error": 2, "pending": 0},
        "original": {"correct": 1, "wrong": -1},
        "observed": {
          "correct": {"lower": -1, "upper": -1, "direction": "decreased"},
          "wrong": {"lower": 1, "upper": 1, "direction": "increased"}
        },
        "completion": {
          "correct": {"lower": -3, "upper": -1, "direction": "decreased"},
          "wrong": {"lower": -1, "upper": 1, "direction": "unresolved"}
        }
      }]
    },
    "limitations": [
      "finite_reference_sensitivity_not_confidence_intervals_or_population_inference",
      "reviewer_agreement_is_a_working_assumption_not_authenticated_truth",
      "one_reference_per_case_shared_across_systems_and_trials",
      "pending_completion_bounds_are_marginal_not_joint_or_paired_randomness",
      "raw_identifiers_counts_and_hashes_are_private_not_anonymized",
      "source_replay_is_not_execution_authentication_or_deployment_approval",
      "no_relabeling_calibration_threshold_selection_or_new_model_calls",
      "trusted_quiescent_inputs_not_atomic_capture_or_hostile_filesystem_safety"
    ]
  },
  "analysis": {
    "schema": "lurebench-label-rates-analysis-v1",
    "records": 1, "trials_per_record": 4, "total_observations_per_system": 4,
    "denominator_policy": "all_scheduled_slots_in_nonempty_reference_class",
    "metrics": {
      "false_positive_response": {
        "reference_label": 0, "outcome": "positive",
        "class_records": {"required": 1, "optional": 0, "excluded": 0},
        "class_presence": "always_present", "original": null,
        "observed": {
          "lower": {"numerator": 1, "denominator": 4},
          "upper": {"numerator": 1, "denominator": 4}, "direction": "increased"
        },
        "completion": {
          "lower": {"numerator": -1, "denominator": 4},
          "upper": {"numerator": 1, "denominator": 4}, "direction": "unresolved"
        }
      },
      "false_negative_response": {
        "reference_label": 1, "outcome": "negative",
        "class_records": {"required": 0, "optional": 0, "excluded": 1},
        "class_presence": "always_absent", "original": {"numerator": -1, "denominator": 4},
        "observed": {"lower": null, "upper": null, "direction": "undefined"},
        "completion": {"lower": null, "upper": null, "direction": "undefined"}
      },
      "benign_no_decision": {
        "reference_label": 0, "outcome": "no_decision",
        "class_records": {"required": 1, "optional": 0, "excluded": 0},
        "class_presence": "always_present", "original": null,
        "observed": {
          "lower": {"numerator": 0, "denominator": 4},
          "upper": {"numerator": 0, "denominator": 4}, "direction": "unchanged"
        },
        "completion": {
          "lower": {"numerator": 0, "denominator": 4},
          "upper": {"numerator": 2, "denominator": 4}, "direction": "unresolved"
        }
      },
      "fraud_no_decision": {
        "reference_label": 1, "outcome": "no_decision",
        "class_records": {"required": 0, "optional": 0, "excluded": 1},
        "class_presence": "always_absent", "original": {"numerator": 0, "denominator": 4},
        "observed": {"lower": null, "upper": null, "direction": "undefined"},
        "completion": {"lower": null, "upper": null, "direction": "undefined"}
      }
    }
  },
  "limitations": [
    "finite_reference_rate_sensitivity_not_confidence_or_population_inference",
    "same_reference_class_and_denominator_for_both_systems",
    "all_scheduled_slots_not_answered_only_confusion_matrix_rates",
    "undefined_reference_classes_are_not_zero_rates",
    "metric_reference_and_completion_extrema_are_marginal_not_joint",
    "reviewer_agreement_and_supplied_outcomes_are_not_authenticated_truth",
    "no_relabeling_threshold_selection_new_inference_or_deployment_decision",
    "raw_reference_report_remains_private_not_anonymized"
  ]
}
""")


LITERALS = [COUPLED_REPORT, AMBIGUOUS_REPORT, PENDING_REPORT]
LITERAL_IDS = ["coupled-three-case", "ambiguous-singleton", "pending-fixed-benign"]
METRICS = (
    "false_positive_response", "false_negative_response",
    "benign_no_decision", "fraud_no_decision",
)


def _wire(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _walk(value, path=()):
    yield path, value
    if type(value) is dict:
        for key, item in value.items():
            yield from _walk(item, (*path, key))
    elif type(value) is list:
        for index, item in enumerate(value):
            yield from _walk(item, (*path, index))


def _at(value, path):
    for key in path:
        value = value[key]
    return value


def _replace(value, path, replacement):
    _at(value, path[:-1])[path[-1]] = replacement


def _path_id(path):
    return "/".join(map(str, path)) or "report"


OBJECT_PATHS = [path for path, value in _walk(COUPLED_REPORT) if type(value) is dict]
INTEGER_PATHS = [path for path, value in _walk(COUPLED_REPORT) if type(value) is int]
FIELD_PATHS = [(*path, key) for path in OBJECT_PATHS for key in _at(COUPLED_REPORT, path)]
RATE_LEAF_PATHS = [
    path for path, value in _walk(COUPLED_REPORT)
    if path[:2] == ("analysis", "metrics") and type(value) in (int, str)
]


@pytest.fixture
def report():
    return copy.deepcopy(COUPLED_REPORT)


@pytest.mark.parametrize("literal", LITERALS, ids=LITERAL_IDS)
def test_literal_nested_old_v1_report_is_valid_independently(literal):
    reference = literal["reference_report"]
    result = validate_label_sensitivity_report(_wire(reference))
    assert result["records"] == reference["analysis"]["records"]
    assert result["status"] == "reported_unverified"


@pytest.mark.parametrize("literal", LITERALS, ids=LITERAL_IDS)
def test_literal_full_report_has_exact_unverified_inspection(literal):
    raw = _wire(literal)
    result = validate_label_rates_report(raw)
    assert result == {
        "schema": "lurescope-label-rates-inspection-v1",
        "status": "reported_unverified",
        "source_verified": False,
        "records": literal["analysis"]["records"],
        "analysis": literal["analysis"],
        "review_coverage": literal["reference_report"]["review_coverage"],
    }
    assert result["source_verified"] is False
    assert tuple(result["analysis"]["metrics"]) == METRICS
    assert _wire(literal) == raw
    result["analysis"]["metrics"]["false_positive_response"]["class_records"]["required"] = 999
    result["review_coverage"]["pairs"]["benign/benign"] = 999
    repeated = validate_label_rates_report(raw)
    assert repeated["analysis"] == literal["analysis"]
    assert repeated["review_coverage"] == literal["reference_report"]["review_coverage"]


def test_same_nonempty_subset_controls_both_numerator_and_denominator(report):
    metrics = validate_label_rates_report(_wire(report))["analysis"]["metrics"]
    assert metrics["false_positive_response"]["observed"] == {
        "lower": {"numerator": -3, "denominator": 4},
        "upper": {"numerator": 1, "denominator": 4}, "direction": "unresolved",
    }
    assert metrics["false_positive_response"]["original"] is None
    assert metrics["false_positive_response"]["class_presence"] == "always_present"
    assert metrics["false_negative_response"]["class_presence"] == "sometimes_absent"


def test_singleton_conditional_directions_are_not_universal_or_joint():
    metrics = validate_label_rates_report(_wire(AMBIGUOUS_REPORT))["analysis"]["metrics"]
    assert all(metric["class_presence"] == "sometimes_absent" for metric in metrics.values())
    assert metrics["false_positive_response"]["observed"] == {
        "lower": {"numerator": 2, "denominator": 2},
        "upper": {"numerator": 2, "denominator": 2}, "direction": "increased",
    }
    assert metrics["false_negative_response"]["observed"] == {
        "lower": {"numerator": -2, "denominator": 2},
        "upper": {"numerator": -2, "denominator": 2}, "direction": "decreased",
    }


def test_original_class_is_independent_of_allowed_class_presence():
    metrics = validate_label_rates_report(_wire(PENDING_REPORT))["analysis"]["metrics"]
    assert metrics["false_positive_response"]["original"] is None
    assert metrics["false_positive_response"]["class_presence"] == "always_present"
    assert metrics["false_negative_response"]["original"] == {"numerator": -1, "denominator": 4}
    assert metrics["false_negative_response"]["class_presence"] == "always_absent"
    assert metrics["false_negative_response"]["observed"] == {
        "lower": None, "upper": None, "direction": "undefined",
    }


@pytest.mark.parametrize("reverse", [False, True], ids=["baseline-pending", "candidate-pending"])
def test_pending_has_opposite_completion_effect_on_responses_and_no_decision(reverse):
    report = copy.deepcopy(PENDING_REPORT)
    metrics = report["analysis"]["metrics"]
    if reverse:
        old = report["reference_report"]["analysis"]
        for owner in (old["outcomes"], old["cases"][0]):
            owner["baseline"], owner["candidate"] = owner["candidate"], owner["baseline"]
        for owner in (old, old["cases"][0]):
            owner["original"] = {"correct": -1, "wrong": 1}
            owner["observed"] = {
                "correct": {"lower": 1, "upper": 1, "direction": "increased"},
                "wrong": {"lower": -1, "upper": -1, "direction": "decreased"},
            }
            owner["completion"] = {
                "correct": {"lower": 1, "upper": 3, "direction": "increased"},
                "wrong": {"lower": -1, "upper": 1, "direction": "unresolved"},
            }
        metrics["false_positive_response"]["observed"] = {
            "lower": {"numerator": -1, "denominator": 4},
            "upper": {"numerator": -1, "denominator": 4}, "direction": "decreased",
        }
        metrics["false_negative_response"]["original"] = {"numerator": 1, "denominator": 4}
        metrics["benign_no_decision"]["completion"] = {
            "lower": {"numerator": -2, "denominator": 4},
            "upper": {"numerator": 0, "denominator": 4}, "direction": "unresolved",
        }
    result = validate_label_rates_report(_wire(report))
    assert result["analysis"] == report["analysis"]
    assert result["analysis"]["metrics"]["benign_no_decision"]["observed"] == {
        "lower": {"numerator": 0, "denominator": 4},
        "upper": {"numerator": 0, "denominator": 4}, "direction": "unchanged",
    }


@pytest.fixture
def tied_nonzero_report(report):
    """All three literal count contrasts are -1 positive, +1 negative per two slots."""
    old = report["reference_report"]["analysis"]
    old["outcomes"] = {
        "baseline": {"positive": 3, "negative": 3, "abstained": 0, "error": 0, "pending": 0},
        "candidate": {"positive": 0, "negative": 6, "abstained": 0, "error": 0, "pending": 0},
    }
    old["original"] = {"correct": -3, "wrong": 3}
    for mode in ("observed", "completion"):
        old[mode] = {
            "correct": {"lower": -1, "upper": 3, "direction": "unresolved"},
            "wrong": {"lower": -3, "upper": 1, "direction": "unresolved"},
        }
    for case in old["cases"][1:]:
        case["baseline"] = {
            "positive": 1, "negative": 1, "abstained": 0, "error": 0, "pending": 0,
        }
        case["candidate"] = {
            "positive": 0, "negative": 2, "abstained": 0, "error": 0, "pending": 0,
        }
        case["original"] = {"correct": -1, "wrong": 1}
        for mode in ("observed", "completion"):
            case[mode] = {
                "correct": {"lower": -1, "upper": 1, "direction": "unresolved"},
                "wrong": {"lower": -1, "upper": 1, "direction": "unresolved"},
            }
    metrics = report["analysis"]["metrics"]
    metrics["false_negative_response"]["original"] = {"numerator": 3, "denominator": 6}
    for mode in ("observed", "completion"):
        metrics["false_positive_response"][mode] = {
            "lower": {"numerator": -1, "denominator": 2},
            "upper": {"numerator": -1, "denominator": 2}, "direction": "decreased",
        }
        metrics["false_negative_response"][mode] = {
            "lower": {"numerator": 1, "denominator": 2},
            "upper": {"numerator": 1, "denominator": 2}, "direction": "increased",
        }
    return report


def test_nonzero_ties_and_original_use_different_denominator_rules(tied_nonzero_report):
    result = validate_label_rates_report(_wire(tied_nonzero_report))
    assert result["analysis"] == tied_nonzero_report["analysis"]
    metrics = result["analysis"]["metrics"]
    assert metrics["false_positive_response"]["observed"]["lower"] == {
        "numerator": -1, "denominator": 2,
    }
    assert metrics["false_negative_response"]["observed"]["lower"] == {
        "numerator": 1, "denominator": 2,
    }
    assert metrics["false_negative_response"]["original"] == {"numerator": 3, "denominator": 6}


@pytest.mark.parametrize("metric,numerator", [
    ("false_positive_response", -2), ("false_negative_response", 2),
])
@pytest.mark.parametrize("mode", ["observed", "completion"])
@pytest.mark.parametrize("edge", ["lower", "upper"])
def test_nonzero_equal_ratio_with_larger_valid_denominator_is_not_canonical(
    tied_nonzero_report, metric, numerator, mode, edge,
):
    tied_nonzero_report["analysis"]["metrics"][metric][mode][edge] = {
        "numerator": numerator, "denominator": 4,
    }
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(tied_nonzero_report))


def test_original_unreduced_counts_cannot_be_replaced_by_equal_valid_rate(tied_nonzero_report):
    tied_nonzero_report["analysis"]["metrics"]["false_negative_response"]["original"] = {
        "numerator": 1, "denominator": 2,
    }
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(tied_nonzero_report))


def test_completion_reduction_cannot_discard_the_scheduled_trial_denominator():
    report = copy.deepcopy(PENDING_REPORT)
    # Reducing 2/4 to 1/2 discards the four-trial scheduled denominator.
    report["analysis"]["metrics"]["benign_no_decision"]["completion"]["upper"] = {
        "numerator": 1, "denominator": 2,
    }
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("outcome", ["abstained", "error", "pending"])
@pytest.mark.parametrize("reverse", [False, True], ids=["more-no-decision", "less-no-decision"])
def test_no_decision_is_not_a_successful_negative_and_pending_is_not_completed(outcome, reverse):
    report = copy.deepcopy(AMBIGUOUS_REPORT)
    old = report["reference_report"]["analysis"]
    # Outcome vectors and expected endpoint tables are literal, not calculated.
    nonresponse = {
        "abstained": {"positive": 0, "negative": 0, "abstained": 2, "error": 0, "pending": 0},
        "error": {"positive": 0, "negative": 0, "abstained": 0, "error": 2, "pending": 0},
        "pending": {"positive": 0, "negative": 0, "abstained": 0, "error": 0, "pending": 2},
    }[outcome]
    negative = {"positive": 0, "negative": 2, "abstained": 0, "error": 0, "pending": 0}
    for owner in (old["outcomes"], old["cases"][0]):
        owner["baseline"] = copy.deepcopy(nonresponse if reverse else negative)
        owner["candidate"] = copy.deepcopy(negative if reverse else nonresponse)
    for owner in (old, old["cases"][0]):
        owner["original"] = {"correct": 0, "wrong": 2 if reverse else -2}
        owner["observed"] = {
            "correct": {"lower": 0, "upper": 2, "direction": "unresolved"},
            "wrong": {"lower": 0, "upper": 2, "direction": "unresolved"},
        } if reverse else {
            "correct": {"lower": -2, "upper": 0, "direction": "unresolved"},
            "wrong": {"lower": -2, "upper": 0, "direction": "unresolved"},
        }
        owner["completion"] = {
            "correct": {"lower": -2, "upper": 2, "direction": "unresolved"},
            "wrong": {"lower": -2, "upper": 2, "direction": "unresolved"},
        } if outcome == "pending" else copy.deepcopy(owner["observed"])

    zero = {
        "lower": {"numerator": 0, "denominator": 2},
        "upper": {"numerator": 0, "denominator": 2}, "direction": "unchanged",
    }
    increased = {
        "lower": {"numerator": 2, "denominator": 2},
        "upper": {"numerator": 2, "denominator": 2}, "direction": "increased",
    }
    decreased = {
        "lower": {"numerator": -2, "denominator": 2},
        "upper": {"numerator": -2, "denominator": 2}, "direction": "decreased",
    }
    nonnegative = {
        "lower": {"numerator": 0, "denominator": 2},
        "upper": {"numerator": 2, "denominator": 2}, "direction": "unresolved",
    }
    nonpositive = {
        "lower": {"numerator": -2, "denominator": 2},
        "upper": {"numerator": 0, "denominator": 2}, "direction": "unresolved",
    }
    metrics = report["analysis"]["metrics"]
    metrics["false_positive_response"]["observed"] = copy.deepcopy(zero)
    metrics["false_negative_response"]["original"] = {
        "numerator": 2 if reverse else -2, "denominator": 2,
    }
    metrics["false_negative_response"]["observed"] = copy.deepcopy(
        increased if reverse else decreased
    )
    metrics["fraud_no_decision"]["original"] = {
        "numerator": -2 if reverse else 2, "denominator": 2,
    }
    for metric in ("benign_no_decision", "fraud_no_decision"):
        metrics[metric]["observed"] = copy.deepcopy(decreased if reverse else increased)
    for metric in metrics.values():
        metric["completion"] = copy.deepcopy(metric["observed"])
    if outcome == "pending":
        metrics["false_positive_response"]["completion"] = copy.deepcopy(
            nonpositive if reverse else nonnegative
        )
        metrics["false_negative_response"]["completion"] = copy.deepcopy(
            nonnegative if reverse else nonpositive
        )
        for metric in ("benign_no_decision", "fraud_no_decision"):
            metrics[metric]["completion"] = copy.deepcopy(nonpositive if reverse else nonnegative)
    assert validate_label_rates_report(_wire(report))["analysis"] == report["analysis"]


@pytest.mark.parametrize("metric", ["benign_no_decision", "fraud_no_decision"])
@pytest.mark.parametrize("mode", ["observed", "completion"])
@pytest.mark.parametrize("edge", ["lower", "upper"])
def test_equal_ratio_ties_keep_smallest_nonempty_scheduled_denominator(report, metric, mode, edge):
    # 0/2, 0/4 and (for benign) 0/6 tie; only 0/2 is canonical.
    report["analysis"]["metrics"][metric][mode][edge] = {"numerator": 0, "denominator": 4}
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("mode", ["observed", "completion"])
@pytest.mark.parametrize("edge", ["lower", "upper"])
@pytest.mark.parametrize("metric", ["false_positive_response", "false_negative_response"])
def test_reduced_equal_rationals_are_not_the_selected_count_endpoints(metric, mode, edge):
    report = copy.deepcopy(AMBIGUOUS_REPORT)
    numerator = 1 if metric == "false_positive_response" else -1
    report["analysis"]["metrics"][metric][mode][edge] = {
        "numerator": numerator, "denominator": 1,
    }
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("mode", ["observed", "completion"])
def test_unattainable_independent_numerator_denominator_bounds_are_rejected(report, mode):
    report["analysis"]["metrics"]["false_positive_response"][mode]["lower"] = {
        "numerator": -3, "denominator": 2,
    }
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("mode", ["observed", "completion"])
def test_plausible_rational_endpoints_cannot_forge_a_confident_direction(report, mode):
    # Well-formed ratios, a valid denominator and a self-consistent direction
    # are insufficient: the nested counts actually permit both signs.
    report["analysis"]["metrics"]["false_positive_response"][mode] = {
        "lower": {"numerator": 1, "denominator": 4},
        "upper": {"numerator": 3, "denominator": 4}, "direction": "increased",
    }
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("metric", METRICS)
def test_conditional_singleton_cannot_be_claimed_always_present(metric):
    report = copy.deepcopy(AMBIGUOUS_REPORT)
    report["analysis"]["metrics"][metric]["class_presence"] = "always_present"
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("metric", ["false_positive_response", "benign_no_decision"])
def test_original_empty_class_cannot_be_encoded_as_zero_rate(report, metric):
    report["analysis"]["metrics"][metric]["original"] = {"numerator": 0, "denominator": 2}
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("metric", ["false_negative_response", "fraud_no_decision"])
def test_defined_original_cannot_be_dropped_when_allowed_class_is_absent(metric):
    report = copy.deepcopy(PENDING_REPORT)
    report["analysis"]["metrics"][metric]["original"] = None
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("metric", METRICS)
@pytest.mark.parametrize("mode", ["observed", "completion"])
@pytest.mark.parametrize("edge", ["lower", "upper"])
def test_sometimes_absent_class_still_requires_both_conditional_endpoints(metric, mode, edge):
    report = copy.deepcopy(AMBIGUOUS_REPORT)
    report["analysis"]["metrics"][metric][mode][edge] = None
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("metric", ["false_negative_response", "fraud_no_decision"])
@pytest.mark.parametrize("mode", ["observed", "completion"])
def test_always_absent_bounds_cannot_be_forged_as_zero_rates(metric, mode):
    report = copy.deepcopy(PENDING_REPORT)
    report["analysis"]["metrics"][metric][mode] = {
        "lower": {"numerator": 0, "denominator": 4},
        "upper": {"numerator": 0, "denominator": 4}, "direction": "unchanged",
    }
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("literal", LITERALS, ids=LITERAL_IDS)
def test_encoding_order_case_order_and_unbound_hashes_do_not_claim_source_verification(literal):
    report = copy.deepcopy(literal)
    expected = validate_label_rates_report(_wire(report))
    reference = report["reference_report"]
    reference["analysis"]["cases"].reverse()
    reference["sources"] = dict.fromkeys(reversed(reference["sources"]), "0" * 64)
    raw = b" \n" + json.dumps(report, sort_keys=True, indent=2).encode() + b"\r\n"
    assert validate_label_rates_report(raw) == expected


@pytest.mark.parametrize("path", RATE_LEAF_PATHS, ids=_path_id)
def test_every_derived_rate_scalar_is_independently_recomputed(report, path):
    original = _at(report, path)
    forged = original + 1 if type(original) is int else "contradictory-value"
    _replace(report, path, forged)
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("path", OBJECT_PATHS, ids=_path_id)
def test_unknown_fields_are_rejected_at_every_new_and_nested_object(report, path):
    _at(report, path)["confidence"] = "unsupported certainty claim"
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("path", FIELD_PATHS, ids=_path_id)
def test_every_new_and_nested_required_field_is_mandatory(report, path):
    del _at(report, path[:-1])[path[-1]]
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("path", OBJECT_PATHS, ids=_path_id)
def test_duplicate_keys_are_rejected_in_every_new_and_nested_object(report, path):
    target = _at(report, path)
    key = next(iter(target))
    duplicate = _wire({key: target[key]})[:-1] + b"," + _wire(target)[1:]
    if path:
        _replace(report, path, "duplicate-marker")
        raw = _wire(report).replace(_wire("duplicate-marker"), duplicate, 1)
    else:
        raw = duplicate
    with pytest.raises(ValueError):
        validate_label_rates_report(raw)


@pytest.mark.parametrize("path", INTEGER_PATHS, ids=_path_id)
@pytest.mark.parametrize("kind", ["bool", "float", "string", "null"])
def test_all_new_and_nested_integer_fields_reject_coercion(report, path, kind):
    original = _at(report, path)
    replacement = {
        "bool": bool(original), "float": float(original), "string": str(original), "null": None,
    }[kind]
    _replace(report, path, replacement)
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("scope", [(), ("reference_report",)])
@pytest.mark.parametrize("mutation", ["missing", "extra", "reversed", "duplicate", "string"])
def test_limitations_are_exact_ordered_and_do_not_allow_confidence_claims(report, scope, mutation):
    owner = _at(report, scope)
    limits = owner["limitations"]
    if mutation == "missing":
        limits.pop()
    elif mutation == "extra":
        limits.append("confidence_interval_95_percent_deployment_approved")
    elif mutation == "reversed":
        limits.reverse()
    elif mutation == "duplicate":
        limits[-1] = limits[0]
    else:
        owner["limitations"] = " ".join(limits)
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("value", [0, -2, 1, 3, 50001, 100000])
def test_endpoint_denominator_is_positive_bounded_and_a_scheduled_class_size(report, value):
    report["analysis"]["metrics"]["false_positive_response"]["observed"]["lower"][
        "denominator"
    ] = value
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("key,value", [
    ("records", 0), ("records", 10001), ("trials_per_record", 0),
    ("trials_per_record", 101), ("total_observations_per_system", 50001),
])
@pytest.mark.parametrize("scope", [(), ("reference_report",)])
def test_declared_cohort_limits_are_enforced(report, key, value, scope):
    _at(report, scope)["analysis"][key] = value
    with pytest.raises(ValueError):
        validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("raw", [
    b"", b" ", b"\xff", b"\xef\xbb\xbf{}", b"{", b"{}{}", b"{} trailing",
    b"null", b"true", b"0", b"[]", b'"report"', b'{"x":1,}',
    b'{"x":NaN}', b'{"x":Infinity}', b'{"x":-Infinity}', b'{"x":1e999}',
    b"[" * 200 + b"0" + b"]" * 200, b'{"x":' + b"9" * 5000 + b"}",
])
def test_malformed_nonobject_or_nonfinite_json_is_rejected(raw):
    with pytest.raises(ValueError):
        validate_label_rates_report(raw)


@pytest.mark.parametrize("kind", ["text", "bytearray", "memoryview", "dict", "none"])
def test_whole_document_intake_requires_actual_bytes(report, kind):
    raw = _wire(report)
    value = {
        "text": raw.decode(), "bytearray": bytearray(raw), "memoryview": memoryview(raw),
        "dict": report, "none": None,
    }[kind]
    with pytest.raises(ValueError):
        validate_label_rates_report(value)


@pytest.mark.parametrize("encoding", ["utf-16", "utf-32"])
def test_intake_requires_utf8(report, encoding):
    with pytest.raises(ValueError):
        validate_label_rates_report(json.dumps(report).encode(encoding))


def test_exact_eight_mib_intake_limit_counts_outer_document_whitespace(report):
    raw = _wire(report)
    padded = raw + b" " * (8 * 1024 * 1024 - len(raw))
    assert len(padded) == 8 * 1024 * 1024
    assert validate_label_rates_report(padded)["records"] == 3
    with pytest.raises(ValueError):
        validate_label_rates_report(padded + b" ")


def test_consumer_import_and_inspection_never_import_producer_or_run_io(report):
    # Fresh process: neither pre-imported producer modules nor pytest plugins
    # can hide a runtime dependency. Load code first, then forbid all I/O.
    script = r"""
import importlib.abc
import json
import sys

class NoProducer(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'lurebench' or fullname.startswith('lurebench.'):
            raise AssertionError('producer import attempted')
        return None

sys.meta_path.insert(0, NoProducer())
from lurescope.label_rates import validate_label_rates_report
raw = sys.stdin.buffer.read()

def forbid_io(event, arguments):
    if event == 'open' or event.startswith(('socket.', 'subprocess.', 'os.system', 'os.spawn')):
        raise AssertionError('inspection attempted external I/O')

sys.addaudithook(forbid_io)
result = validate_label_rates_report(raw)
assert not any(name == 'lurebench' or name.startswith('lurebench.') for name in sys.modules)
print(json.dumps(result))
"""
    completed = subprocess.run(
        [sys.executable, "-c", script], input=_wire(report), capture_output=True,
        cwd=Path(__file__).resolve().parents[1], timeout=15, check=True,
    )
    assert json.loads(completed.stdout) == validate_label_rates_report(_wire(report))


@pytest.mark.parametrize("literal", LITERALS, ids=LITERAL_IDS)
def test_cli_inspects_literal_report_without_modifying_it_or_emitting_private_cases(
    literal, tmp_path, capsys,
):
    from lurescope.cli import main

    path = tmp_path / "private-literal-rates.json"
    raw = _wire(literal)
    path.write_bytes(raw)
    before = path.stat()
    assert main(["inspect-label-rates", str(path)]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out) == validate_label_rates_report(raw)
    assert path.read_bytes() == raw
    assert path.stat().st_mtime_ns == before.st_mtime_ns
    assert str(path) not in captured.out + captured.err
    assert "reference_report" not in captured.out
    for case in literal["reference_report"]["analysis"]["cases"]:
        assert case["id"] not in captured.out + captured.err


def test_cli_rejects_forged_confidence_without_leaking_contents(report, tmp_path, capsys):
    from lurescope.cli import main

    path = tmp_path / "secret-private-rates.json"
    report["confidence"] = "secret-message-must-not-appear"
    raw = _wire(report)
    path.write_bytes(raw)
    assert main(["inspect-label-rates", str(path)]) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert str(path) not in captured.err
    assert "secret-message-must-not-appear" not in captured.err
    assert path.read_bytes() == raw
