"""Offline comparison of two retained review logs; never adjudicate automatically."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .integrations import MAX_MANIFEST_BYTES
from .local_io import read_regular_file
from .shadow import (
    ANALYST_LABELS,
    MAX_LABEL_BYTES,
    _write_new,
    parse_analyst_labels,
    parse_bound_shadow_manifest,
    parse_shadow_run,
)

REPORT_SCHEMA = "https://github.com/immu4989/lurescope/spec/label-comparison/v1"
QUEUE_SCHEMA = "https://github.com/immu4989/lurescope/spec/label-review-queue/v1"
LABEL_ORDER = (*ANALYST_LABELS, "missing")
MAX_RESULT_BYTES = 1024 * 1024
LIMITATIONS = [
    "matching_labels_do_not_establish_correctness",
    "reviewer_identity_independence_and_blinding_not_verified",
    "latest_revision_is_physical_log_order_not_authenticated_time",
    "hashes_do_not_authenticate_sources_or_preregistration",
    "no_automatic_adjudication_or_changes_to_pilot_labels",
    "case_ids_and_small_aggregate_counts_remain_sensitive",
    "no_population_inference_or_deployment_approval",
]


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _encode(value: dict) -> bytes:
    return (
        json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    ).encode()


def _ratio(numerator: int, denominator: int) -> dict:
    return {
        "numerator": numerator,
        "denominator": denominator,
        "value": numerator / denominator if denominator else None,
    }


def build_label_comparison(bundle: Path, first: Path, second: Path) -> tuple[dict, dict]:
    """Read bounded sources once; derive a complete matrix and human review queue.

    All hashes refer to the same buffers that were parsed. There is no atomic
    cross-file snapshot: callers must protect ancestors and stop concurrent
    writers. The source bundle and both logs are never changed.
    """
    bundle = Path(bundle)
    sources = {}
    for name, path, maximum, allow_empty in (
        ("run", bundle / "shadow-run.json", 2 * 1024 * 1024, False),
        ("summary", bundle / "summary.json", 2 * 1024 * 1024, False),
        ("manifest", bundle / "manifest.jsonl", MAX_MANIFEST_BYTES, False),
        ("first_review", Path(first), MAX_LABEL_BYTES, True),
        ("second_review", Path(second), MAX_LABEL_BYTES, True),
    ):
        sources[name] = read_regular_file(
            path,
            maximum=maximum,
            label="label comparison source",
            allow_empty=allow_empty,
        )
    run = parse_shadow_run(sources["run"])
    entries = parse_bound_shadow_manifest(sources["manifest"], sources["summary"], run)
    cases = sorted(entry["case_id"] for entry in entries if entry["status"] == "processed")
    allowed = set(cases)
    first_events, first_latest = parse_analyst_labels(
        sources["first_review"], allowed_case_ids=allowed
    )
    second_events, second_latest = parse_analyst_labels(
        sources["second_review"], allowed_case_ids=allowed
    )
    matrix = {row: {column: 0 for column in LABEL_ORDER} for row in LABEL_ORDER}
    queued = []
    for case_id in cases:
        a = first_latest.get(case_id, {}).get("label", "missing")
        b = second_latest.get(case_id, {}).get("label", "missing")
        matrix[a][b] += 1
        reasons = []
        if a == "missing":
            reasons.append("first_review_missing")
        if b == "missing":
            reasons.append("second_review_missing")
        if a == "uncertain":
            reasons.append("first_review_uncertain")
        if b == "uncertain":
            reasons.append("second_review_uncertain")
        if a != "missing" and b != "missing" and a != b:
            reasons.append("labels_disagree")
        if reasons:
            queued.append(
                {
                    "case_id": case_id,
                    "first_label": None if a == "missing" else a,
                    "second_label": None if b == "missing" else b,
                    "reasons": reasons,
                }
            )

    both = sum(matrix[a][b] for a in ANALYST_LABELS for b in ANALYST_LABELS)
    binary = sum(matrix[a][b] for a in ("fraud", "benign") for b in ("fraud", "benign"))
    binary_match = matrix["fraud"]["fraud"] + matrix["benign"]["benign"]
    missing = len(cases) - both
    state = (
        "not_evaluable"
        if not cases
        else "incomplete"
        if missing
        else "needs_adjudication"
        if queued
        else "concordant"
    )
    report = {
        "schema": REPORT_SCHEMA,
        "schema_version": 1,
        "state": state,
        "source_sha256": {name: _digest(raw) for name, raw in sources.items()},
        "cohort": {
            "processed": len(cases),
            "failed": len(entries) - len(cases),
            "unique_inputs": len(entries),
        },
        "review_logs": {
            "first": {
                "events": len(first_events),
                "revisions": len(first_events) - len(first_latest),
            },
            "second": {
                "events": len(second_events),
                "revisions": len(second_events) - len(second_latest),
            },
            "identical_bytes": sources["first_review"] == sources["second_review"],
        },
        "coverage": {
            "first_reviewed": len(first_latest),
            "second_reviewed": len(second_latest),
            "both_reviewed": both,
            "only_first": len(first_latest) - both,
            "only_second": len(second_latest) - both,
            "neither": matrix["missing"]["missing"],
        },
        "comparison": {
            "matrix": matrix,
            "matrix_rows": "first_review",
            "matrix_columns": "second_review",
            "binary_pairs": binary,
            "binary_disagreements": binary - binary_match,
            "pairs_with_uncertainty": both - binary,
            "matching_label_fraction": _ratio(
                sum(matrix[label][label] for label in ANALYST_LABELS), both
            ),
            "matching_binary_label_fraction": _ratio(binary_match, binary),
            "cases_missing_review": missing,
            "cases_requiring_review": len(queued),
        },
        "limitations": list(LIMITATIONS),
    }
    queue = {
        "schema": QUEUE_SCHEMA,
        "schema_version": 1,
        "comparison_sha256": _digest(_encode(report)),
        "cases": queued,
    }
    if max(len(_encode(report)), len(_encode(queue))) > MAX_RESULT_BYTES:
        raise ValueError("label comparison exceeds its output bound")
    return report, queue


def write_label_comparison(bundle: Path, first: Path, second: Path, output: Path) -> dict:
    """Create a new private directory after admission; never overwrite evidence."""
    report, queue = build_label_comparison(bundle, first, second)
    output = Path(output)
    if output.is_symlink() or output.parent.is_symlink():
        raise ValueError("label comparison output must not be a symlink")
    output.mkdir(mode=0o700)
    _write_new(output / "comparison.json", _encode(report))
    _write_new(output / "review-queue.json", _encode(queue))
    return report


def verify_label_comparison(bundle: Path, first: Path, second: Path, output: Path) -> dict:
    """Read-only byte-exact replay; a matching nonpassing report is reproducible."""
    report, queue = build_label_comparison(bundle, first, second)
    actual = [
        read_regular_file(
            Path(output) / name, maximum=MAX_RESULT_BYTES, label="label comparison artifact"
        )
        for name in ("comparison.json", "review-queue.json")
    ]
    report_matches, queue_matches = actual[0] == _encode(report), actual[1] == _encode(queue)
    return {
        "matches_replay": report_matches and queue_matches,
        "comparison_matches": report_matches,
        "queue_matches": queue_matches,
        "reproduced_state": report["state"],
    }
