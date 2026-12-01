"""Complete-cohort review accounting without deciding which reviewer is right."""

import copy
import hashlib
import itertools
import json
import os
import stat
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from lurescope import label_review as review
from lurescope.cli import main
from lurescope.inbox import INBOX_SCHEMA, INBOX_SUMMARY_SCHEMA
from lurescope.shadow import SHADOW_LABEL_SCHEMA, SHADOW_RUN_SCHEMA

WHEN = "2026-11-19T00:00:00+00:00"


def event(case_id, label, **overrides):
    value = {
        "schema": SHADOW_LABEL_SCHEMA,
        "schema_version": 1,
        "labeled_at": WHEN,
        "case_id": case_id,
        "label": label,
        "reason_code": "other",
    }
    value.update(overrides)
    return value


def write_log(path, events):
    path.write_text("".join(json.dumps(value) + "\n" for value in events))


def cohort(tmp_path, count=1, failed=1):
    bundle = tmp_path / "cohort"
    bundle.mkdir()
    ids = [f"case-{index:016x}" for index in range(count + failed)]
    entries = []
    for index, case_id in enumerate(ids):
        value = {
            "schema": INBOX_SCHEMA,
            "schema_version": 1,
            "generated_at": WHEN,
            "case_id": case_id,
            "input_index": index + 1,
            "status": "processed" if index < count else "error",
        }
        if index >= count:
            value["error_type"] = "SyntheticProcessingFailure"
        else:
            value.update(
                risk_tier="low",
                recommended_action="continue_normal_controls",
                assessment={
                    "detector": "synthetic",
                    "detector_model": "synthetic",
                    "detector_artifact_sha256": None,
                    "fraud_probability": 0.1,
                    "label": "benign",
                    "threshold": 0.5,
                    "threshold_source": "request",
                    "policy_id": None,
                    "evidence_codes": [],
                    "url_count": 0,
                    "attachment_count": 0,
                },
                resilience={
                    "clean_flagged": False,
                    "attack_count": 0,
                    "eligible_attack_count": 0,
                    "evasion_count": 0,
                    "defense_recovery_count": 0,
                },
                proof={
                    "file": f"{case_id}.lureproof.json",
                    "artifact_type": "statement",
                    "statement_sha256": "a" * 64,
                    "signature_count": 0,
                    "key_ids": [],
                },
            )
        entries.append(value)
    raw = ("\n".join(json.dumps(value) for value in entries) + "\n").encode()
    (bundle / "manifest.jsonl").write_bytes(raw)
    run = {
        "schema": SHADOW_RUN_SCHEMA,
        "schema_version": 1,
        "generated_at": WHEN,
        "candidate_count": len(ids),
        "unique_count": len(ids),
        "duplicate_count": 0,
        "source_type_counts": {"eml": len(ids)},
        "unique_source_type_counts": {"eml": len(ids)},
        "manifest": "manifest.jsonl",
        "labels": "analyst-labels.jsonl",
        "report_json": "shadow-report.json",
        "report_markdown": "shadow-report.md",
    }
    summary = {
        "schema": INBOX_SUMMARY_SCHEMA,
        "schema_version": 1,
        "generated_at": WHEN,
        "input_count": len(ids),
        "processed_count": count,
        "failed_count": failed,
        "risk_counts": {"low": count, "review": 0, "high": 0},
        "detector": "synthetic",
        "requested_threshold": 0.5,
        "privacy_profile": "salted-commitment",
        "proofs_signed": False,
        "manifest": "manifest.jsonl",
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
    }
    (bundle / "shadow-run.json").write_text(json.dumps(run))
    (bundle / "summary.json").write_text(json.dumps(summary))
    first, second = tmp_path / "first.jsonl", tmp_path / "second.jsonl"
    first.write_bytes(b"")
    second.write_bytes(b"")
    return bundle, first, second, ids


def validate_artifacts(report, queue):
    root = Path(__file__).parents[1] / "spec"
    for name, value in (("label-comparison", report), ("label-review-queue", queue)):
        schema = json.loads((root / f"{name}-v1.schema.json").read_bytes())
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema).validate(value)


@pytest.mark.parametrize(
    "a,b", list(itertools.product(("fraud", "benign", "uncertain", None), repeat=2))
)
def test_all_review_pairs_keep_missing_and_uncertain_explicit(tmp_path, a, b):
    bundle, first, second, ids = cohort(tmp_path)
    write_log(first, [event(ids[0], a)] if a else [])
    write_log(second, [event(ids[0], b)] if b else [])
    report, queue = review.build_label_comparison(bundle, first, second)
    validate_artifacts(report, queue)
    assert report["cohort"] == {"processed": 1, "failed": 1, "unique_inputs": 2}
    assert sum(sum(row.values()) for row in report["comparison"]["matrix"].values()) == 1
    assert report["comparison"]["matrix"][a or "missing"][b or "missing"] == 1
    resolved = a == b and a in {"fraud", "benign"}
    assert len(queue["cases"]) == int(not resolved)
    expected = (
        "incomplete" if None in (a, b) else "concordant" if resolved else "needs_adjudication"
    )
    assert report["state"] == expected
    if queue["cases"]:
        row = queue["cases"][0]
        assert row["case_id"] == ids[0]
        assert row["first_label"] == a and row["second_label"] == b
        assert ("labels_disagree" in row["reasons"]) == (a is not None and b is not None and a != b)
    ratio = report["comparison"]["matching_binary_label_fraction"]
    binary = a in {"fraud", "benign"} and b in {"fraud", "benign"}
    assert ratio == {
        "numerator": int(resolved),
        "denominator": int(binary),
        "value": float(resolved) if binary else None,
    }


def test_full_matrix_has_explicit_denominators_and_no_false_accuracy_claim(tmp_path):
    bundle, first, second, ids = cohort(tmp_path, count=32)
    pairs = list(itertools.product(("fraud", "benign", "uncertain", None), repeat=2)) * 2
    write_log(
        first, [event(case_id, a) for case_id, (a, b) in zip(ids[:-1], pairs, strict=True) if a]
    )
    write_log(
        second, [event(case_id, b) for case_id, (a, b) in zip(ids[:-1], pairs, strict=True) if b]
    )
    report, queue = review.build_label_comparison(bundle, first, second)
    assert all(
        count == 2 for row in report["comparison"]["matrix"].values() for count in row.values()
    )
    assert report["coverage"] == {
        "first_reviewed": 24,
        "second_reviewed": 24,
        "both_reviewed": 18,
        "only_first": 6,
        "only_second": 6,
        "neither": 2,
    }
    assert report["comparison"]["matching_label_fraction"] == {
        "numerator": 6,
        "denominator": 18,
        "value": 1 / 3,
    }
    assert report["comparison"]["matching_binary_label_fraction"] == {
        "numerator": 4,
        "denominator": 8,
        "value": 0.5,
    }
    assert report["comparison"]["binary_disagreements"] == 4
    assert report["comparison"]["pairs_with_uncertainty"] == 10
    assert report["comparison"]["cases_missing_review"] == 14
    assert len(queue["cases"]) == report["comparison"]["cases_requiring_review"] == 28
    assert "accuracy" not in json.dumps(report)
    assert "case-" not in json.dumps(report)
    assert "matching_labels_do_not_establish_correctness" in report["limitations"]


def test_zero_processed_cases_are_not_perfect_agreement(tmp_path):
    bundle, first, second, _ = cohort(tmp_path, count=0)
    report, queue = review.build_label_comparison(bundle, first, second)
    validate_artifacts(report, queue)
    assert report["state"] == "not_evaluable"
    assert report["comparison"]["matching_label_fraction"]["value"] is None
    assert queue["cases"] == []


def test_revision_order_and_identical_bytes_do_not_imply_independence(tmp_path):
    bundle, first, second, ids = cohort(tmp_path)
    write_log(
        first, [event(ids[0], "benign"), event(ids[0], "fraud", labeled_at="2000-01-01T00:00:00Z")]
    )
    second.write_bytes(first.read_bytes())
    report, queue = review.build_label_comparison(bundle, first, second)
    assert report["state"] == "concordant"
    assert report["review_logs"] == {
        "first": {"events": 2, "revisions": 1},
        "second": {"events": 2, "revisions": 1},
        "identical_bytes": True,
    }
    assert report["comparison"]["matrix"]["fraud"]["fraud"] == 1
    assert "reviewer_identity_independence_and_blinding_not_verified" in report["limitations"]
    assert queue["cases"] == []


@pytest.mark.parametrize("case", ["failed", "foreign"])
def test_reviews_must_belong_to_processed_cohort(tmp_path, case):
    bundle, first, second, ids = cohort(tmp_path)
    case_id = ids[-1] if case == "failed" else "case-ffffffffffffffff"
    write_log(first, [event(case_id, "fraud")])
    with pytest.raises(ValueError, match="unknown processed"):
        review.build_label_comparison(bundle, first, second)


@pytest.mark.parametrize(
    "mutation",
    [
        "duplicate",
        "private_key",
        "bad_version",
        "bad_label",
        "bad_reason",
        "bad_time",
        "nonfinite",
        "unicode",
    ],
)
def test_strict_logs_fail_before_output(tmp_path, mutation):
    bundle, first, second, ids = cohort(tmp_path)
    value = event(ids[0], "fraud")
    if mutation == "private_key":
        value["PRIVATE-EXAMPLE-MESSAGE"] = "sensitive"
    elif mutation == "bad_version":
        value["schema_version"] = True
    elif mutation == "bad_label":
        value["label"] = []
    elif mutation == "bad_reason":
        value["reason_code"] = {}
    elif mutation == "bad_time":
        value["labeled_at"] = "2026-01-01"
    elif mutation == "nonfinite":
        value["schema_version"] = float("inf")
    elif mutation == "unicode":
        value["label"] = "\ud800"
    raw = json.dumps(value)
    if mutation == "duplicate":
        raw = raw.replace('"label":', '"label": "benign", "label":')
    first.write_text(raw)
    output = tmp_path / "absent"
    with pytest.raises(ValueError) as error:
        review.write_label_comparison(bundle, first, second, output)
    assert "PRIVATE-EXAMPLE-MESSAGE" not in str(error.value)
    assert not output.exists()


@pytest.mark.parametrize("kind", ["missing", "symlink", "directory", "oversized", "fifo"])
def test_review_sources_are_bounded_regular_files(tmp_path, kind):
    bundle, first, second, _ = cohort(tmp_path)
    first.unlink()
    if kind == "symlink":
        first.symlink_to(second)
    elif kind == "directory":
        first.mkdir()
    elif kind == "oversized":
        with first.open("wb") as stream:
            stream.truncate(review.MAX_LABEL_BYTES + 1)
    elif kind == "fifo":
        if not hasattr(os, "mkfifo"):
            pytest.skip("FIFO unavailable")
        os.mkfifo(first)
    with pytest.raises((OSError, ValueError)):
        review.build_label_comparison(bundle, first, second)


def test_exact_buffer_binding_survives_path_replacement_during_parse(tmp_path, monkeypatch):
    bundle, first, second, ids = cohort(tmp_path)
    write_log(first, [event(ids[0], "fraud")])
    original = first.read_bytes()
    parse = review.parse_analyst_labels

    def replace_path(raw, **kwargs):
        write_log(first, [event(ids[0], "benign")])
        return parse(raw, **kwargs)

    monkeypatch.setattr(review, "parse_analyst_labels", replace_path)
    report, _ = review.build_label_comparison(bundle, first, second)
    assert report["comparison"]["matrix"]["fraud"]["missing"] == 1
    assert report["source_sha256"]["first_review"] == hashlib.sha256(original).hexdigest()
    assert report["source_sha256"]["first_review"] != hashlib.sha256(first.read_bytes()).hexdigest()


def test_private_output_and_read_only_replay_include_queue_binding(tmp_path):
    bundle, first, second, _ = cohort(tmp_path)
    sources = {p: p.read_bytes() for p in [*bundle.iterdir(), first, second]}
    output = tmp_path / "comparison"
    report = review.write_label_comparison(bundle, first, second, output)
    saved = {p: p.read_bytes() for p in output.iterdir()}
    queue = json.loads((output / "review-queue.json").read_bytes())
    assert (
        queue["comparison_sha256"]
        == hashlib.sha256((output / "comparison.json").read_bytes()).hexdigest()
    )
    assert review.verify_label_comparison(bundle, first, second, output) == {
        "matches_replay": True,
        "comparison_matches": True,
        "queue_matches": True,
        "reproduced_state": "incomplete",
    }
    assert report["state"] == "incomplete"
    assert sources == {p: p.read_bytes() for p in sources}
    assert saved == {p: p.read_bytes() for p in saved}
    if os.name == "posix":
        assert stat.S_IMODE(output.stat().st_mode) == 0o700
        assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in saved)
    with pytest.raises(FileExistsError):
        review.write_label_comparison(bundle, first, second, output)
    assert saved == {p: p.read_bytes() for p in saved}


@pytest.mark.parametrize(
    "target", ["report", "queue", "first", "second", "run", "manifest", "summary"]
)
def test_replay_detects_every_changed_source_and_output(tmp_path, target):
    bundle, first, second, _ = cohort(tmp_path)
    output = tmp_path / "comparison"
    review.write_label_comparison(bundle, first, second, output)
    paths = {
        "report": output / "comparison.json",
        "queue": output / "review-queue.json",
        "first": first,
        "second": second,
        "run": bundle / "shadow-run.json",
        "manifest": bundle / "manifest.jsonl",
        "summary": bundle / "summary.json",
    }
    path = paths[target]
    path.write_bytes(path.read_bytes() + b"\n")
    if target == "manifest":
        with pytest.raises(ValueError, match="digest"):
            review.verify_label_comparison(bundle, first, second, output)
    else:
        assert (
            review.verify_label_comparison(bundle, first, second, output)["matches_replay"] is False
        )


def test_cli_codes_distinguish_comparison_and_replay_and_redact_errors(tmp_path, capsys):
    bundle, first, second, ids = cohort(tmp_path)
    output = tmp_path / "review"
    args = [str(bundle), "--first", str(first), "--second", str(second), "--out", str(output)]
    assert main(["shadow", "compare-labels", *args]) == 1
    assert json.loads(capsys.readouterr().out)["state"] == "incomplete"
    assert main(["shadow", "verify-label-comparison", *args]) == 0
    assert json.loads(capsys.readouterr().out)["matches_replay"] is True
    saved = (output / "review-queue.json").read_bytes()
    (output / "review-queue.json").write_bytes(saved + b" ")
    assert main(["shadow", "verify-label-comparison", *args]) == 1
    capsys.readouterr()
    first.unlink()
    assert main(["shadow", "compare-labels", *args]) == 2
    captured = capsys.readouterr()
    assert str(first) not in captured.err and not captured.out
    write_log(first, [event(ids[0], "benign")])
    second.write_bytes(first.read_bytes())
    args[-1] = str(tmp_path / "complete")
    assert main(["shadow", "compare-labels", *args]) == 0
    assert json.loads(capsys.readouterr().out)["state"] == "concordant"


def test_report_and_queue_schema_disallow_coerced_claims(tmp_path):
    bundle, first, second, _ = cohort(tmp_path)
    report, queue = review.build_label_comparison(bundle, first, second)
    schema = json.loads(
        (Path(__file__).parents[1] / "spec/label-comparison-v1.schema.json").read_bytes()
    )
    validator = Draft202012Validator(schema)
    altered = copy.deepcopy(report)
    altered["coverage"]["both_reviewed"] = True
    assert not validator.is_valid(altered)
    altered = copy.deepcopy(report)
    altered["accuracy"] = 1.0
    assert not validator.is_valid(altered)
    validate_artifacts(report, queue)


@pytest.mark.parametrize("field", ["case_id", "input_index"])
def test_duplicate_cohort_identity_rejects_even_with_updated_summary(tmp_path, field):
    from lurescope.shadow import _load_bound_manifest, load_shadow_run

    bundle, first, second, _ = cohort(tmp_path)
    path = bundle / "manifest.jsonl"
    entries = [json.loads(line) for line in path.read_text().splitlines()]
    entries[1][field] = entries[0][field]
    raw = ("\n".join(json.dumps(entry) for entry in entries) + "\n").encode()
    path.write_bytes(raw)
    summary_path = bundle / "summary.json"
    summary = json.loads(summary_path.read_bytes())
    summary["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
    summary_path.write_text(json.dumps(summary))
    with pytest.raises(ValueError, match="duplicate"):
        review.build_label_comparison(bundle, first, second)
    with pytest.raises(ValueError, match="duplicate"):
        _load_bound_manifest(bundle, load_shadow_run(bundle))


def test_review_event_limit_is_enforced_before_publication(tmp_path, monkeypatch):
    import lurescope.shadow as shadow

    bundle, first, second, ids = cohort(tmp_path)
    write_log(first, [event(ids[0], "fraud"), event(ids[0], "benign")])
    monkeypatch.setattr(shadow, "MAX_LABEL_EVENTS", 1)
    output = tmp_path / "absent"
    with pytest.raises(ValueError, match="event safety limit"):
        review.write_label_comparison(bundle, first, second, output)
    assert not output.exists()


def test_result_limit_does_not_publish_a_partial_matrix(tmp_path, monkeypatch):
    bundle, first, second, _ = cohort(tmp_path)
    monkeypatch.setattr(review, "MAX_RESULT_BYTES", 64)
    output = tmp_path / "absent"
    with pytest.raises(ValueError, match="output bound"):
        review.write_label_comparison(bundle, first, second, output)
    assert not output.exists()


def test_synthetic_demo_preserves_original_pilot(tmp_path):
    import importlib.util

    script = Path(__file__).parents[1] / "scripts/run_label_review_demo.py"
    spec = importlib.util.spec_from_file_location("review_demo_test", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    output = tmp_path / "demo"
    assert module.run(output) == {
        "synthetic_only": True,
        "independent_human_reviews": False,
        "state": "incomplete",
        "cases_requiring_review": 3,
        "matches_replay": True,
    }
    with pytest.raises(FileExistsError):
        module.run(output)
