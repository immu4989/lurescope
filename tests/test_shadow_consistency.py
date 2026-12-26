"""Cross-check saved Shadow evidence using offline, synthetic mailbox exports."""

import hashlib
import json

import pytest
from policy_fixtures import write_policy
from test_defender import _fixture
from test_label_review import cohort

from lurescope.integrations import parse_inbox_manifest
from lurescope.proof import generate_keypair
from lurescope.shadow import parse_bound_shadow_manifest, parse_shadow_run, run_shadow_inbox


def _generate(root, *, policy=None, **options):
    _, messages = _fixture(root)
    (messages / "04-empty.eml").write_bytes(b"From: nobody@example.invalid\n\n")
    # All Maildir candidates are duplicates, so this source has no unique bucket.
    maildir = root / "Maildir"
    (maildir / "cur").mkdir(parents=True)
    (maildir / "new").mkdir()
    (maildir / "new" / "copy").write_bytes((messages / "01-fraud.eml").read_bytes())
    bundle = root / "bundle"
    with pytest.MonkeyPatch.context() as patch:
        patch.delenv("LURESCOPE_POLICY_ENFORCEMENT", raising=False)
        patch.delenv("LURESCOPE_POLICY_SHA256", raising=False)
        patch.delenv("LURESCOPE_POLICY_PATH", raising=False)
        if policy is not None:
            patch.setenv("LURESCOPE_POLICY_PATH", str(policy))
        run_shadow_inbox([messages, maildir], bundle, detector_name="heuristic-v0", **options)
    return bundle


@pytest.fixture(scope="module")
def default_bundle(tmp_path_factory):
    return _generate(tmp_path_factory.mktemp("shadow-consistency"))


@pytest.fixture(scope="module")
def signed_bundle(tmp_path_factory):
    root = tmp_path_factory.mktemp("shadow-signed")
    key = root / "private.pem"
    generate_keypair(key, root / "public.pem")
    return _generate(
        root, threshold=0.75, privacy_profile="correlatable", signing_key_pem=key.read_bytes()
    )


def _capture(bundle):
    run = parse_shadow_run((bundle / "shadow-run.json").read_bytes())
    manifest = (bundle / "manifest.jsonl").read_bytes()
    summary = (bundle / "summary.json").read_bytes()
    return run, manifest, summary


def _parse(bundle):
    run, manifest, summary = _capture(bundle)
    entries = parse_bound_shadow_manifest(manifest, summary, run)
    return json.loads(summary), [row for row in entries if row["status"] == "processed"]


def test_generated_defaults_allow_duplicate_only_sources_and_exclude_errors(default_bundle):
    run = parse_shadow_run((default_bundle / "shadow-run.json").read_bytes())
    assert run["source_type_counts"] == {"eml": 4, "maildir": 1}
    assert run["unique_source_type_counts"] == {"eml": 4}
    assert run["duplicate_count"] == 1
    summary, processed = _parse(default_bundle)
    assert len(processed) == 3
    assert summary["failed_count"] == 1
    assert [row["risk_tier"] for row in processed] == ["high", "low", "low"]
    assert summary["risk_counts"] == {"high": 1, "review": 0, "low": 2}
    assert summary["privacy_profile"] == "salted-commitment"
    assert summary["proofs_signed"] is False
    assert summary["requested_threshold"] is None
    for row in processed:
        assert row["proof"]["artifact_type"] == "statement"
        assert row["assessment"]["detector"] == summary["detector"] == "heuristic-v0"
        assert row["assessment"]["threshold_source"] == "default"
        assert row["assessment"]["threshold"] == 0.5


def test_generated_signed_nondefault_threshold(signed_bundle):
    summary, processed = _parse(signed_bundle)
    assert summary["privacy_profile"] == "correlatable"
    assert summary["proofs_signed"] is True
    assert len(processed) == 3
    for row in processed:
        assert row["proof"]["artifact_type"] == "dsse"
        assert row["assessment"]["threshold_source"] == "request"
        assert row["assessment"]["threshold"] == summary["requested_threshold"] == 0.75


def test_null_request_allows_a_validated_policy_threshold(tmp_path):
    path = tmp_path / "policy.json"
    policy = write_policy(path) | {"detector": "heuristic-v0"}
    path.write_text(json.dumps(policy), encoding="utf-8")
    summary, processed = _parse(_generate(tmp_path, policy=path))
    assert summary["requested_threshold"] is None
    assert len(processed) == 3
    for row in processed:
        assert row["assessment"]["threshold_source"] == "validated_policy"
        assert row["assessment"]["threshold"] == policy["threshold"]
        assert row["assessment"]["policy_id"] == policy["policy_id"]


def test_saved_synthetic_detector_with_explicit_default_value(tmp_path):
    bundle, *_ = cohort(tmp_path)
    summary, processed = _parse(bundle)
    assessment = processed[0]["assessment"]
    assert assessment["detector"] == summary["detector"] == "synthetic"
    assert assessment["threshold_source"] == "request"
    assert assessment["threshold"] == summary["requested_threshold"] == 0.5


@pytest.mark.parametrize("unique", [{"eml": 3, "mbox": 1}, {"eml": 2, "maildir": 2}])
def test_run_rejects_impossible_per_source_counts_despite_balanced_totals(default_bundle, unique):
    run, _, _ = _capture(default_bundle)
    assert sum(unique.values()) == run["unique_count"]
    run["unique_source_type_counts"] = unique
    with pytest.raises(ValueError, match="source"):
        parse_shadow_run(json.dumps(run).encode())


@pytest.mark.parametrize("field,value", [
    ("risk_counts", {"high": 0, "review": 1, "low": 2}),
    ("risk_counts", {"high": True, "review": 0, "low": 2}),
    ("risk_counts", {"high": 1, "review": 0, "low": 2.0}),
    ("risk_counts", {"high": 1, "low": 2}),
    ("risk_counts", {"high": 1, "review": 0, "low": 2, "error": 0}),
    ("privacy_profile", "unknown"),
    ("privacy_profile", []),
    ("detector", "tfidf-logreg"),
    ("detector", "unknown"),
    ("detector", None),
    ("proofs_signed", 0),
    ("proofs_signed", True),
    ("requested_threshold", 0.5),  # Same value, but the producer used the default.
    ("requested_threshold", False),
    ("requested_threshold", "0.5"),
    ("requested_threshold", 1.1),
])
def test_rejects_inconsistent_summary_on_unchanged_manifest(default_bundle, field, value):
    run, manifest, raw = _capture(default_bundle)
    summary = json.loads(raw) | {field: value}
    with pytest.raises(ValueError):
        parse_bound_shadow_manifest(manifest, json.dumps(summary).encode(), run)


@pytest.mark.parametrize("changes", [
    {"proofs_signed": False},
    {"proofs_signed": 1},
    {"requested_threshold": 0.5},
    {"requested_threshold": None},
])
def test_rejects_contradictions_of_signed_explicit_request(signed_bundle, changes):
    run, manifest, raw = _capture(signed_bundle)
    summary = json.loads(raw) | changes
    with pytest.raises(ValueError):
        parse_bound_shadow_manifest(manifest, json.dumps(summary).encode(), run)


@pytest.mark.parametrize("detector", ["unknown", "x" * 100])
def test_all_errors_allow_historical_detector_names(tmp_path, detector):
    bundle, *_ = cohort(tmp_path, count=0, failed=1)
    run, manifest, raw = _capture(bundle)
    summary = json.loads(raw) | {"detector": detector}
    entries = parse_bound_shadow_manifest(manifest, json.dumps(summary).encode(), run)
    assert [row["status"] for row in entries] == ["error"]


@pytest.mark.parametrize("detector", [
    None, "", "   ", "x" * 101, "old\nname", "old\x7fname", "old\x85name",
])
def test_all_errors_still_require_a_valid_detector_name(tmp_path, detector):
    bundle, *_ = cohort(tmp_path, count=0, failed=1)
    run, manifest, raw = _capture(bundle)
    summary = json.loads(raw) | {"detector": detector}
    with pytest.raises(ValueError, match="detector"):
        parse_bound_shadow_manifest(manifest, json.dumps(summary).encode(), run)


@pytest.mark.parametrize("bad", ["é" * 64, "A" * 64, 1, None, ["invalid"]])
def test_malformed_manifest_digests_raise_validation_errors(default_bundle, bad):
    run, manifest, raw = _capture(default_bundle)
    summary = json.loads(raw) | {"manifest_sha256": bad}
    with pytest.raises(ValueError, match="summary digest"):
        parse_bound_shadow_manifest(manifest, json.dumps(summary).encode(), run)


def _reject_rebound(run, rows, raw, reason):
    # Isolate cross-record validation: each event is admissible and the digest is fresh.
    manifest = b"".join(json.dumps(row).encode() + b"\n" for row in rows)
    assert parse_inbox_manifest(manifest) == rows
    summary = json.loads(raw) | {"manifest_sha256": hashlib.sha256(manifest).hexdigest()}
    with pytest.raises(ValueError, match=reason):
        parse_bound_shadow_manifest(manifest, json.dumps(summary).encode(), run)


@pytest.mark.parametrize("changes,reason", [
    ({"detector": "tfidf-logreg"}, "detector"),
    ({"threshold": 0.75}, "threshold"),
    ({"threshold_source": "request"}, "threshold"),
    ({"threshold_source": "validated_policy"}, "threshold"),
    ({"policy_id": "unexpected-policy"}, "threshold"),
])
def test_rejects_one_inconsistent_later_assessment(default_bundle, changes, reason):
    run, manifest, raw = _capture(default_bundle)
    rows = parse_inbox_manifest(manifest)
    rows[2]["assessment"].update(changes)
    _reject_rebound(run, rows, raw, reason)


def test_rejects_one_unsigned_proof_among_signed_events(signed_bundle):
    run, manifest, raw = _capture(signed_bundle)
    rows = parse_inbox_manifest(manifest)
    row = rows[2]
    row["proof"].update(
        artifact_type="statement", file=f"{row['case_id']}.lureproof.json",
        signature_count=0, key_ids=[],
    )
    _reject_rebound(run, rows, raw, "sign")
