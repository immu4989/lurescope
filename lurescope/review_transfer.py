"""Check a private delivery against an independently retained manifest digest.

No producer, JSON input parser, model or network. The only permitted paths and
manifest fields are fixed here. Matching bytes do not establish report semantics.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

from .local_io import read_regular_file

LABEL_LIMITATIONS = (
    "contains_raw_messages_labels_identifiers_metadata_and_review_evidence_keep_private",
    "not_anonymized_redacted_encrypted_or_safe_for_label_withheld_evaluator_handoff",
    "hashes_and_replay_do_not_authenticate_origin_execution_or_reviewer_independence",
    "consistently_rewritten_evidence_can_pass",
    "finite_marginal_sensitivity_not_joint_or_population_inference",
    "not_adjudication_model_rerun_or_deployment_approval",
    "trusted_quiescent_filesystem_not_atomic_capture_or_crash_transaction",
    "private_mode_bits_are_not_a_full_acl_transport_or_disclosure_risk_assessment",
)
TRIAL_LIMITATIONS = (
    "contains_raw_messages_labels_identifiers_and_metadata_keep_entire_bundle_private",
    "not_anonymized_redacted_encrypted_or_safe_for_label_withheld_evaluator_handoff",
    "hashes_and_replay_are_not_source_authentication_or_proof_of_execution",
    "a_consistently_rewritten_bundle_can_pass_without_authenticating_its_claims",
    "matching_incomplete_or_failed_studies_is_not_a_performance_or_deployment_pass",
    "no_model_rerun_population_inference_fairness_or_compliance_certification",
    "trusted_quiescent_filesystem_not_atomic_capture_or_crash_transaction",
    "private_mode_bits_are_not_a_full_acl_transport_or_disclosure_risk_assessment",
)
_KINDS = ("sensitivity", "rates", "groups")
_PLAN = 64 * 1024
_PAYLOAD = 16 * 1024 * 1024
_COMMON = {
    "dataset.jsonl": 64 * 1024 * 1024,
    "baseline-plan.json": _PLAN, "baseline-outcomes.json": _PAYLOAD,
    "candidate-plan.json": _PLAN, "candidate-outcomes.json": _PAYLOAD,
    "report.json": _PAYLOAD,
}


def _manifest(root, limits):
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or root.parent.is_symlink():
        raise ValueError("expected a non-symlink review directory")
    if os.name == "posix" and info.st_mode & 0o077:
        raise ValueError("review directory must be private")
    missing = {*limits, "manifest.json"}
    with os.scandir(root) as entries:
        for entry in entries:
            if entry.name not in missing:
                raise ValueError("unexpected review entry")
            missing.remove(entry.name)
    if missing:
        raise ValueError("incomplete review directory")
    return read_regular_file(root / "manifest.json", maximum=16 * 1024, private=True,
                             allow_empty=True, label="review manifest")


def _binding(path, limit):
    # Hold at most one bounded payload at a time. In particular, never decode
    # dataset text, follow manifest-provided paths, or load report claims.
    raw = read_regular_file(path, maximum=limit, private=True, label="review payload")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _rebuild(root, limits, kind):
    fields = (
        {"schema": "lurebench-trial-review-bundle-v1",
         "profile": "operational-group-comparison-v1", "limitations": TRIAL_LIMITATIONS}
        if kind == "groups" else
        {"schema": "lurebench-label-review-bundle-v1",
         "kind": kind, "limitations": LABEL_LIMITATIONS}
    )
    fields["contains_private_source"] = True
    fields["files"] = {name: _binding(root / name, limit) for name, limit in limits.items()}
    return (json.dumps(fields, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def check_review_transfer(bundle, *, kind: str, expected_manifest_sha256: str) -> dict:
    """Check fixed byte bindings; caller must independently obtain the expected digest."""
    if type(kind) is not str or kind not in _KINDS:
        raise ValueError("unknown review kind")
    if type(expected_manifest_sha256) is not str or not re.fullmatch(
        r"[0-9a-f]{64}", expected_manifest_sha256,
    ):
        raise ValueError("expected a lowercase SHA-256 digest")
    root = Path(bundle)
    limits = {**_COMMON, **(
        {"baseline-slices.json": _PLAN, "candidate-slices.json": _PLAN}
        if kind == "groups" else {"evidence.json": _PAYLOAD}
    )}
    supplied = _manifest(root, limits)
    if hashlib.sha256(supplied).hexdigest() != expected_manifest_sha256:
        # Reject the wrong delivery before opening any payload files.
        status = "manifest_pin_mismatch"
    else:
        expected = _rebuild(root, limits, kind)
        if (_manifest(root, limits) != supplied or _rebuild(root, limits, kind) != expected
                or _manifest(root, limits) != supplied):
            raise ValueError("review transfer changed during inspection")
        status = "bytes_match" if expected == supplied else "bundle_mismatch"
    return {
        "schema": "lurescope-review-transfer-v1", "kind": kind, "status": status,
        "matches_transfer": status == "bytes_match",
        "source_replayed": False, "origin_authenticated": False,
        "limitations": [
            "requires_independently_protected_expected_manifest_digest",
            "byte_agreement_only_not_report_validation_execution_or_deployment_approval",
            "private_mode_bits_not_full_acl_or_transport_security",
            "trusted_quiescent_filesystem_not_an_atomic_snapshot",
        ],
    }


class _PrivateParser(argparse.ArgumentParser):
    def error(self, message):
        super().error("invalid review transfer arguments; see --help")


def main(argv=None):
    parser = _PrivateParser(prog="lurescope check-review-transfer", description=__doc__,
                            allow_abbrev=False)
    # Never silently accept the last of two conflicting operator expectations.
    parser.add_argument("--bundle", required=True, action="append", help="private bundle directory")
    parser.add_argument("--kind", required=True, action="append", choices=_KINDS)
    parser.add_argument("--expected-manifest-sha256", required=True, action="append",
                        help="lowercase digest retained separately from the delivered files")
    args = parser.parse_args(argv)
    if any(len(values) != 1 for values in vars(args).values()):
        parser.error("duplicate option")
    try:
        result = check_review_transfer(args.bundle[0], kind=args.kind[0],
                                       expected_manifest_sha256=args.expected_manifest_sha256[0])
    except (OSError, TypeError, ValueError, RuntimeError):
        print("! review transfer rejected: check the digest, layout, sizes and permissions",
              file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result["matches_transfer"] else 1
