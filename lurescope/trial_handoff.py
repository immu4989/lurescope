"""Offline recipient for approved, label-withheld repeated-trial requests.

The bundled raw-text fraud detector is deterministic. Repeated local calls test
the exchange protocol, not stochastic reliability or independent executions.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

from lurebench.receipts import loads_strict_json

from .local_io import read_regular_file
from .policy import require_research_mode
from .portable_tfidf import MAX_TEXT_CHARS, detector_binding
from .regressions import _model

PROFILE = "lurescope-local-trial-handoff-v1"
MAX_BYTES = 16 * 1024 * 1024
MAX_SCORING_BYTES = 32 * 1024 * 1024
FILES = ("request.json", "response-template.json", "response.json", "run.json")
_SCORER_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
LIMITATIONS = [
    "deterministic_bundled_raw_text_fraud_detector_not_stochastic_reliability",
    "one_local_call_per_coordinate_no_score_cache_retries_or_independence_claim",
    "reverification_recomputes_local_scores_not_new_observations_or_execution_attestation",
    "unsigned_model_code_runtime_bindings_not_author_identity_or_trusted_time",
    "no_assessor_labels_or_mapping_received_but_message_text_may_reveal_them",
    "bundle_retains_unredacted_sensitive_message_text_keep_private",
    "research_mode_only_not_email_context_production_policy_or_deployment_approval",
    "raw_model_probabilities_not_calibration_or_heldout_performance_evidence",
    "ordinary_input_rereads_not_atomic_capture_or_hostile_filesystem_safety",
]


def _api():
    try:
        from lurebench import predictions, probability, trial_handoff

        functions = {
            "admit": trial_handoff.admit_trial_handoff_request,
            "encode": predictions._json_bytes,
            "write": predictions._write_new,
            "validate": probability.validate_score,
        }
        if trial_handoff.REQUEST_SCHEMA != "lurebench-trial-handoff-request-v1" or not all(
            callable(value) for value in functions.values()
        ):
            raise ImportError
        return SimpleNamespace(**functions)
    except (ImportError, AttributeError):
        raise RuntimeError(
            "trial handoff evaluation requires the matching unreleased LureBench"
        ) from None


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


def _identity(model, api):
    identity = {
        "profile": PROFILE,
        "binding": detector_binding(model),
        "scorer_sha256": _SCORER_SHA256,
    }
    detector = {"name": model.name, "context": "local-trial-handoff:" + _hash(api.encode(identity))}
    return identity, detector


def describe_evaluator():
    require_research_mode()
    api = _api()
    identity, detector = _identity(_model(), api)
    return {
        "profile": PROFILE,
        "task": "fraud",
        "detector": detector,
        "identity": identity,
        "max_text_characters": MAX_TEXT_CHARS,
        "max_scheduled_text_bytes": MAX_SCORING_BYTES,
        "limitations": list(LIMITATIONS),
    }


def _evaluate(request_raw, template_raw, api):
    request, response = api.admit(request_raw, template_raw)
    if request["task"] != "fraud":
        raise ValueError("bundled trial evaluator supports fraud only")
    texts = [row["text"] for row in request["records"]]
    if (
        any(len(text) > MAX_TEXT_CHARS for text in texts)
        or sum(len(text.encode("utf-8")) for text in texts) * request["trials"] > MAX_SCORING_BYTES
    ):
        raise ValueError("trial request exceeds total scheduled text work budget")
    model = _model()
    identity, detector = _identity(model, api)
    if request["detector"] != detector:
        raise ValueError("request does not match this exact model/code/runtime declaration")
    rows = {(row["id"], row["trial"]): row for row in response["outcomes"]}
    counts = dict.fromkeys(("scored", "error", "abstained", "pending"), 0)
    calls = 0
    for record in request["records"]:
        for trial in range(1, request["trials"] + 1):
            row = rows[record["id"], trial]
            calls += 1
            try:
                # A fresh text-only object per call; no labels, IDs or trial metadata.
                value = model.score(SimpleNamespace(text=record["text"]))
            except (ValueError, RuntimeError, ArithmeticError):
                row.update(status="error", score=None, error_code="other")
            else:
                try:
                    score = api.validate(value)
                    if score is None:
                        raise ValueError("bundled score is missing")
                except (ValueError, TypeError):
                    row.update(status="error", score=None, error_code="invalid_output")
                else:
                    row.update(status="scored", score=score, error_code=None)
            counts[row["status"]] += 1
    if _identity(model, api) != (identity, detector):
        raise ValueError("local detector binding changed during evaluation")
    response_raw = api.encode(response)
    state = "completed_with_errors" if counts["error"] else "completed"
    raw = {
        "request.json": request_raw,
        "response-template.json": template_raw,
        "response.json": response_raw,
    }
    manifest = {
        "profile": PROFILE,
        "identity": identity,
        "detector": detector,
        "state": state,
        "scoring_order": "request_record_order_then_ascending_trial",
        "scoring_calls": calls,
        "counts": counts,
        "files": {
            name: {"sha256": _hash(value), "bytes": len(value)} for name, value in raw.items()
        },
        "limitations": list(LIMITATIONS),
    }
    raw["run.json"] = api.encode(manifest)
    if len(response_raw) > MAX_BYTES or len(raw["run.json"]) > 64 * 1024:
        raise ValueError("local trial output exceeds byte limits")
    return raw, manifest


def _summary(raw, manifest):
    return {
        key: manifest[key]
        for key in (
            "profile",
            "identity",
            "detector",
            "state",
            "scoring_calls",
            "counts",
            "limitations",
        )
    } | {"run_sha256": _hash(raw["run.json"]), "response_sha256": _hash(raw["response.json"])}


def _capture_request(request, template):
    return tuple(
        read_regular_file(Path(path), maximum=MAX_BYTES, label="shared trial request")
        for path in (request, template)
    )


def run_trial_handoff(request, template, output):
    require_research_mode()
    api = _api()
    output = Path(output)
    if output.exists() or output.is_symlink():
        raise FileExistsError("trial evaluator output already exists")
    if output.parent.is_symlink() or not output.parent.is_dir():
        raise ValueError("trial evaluator output requires a trusted existing parent")
    source = _capture_request(request, template)
    raw, manifest = _evaluate(*source, api)
    if _capture_request(request, template) != source:
        raise ValueError("shared request changed while scoring")
    output.mkdir(mode=0o700)
    # Record last; initial execution does not silently perform extra replay calls.
    for name in FILES:
        api.write(output / name, raw[name])
    return _summary(raw, manifest)


def _capture_bundle(bundle):
    bundle = Path(bundle)
    if bundle.is_symlink() or not bundle.is_dir() or bundle.parent.is_symlink():
        raise ValueError("trial evaluation bundle must be a real directory")
    if os.name == "posix" and bundle.stat().st_mode & 0o077:
        raise ValueError("trial evaluation bundle must be private")
    names = set()
    for path in bundle.iterdir():
        names.add(path.name)
        if len(names) > len(FILES):
            raise ValueError("trial evaluation bundle has extra files")
    if names != set(FILES):
        raise ValueError("trial evaluation bundle is incomplete or has extra files")
    return {
        name: read_regular_file(
            bundle / name,
            maximum=64 * 1024 if name == "run.json" else MAX_BYTES,
            private=True,
            label="trial evaluation artifact",
        )
        for name in FILES
    }


def verify_trial_handoff(bundle):
    require_research_mode()
    api = _api()
    raw = _capture_bundle(bundle)
    record = loads_strict_json(raw["run.json"])
    if (
        not isinstance(record, dict)
        or record.get("profile") != PROFILE
        or set(record)
        != {
            "profile",
            "identity",
            "detector",
            "state",
            "scoring_order",
            "scoring_calls",
            "counts",
            "files",
            "limitations",
        }
    ):
        raise ValueError("unsupported local trial evaluation record")
    expected, manifest = _evaluate(raw["request.json"], raw["response-template.json"], api)
    if _capture_bundle(bundle) != raw:
        raise ValueError("trial evaluation bundle changed during replay")
    return {
        **_summary(expected, manifest),
        "matches_replay": raw == expected,
        "supplied_run_sha256": _hash(raw["run.json"]),
        "supplied_response_sha256": _hash(raw["response.json"]),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(prog="lurescope trial-handoff", description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser(
        "describe", help="declare model/code/runtime identity before planning the study"
    )
    run = commands.add_parser("run", help="score every approved shared-request coordinate offline")
    run.add_argument("--request", type=Path, required=True)
    run.add_argument("--template", type=Path, required=True)
    run.add_argument("--out", type=Path, required=True)
    verify = commands.add_parser(
        "verify", help="recompute local scores and compare without modifying evidence"
    )
    verify.add_argument("bundle", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.operation == "describe":
            result = describe_evaluator()
        elif args.operation == "run":
            result = run_trial_handoff(args.request, args.template, args.out)
        else:
            result = verify_trial_handoff(args.bundle)
        print(json.dumps(result, indent=2, allow_nan=False))
        if args.operation == "verify":
            return 0 if result["matches_replay"] else 1
        return 1 if result.get("state") == "completed_with_errors" else 0
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(
            f"! local trial handoff rejected ({type(exc).__name__}); "
            "no provider calls; existing evidence retained",
            file=sys.stderr,
        )
        return 2
