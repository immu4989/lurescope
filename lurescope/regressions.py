"""Private, offline development regressions using the bundled data-only detector.

No deployment policy, custom model, provider, live mailbox or external destination.
The bundle contains unredacted synthetic-declared inputs: do not share blindly.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

from lurebench.receipts import loads_strict_json

from .local_io import read_regular_file
from .policy import require_research_mode
from .portable_tfidf import PortableTfidfDetector, detector_binding

PROFILE = "lurescope-local-regression-run-v1"
MAX_BYTES = 4 * 1024 * 1024
FILES = ("cases.jsonl", "plan.json", "predictions.json", "report.json")
_SCORER_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
LIMITATIONS = [
    "synthetic_declared_development_cases_not_heldout_accuracy",
    "bundle_contains_unredacted_input_text_and_identifying_metadata",
    "bundled_raw_text_detector_only_not_deployed_policy_or_email_context",
    "same_runtime_local_recomputation_not_new_independent_trials",
    "unsigned_bindings_not_issuer_authentication_execution_proof_or_trusted_time",
    "metadata_does_not_prove_synthetic_origin_license_or_review",
    "trusted_filesystem_ancestors_and_quiescent_inputs_required",
]


def _api():
    try:
        from lurebench import predictions, probability, regressions

        if regressions.PLAN_SCHEMA != "lurebench-regression-plan-v1" or not all(
            callable(getattr(regressions, name, None))
            for name in (
                "load_regression_cases",
                "regression_plan",
                "evaluate_regressions",
            )
        ):
            raise ImportError
        functions = {
            "load_regression_cases": regressions.load_regression_cases,
            "regression_plan": regressions.regression_plan,
            "evaluate_regressions": regressions.evaluate_regressions,
            "prediction_template": predictions.prediction_template,
            "encode": predictions._json_bytes,
            "write": predictions._write_new,
            "validate_score": probability.validate_score,
            "validate_threshold": probability.validate_threshold,
        }
        if not all(callable(function) for function in functions.values()):
            raise ImportError
        return SimpleNamespace(**functions)
    except (ImportError, AttributeError):
        raise RuntimeError("local regressions require the matching unreleased LureBench") from None


def validate_score(value):
    return _api().validate_score(value)


def validate_threshold(value):
    return _api().validate_threshold(value)


def _json_bytes(value):
    return _api().encode(value)


def _write_new(path, raw):
    return _api().write(path, raw)


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


def _model():
    from .service import _DEFAULT_TFIDF, _DEFAULT_TFIDF_SHA256

    return PortableTfidfDetector(Path(_DEFAULT_TFIDF), expected_sha256=_DEFAULT_TFIDF_SHA256)


def _predictions(dataset, *, threshold):
    api = _api()
    records, digest, _ = api.load_regression_cases(dataset)
    threshold = validate_threshold(threshold)
    model = _model()
    binding = detector_binding(model)
    identity = {"profile": PROFILE, "binding": binding, "scorer_sha256": _SCORER_SHA256}
    context = "local-regression:" + _hash(_json_bytes(identity))
    plan = api.regression_plan(dataset, name=model.name, context=context, threshold=threshold)
    value = api.prediction_template(dataset, task="fraud", name=model.name, context=context)
    if plan["dataset_sha256"] != digest or value["dataset_sha256"] != digest:
        raise ValueError("regression inputs changed before scoring")
    scores = {}
    for record in records:
        # The scorer receives text only, not labels, review metadata or ancestry.
        score = validate_score(model.score(SimpleNamespace(text=record.text)))
        if score is None:
            raise ValueError("bundled detector failed to return a probability")
        scores[record.id] = score
    if detector_binding(model) != binding:
        raise ValueError("detector binding changed while scoring")
    for row in value["records"]:
        row.update(status="scored", score=scores[row["id"]])
    return plan, value, identity


def _record(raw, identity, threshold):
    return {
        "profile": PROFILE,
        "purpose": "development_regression",
        "identity": identity,
        "threshold": validate_threshold(threshold),
        "files": {name: {"sha256": _hash(raw[name]), "bytes": len(raw[name])} for name in FILES},
        "limitations": list(LIMITATIONS),
    }


def _capture_bundle(bundle):
    if bundle.is_symlink() or not bundle.is_dir() or bundle.parent.is_symlink():
        raise ValueError("regression bundle must be a private real directory")
    if os.name == "posix" and bundle.stat().st_mode & 0o077:
        raise ValueError("regression bundle grants group or world access")
    names = set()
    for path in bundle.iterdir():
        names.add(path.name)
        if len(names) > len(FILES) + 1:
            raise ValueError("regression bundle has unexpected entries")
    if names != set(FILES) | {"run.json"}:
        raise ValueError("regression bundle is incomplete or has unexpected entries")
    return {
        name: read_regular_file(
            bundle / name,
            maximum=64 * 1024 if name == "run.json" else MAX_BYTES,
            private=True,
            label="regression artifact",
        )
        for name in (*FILES, "run.json")
    }


def verify_local_regressions(bundle: Path):
    require_research_mode()
    api = _api()
    bundle = Path(bundle)
    raw = _capture_bundle(bundle)
    claimed = loads_strict_json(raw["run.json"])
    if not isinstance(claimed, dict) or set(claimed) != {
        "profile",
        "purpose",
        "identity",
        "threshold",
        "files",
        "limitations",
    }:
        raise ValueError("unsupported regression run record")
    if claimed["profile"] != PROFILE or claimed["purpose"] != "development_regression":
        raise ValueError("unsupported regression run purpose or profile")
    plan, predictions, identity = _predictions(
        bundle / "cases.jsonl", threshold=claimed["threshold"]
    )
    if raw["plan.json"] != _json_bytes(plan) or raw["predictions.json"] != _json_bytes(predictions):
        raise ValueError("local model identity or predictions do not reproduce")
    result = api.evaluate_regressions(
        bundle / "cases.jsonl",
        bundle / "plan.json",
        bundle / "predictions.json",
    )
    if raw["report.json"] != _json_bytes(result):
        raise ValueError("regression report does not reproduce")
    expected = _record(raw, identity, plan["threshold"])
    if raw["run.json"] != _json_bytes(expected):
        raise ValueError("regression run record does not reproduce")
    if _capture_bundle(bundle) != raw:
        raise ValueError("regression bundle changed during verification")
    return {
        "profile": PROFILE,
        "matches_replay": True,
        "expectations_met": result["expectations_met"],
        "counts": result["counts"],
        "run_sha256": _hash(raw["run.json"]),
        "identity": identity,
        "limitations": list(LIMITATIONS),
    }


def run_local_regressions(dataset: Path, output: Path, *, threshold):
    require_research_mode()
    _api()
    threshold = validate_threshold(threshold)
    output = Path(output)
    if output.exists() or output.is_symlink():
        raise FileExistsError("regression output already exists")
    if output.parent.is_symlink() or not output.parent.is_dir():
        raise ValueError("regression output parent must be an existing trusted directory")
    source = read_regular_file(Path(dataset), maximum=MAX_BYTES, label="regression dataset")
    # Private snapshot avoids mixing different source revisions across scoring and grading.
    # No output bundle is created until all computations and replay succeed.
    with tempfile.TemporaryDirectory(prefix="lurescope-regression-") as temporary:
        staged = Path(temporary)
        _write_new(staged / "cases.jsonl", source)
        plan, predictions, identity = _predictions(staged / "cases.jsonl", threshold=threshold)
        _write_new(staged / "plan.json", _json_bytes(plan))
        _write_new(staged / "predictions.json", _json_bytes(predictions))
        result = _api().evaluate_regressions(
            staged / "cases.jsonl",
            staged / "plan.json",
            staged / "predictions.json",
        )
        _write_new(staged / "report.json", _json_bytes(result))
        raw = {
            name: read_regular_file(staged / name, maximum=MAX_BYTES, private=True)
            for name in FILES
        }
        _write_new(staged / "run.json", _json_bytes(_record(raw, identity, threshold)))
        verified = verify_local_regressions(staged)
        raw = _capture_bundle(staged)
    # Exclusive creation and record-last publication; I/O errors may leave a partial directory.
    output.mkdir(mode=0o700)
    for name in (*FILES, "run.json"):
        _write_new(output / name, raw[name])
    return verified


def main(argv=None):
    parser = argparse.ArgumentParser(prog="lurescope regressions", description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    run = commands.add_parser("run", help="score synthetic-declared development cases offline")
    run.add_argument("--dataset", type=Path, required=True)
    run.add_argument(
        "--threshold", type=float, required=True, help="explicit development criterion"
    )
    run.add_argument("--out", type=Path, required=True, help="new private bundle directory")
    verify = commands.add_parser(
        "verify", help="recompute and compare, without changing the bundle"
    )
    verify.add_argument("bundle", type=Path)
    args = parser.parse_args(argv)
    try:
        result = (
            run_local_regressions(args.dataset, args.out, threshold=args.threshold)
            if args.operation == "run"
            else verify_local_regressions(args.bundle)
        )
    except (OSError, ValueError, TypeError, RuntimeError, KeyError, ImportError) as exc:
        print(
            f"! local regression {args.operation} rejected ({type(exc).__name__}); "
            "requires matching source packages and research mode",
            file=sys.stderr,
        )
        return 2
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
    return 0 if result["expectations_met"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
