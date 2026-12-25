"""Finite, offline producer capability probes; not an assurance certification.

Never construct a detector, call a provider, read credentials, or repair/install
dependencies. Probes exercise the imported implementation, not a version label.
Python may perform its ordinary import/bytecode-cache reads and writes.
Evaluation probes use private temporary synthetic files, cleaned after each probe.
"""

from __future__ import annotations

import argparse
import importlib
import json
import math
from dataclasses import asdict

from .compatibility_evaluation import trial_accounting, trial_comparison, trial_handoff
from .compatibility_groups import trial_group_comparison, trial_groups
from .compatibility_labels import conditional_reference_rates, reference_label_sensitivity
from .compatibility_reviews import private_label_review, private_trial_review

PROFILE = "lurescope-producer-capabilities-v4"


class _MissingCapability(Exception):
    pass


def _require(module, *names):
    if any(not callable(getattr(module, name, None)) for name in names):
        raise _MissingCapability


def _close(actual, expected):
    if (type(actual) not in (int, float) or not math.isfinite(actual)
            or not math.isclose(actual, expected, rel_tol=1e-12, abs_tol=0.)):
        raise ValueError("numerical capability probe failed")


def require_small_tail_bounds(upper):
    """Reject known cancellation/bisection defects; finite probes, not a proof."""
    for confidence in (1e-20, 1e-300, math.ulp(0.)):
        # For k=1, n=2 the survival polynomial is p**2 exactly.
        _close(upper(1, 2, confidence), math.sqrt(confidence))


def _numerics(module):
    _require(module, "clopper_pearson_upper", "binomial_cdf", "binomial_sf")
    require_small_tail_bounds(module.clopper_pearson_upper)
    _close(module.clopper_pearson_upper(0, 100, .95), -math.expm1(math.log(.05) / 100))
    _close(module.binomial_cdf(0, 2, .5), .25)
    _close(module.binomial_sf(1, 2, 1e-10), 1e-20)


def _rejects(function, *args):
    try:
        function(*args)
    except ValueError:
        return
    raise ValueError("invalid calibration input was accepted")


def _preflights(module):
    _require(module, "validate_calibration_configuration", "validate_calibration_population",
             "validate_risk_control_groups", "validate_calibration_records")
    from types import SimpleNamespace

    module.validate_calibration_records([SimpleNamespace(meta={}),
                                         SimpleNamespace(meta={"review": "approved"})])
    for meta in ({"evaluation_role": "development_regression", "review": "approved"},
                 {"review": "pending"}, {"review": "flagged"}, {"review": True}):
        _rejects(module.validate_calibration_records, [SimpleNamespace(meta=meta)])
    module.validate_calibration_configuration("max_mcc", None, .95, 101, 10)
    module.validate_calibration_population(["b", "f"], [0, 1], "max_mcc", None, .95)
    _rejects(module.validate_calibration_configuration, "risk_controlled_fpr", None, .95, 101)
    _rejects(module.validate_calibration_population, ["same", "same"], [0, 1],
             "max_mcc", None, .95)
    _rejects(module.validate_risk_control_groups, ["b1", "b2"], [0, 0],
             {"b1": "same", "b2": "same"})


def _bound_policy(module):
    _require(module, "DetectorBinding", "build_policy")
    from .policy import _parse_policy

    binding = module.DetectorBinding("lurescope-portable-tfidf-exact-v1",
                                    "a" * 64, "b" * 64, "c" * 64)
    policy, _ = module.build_policy("tfidf-logreg", "fraud", ["b", "f"], [0, 1], [.1, .9],
                                   "max_mcc", detector_binding=binding)
    payload = asdict(policy)
    if payload.get("schema_version") != 3 or payload.get("threshold") != .9:
        raise ValueError("bound policy producer contract mismatch")
    consumer = _parse_policy(json.dumps(payload).encode())
    if (consumer.policy_id != policy.policy_id
            or consumer.detector_binding.artifact_sha256 != "a" * 64):
        raise ValueError("bound policy consumer contract mismatch")


_CATEGORIES = (
    "harassment", "harassment/threatening", "hate", "hate/threatening", "illicit",
    "illicit/violent", "self-harm", "self-harm/intent", "self-harm/instructions",
    "sexual", "sexual/minors", "violence", "violence/graphic",
)


def _moderation(module):
    _require(module, "_category_max", "ModerationResponseError")
    if not issubclass(module.ModerationResponseError, RuntimeError):
        raise ValueError("moderation failure contract mismatch")
    def response(scores):
        return {"results": [{"flagged": False, "category_scores": scores}]}
    valid = dict.fromkeys(_CATEGORIES, 0.)
    _close(module._category_max(response(valid)), 0.)
    _close(module._category_max(response({**valid, "hate": .75})), .75)
    for scores in ({}, {**valid, "hate": float("nan")}, {**valid, "hate": True},
                   {**valid, "hate": None}, {**valid, "hate": 1.01}):
        try:
            module._category_max(response(scores))
        except module.ModerationResponseError:
            continue
        raise ValueError("moderation accepted an unusable result")


def require_moderation_results():
    """Refuse a known incompatible parser before a provider client is created."""
    try:
        _moderation(importlib.import_module("lurebench.detectors.moderation"))
    except Exception:
        raise RuntimeError("moderation requires a compatible strict-result adapter") from None


_PROBES = (
    ("exact-binomial-tails", "lurebench.calibration", _numerics),
    ("calibration-preflights", "lurebench.calibration", _preflights),
    ("bound-policy-roundtrip", "lurebench.calibration", _bound_policy),
    ("strict-moderation-results", "lurebench.detectors.moderation", _moderation),
    ("repeated-trial-accounting", "lurebench.trials", trial_accounting),
    ("repeated-trial-comparison-v2", "lurebench.trial_comparison", trial_comparison),
    ("private-trial-handoff", "lurebench.trial_handoff", trial_handoff),
    ("operational-trial-groups", "lurebench.trial_slices", trial_groups),
    ("operational-trial-group-comparison", "lurebench.trial_slice_comparison",
     trial_group_comparison),
    ("reference-label-sensitivity", "lurebench.label_sensitivity", reference_label_sensitivity),
    ("conditional-reference-rates", "lurebench.label_rates", conditional_reference_rates),
    ("private-label-review", "lurebench.label_review", private_label_review),
    ("private-trial-review", "lurebench.trial_review", private_trial_review),
)


def check_compatibility():
    checks = []
    for name, module_name, probe in _PROBES:
        try:
            module = importlib.import_module(module_name)
            probe(module)
        except (ImportError, _MissingCapability):
            status = "missing"
        except Exception:  # Never print exception messages, paths, or environment values.
            status = "failed"
        else:
            status = "supported"
        checks.append({"capability": name, "status": status})
    return {
        "profile": PROFILE,
        "compatible": all(item["status"] == "supported" for item in checks),
        "checks": checks,
        "scope": "finite synthetic probes of the imported producer; no provider calls",
        "filesystem": "private temporary synthetic evidence; no retained report files",
        "limitations": ["not a security audit, provenance verification, or certification",
                        "not exhaustive numerical or schema conformance",
                        "does not assess deployment configuration or model quality"],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(prog="lurescope check-compatibility", description=__doc__)
    parser.parse_args(argv)
    report = check_compatibility()
    print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False))
    return 0 if report["compatible"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
