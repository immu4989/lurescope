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
import logging
import math
import sys
import threading
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import asdict
from io import StringIO

from .compatibility_evaluation import trial_accounting, trial_comparison, trial_handoff
from .compatibility_groups import trial_group_comparison, trial_groups
from .compatibility_labels import conditional_reference_rates, reference_label_sensitivity
from .compatibility_reviews import private_label_review, private_trial_review

PROFILE = "lurescope-producer-capabilities-v5"
PILOT_PROFILE = "lurescope-pilot-capabilities-v1"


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
    raise ValueError("invalid producer input was accepted")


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


def _audit_equal(actual, expected):
    # Numeric equality (and even JSON) can hide an int subclass.
    if type(actual) is not type(expected) or actual != expected:
        raise ValueError("finite-audit result differs from its finite reference")
    if type(expected) is dict:
        for key, value in expected.items():
            _audit_equal(actual[key], value)


def _audit_case(module, population, sample, confirmed, unresolved, *, total, confidence=None):
    # Exercise the default as well as explicit basis points on both public paths.
    args = () if confidence is None else (confidence,)
    possible = confirmed + unresolved
    _audit_equal(module.upper_total(population, sample, possible, *args), total)
    _audit_equal(module.audit_bound(population, sample, confirmed, unresolved, *args), {
        "schema": "lurebench-finite-audit-v1",
        "population": population, "sample": sample, "confirmed": confirmed,
        "unresolved": unresolved, "cleared": sample - possible, "possible": possible,
        "confidence_bps": 9500 if confidence is None else confidence,
        "upper_total": total, "upper_fraction": {"numerator": total, "denominator": population},
    })


def require_finite_audit(module):
    """Probe fixed-size sampling without replacement before supplying any real counts."""
    _require(module, "upper_total", "minimum_clean_sample", "audit_bound")

    # At K=3 exactly one of 20 triples is clean. Equality excludes K=3;
    # one more basis point includes it. Two clean draws cannot meet a cap of 2.
    _audit_case(module, 6, 2, 0, 0, total=4)
    _audit_case(module, 6, 3, 0, 0, total=2)
    _audit_case(module, 6, 3, 0, 0, total=3, confidence=9501)
    # At K=4 exactly four triples have at most one event. Include unresolved
    # units in the tail and sampled events in the population total, even at census.
    _audit_case(module, 6, 3, 0, 1, total=3, confidence=8000)
    _audit_case(module, 10, 5, 1, 0, total=5)
    _audit_case(module, 12, 6, 1, 2, total=6, confidence=5000)
    _audit_case(module, 6, 6, 1, 2, total=3)
    _audit_case(module, 6, 3, 0, 3, total=6)
    _audit_case(module, 1, 1, 0, 0, total=0, confidence=1)
    _audit_case(module, 10_000, 1, 0, 0, total=9998, confidence=9999)

    plan = module.minimum_clean_sample
    _audit_equal(plan(6, 2), 3)
    _audit_equal(plan(6, 2, 9501), 4)
    _audit_equal(plan(6, 0), 6)
    _audit_equal(plan(6, 0, 1), 1)
    _audit_equal(plan(10_000, 10_000, 9999), 1)

    class IntSubclass(int):
        pass

    # True would be in range in every slot if silently converted to 1.
    population, sample, count, confidence = (0, 10_001), (0, 7), (-1, 2), (0, 10_000)
    for function, valid, limits in (
        (module.upper_total, (6, 1, 0, 9500), (population, sample, count, confidence)),
        (plan, (6, 0, 9500), (population, (-1, 7), confidence)),
        (module.audit_bound, (6, 1, 0, 0, 9500), (population, sample, count, count, confidence)),
    ):
        for index, outside in enumerate(limits):
            for bad in (*outside, True, IntSubclass(1), 1.0, "1", None):
                _rejects(function, *valid[:index], bad, *valid[index + 1:])
    _rejects(module.audit_bound, 6, 3, 2, 2)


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
    ("finite-population-audit", "lurebench.finite_audit", require_finite_audit),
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


@contextmanager
def _quiet_pilot_probe():
    """Reject incidental Python output, including handlers bound before redirect.

    This is a synchronous diagnostic for reviewed code, not isolation for an
    untrusted dependency. Other threads' log records use the existing factory.
    """
    previous = logging.getLogRecordFactory()
    caller = threading.get_ident()
    logged = False

    def guard(*args, **kwargs):
        nonlocal logged
        if threading.get_ident() == caller:
            logged = True
            raise RuntimeError("unexpected pilot diagnostic")
        return previous(*args, **kwargs)

    # Prevent logging.warning() from configuring a permanent root handler
    # bound to the temporary stderr stream in a fresh CLI process.
    root = logging.getLogger()
    placeholder = logging.NullHandler()
    root.addHandler(placeholder)
    logging.setLogRecordFactory(guard)
    try:
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            yield
        if logged or out.getvalue() or err.getvalue():
            raise ValueError("unexpected pilot output")
    finally:
        logging.setLogRecordFactory(previous)
        root.removeHandler(placeholder)


def check_pilot_compatibility():
    """Test just the pilot APIs, separately from the v5 release gate."""
    checks = []
    for name, source, api in (
        ("pilot-replication", "lurebench.pilot_replication",
         ("replication_report", "replication_accounting")),
        ("pilot-addendum", "lurebench.pilot_replication", ("addendum_report",)),
        ("pilot-comparison", "lurebench.pilot_comparison", ("comparison_report",)),
    ):
        # Don't expose incidental producer output or turn an import failure in
        # a later probe into apparent support for a partially installed build.
        try:
            with _quiet_pilot_probe():
                # A broken local probe is a failed check, not a missing producer.
                from .compatibility_pilot import addendum, comparison, replication

                try:
                    module = importlib.import_module(source)
                except ImportError:
                    raise _MissingCapability from None
                _require(module, *api)
                {"pilot-replication": replication, "pilot-addendum": addendum,
                 "pilot-comparison": comparison}[name](module)
            status = "supported"
        except _MissingCapability:
            status = "missing"
        except (Exception, SystemExit):
            status = "failed"
        checks.append({"capability": name, "status": status})
    return {
        "profile": PILOT_PROFILE,
        "compatible": all(item["status"] == "supported" for item in checks),
        "checks": checks,
        "scope": "finite in-memory checks of the imported pilot APIs; no providers",
        "filesystem": "no evidence files; ordinary Python imports only",
        "limitations": ["not the v5 release gate or an installation identity check",
                        "does not run a model, verify a bundle or test local file permissions",
                        "not certification or an assessment of real-world performance"],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(prog="lurescope check-compatibility", description=__doc__,
                                     allow_abbrev=False)
    parser.add_argument("--pilot", action="store_true",
                        help="only check replication, late evidence and comparison APIs in memory "
                             "(separate from the default v5 profile)")
    args = list(sys.argv[1:] if argv is None else argv)
    if args not in ([], ["-h"], ["--help"], ["--pilot"]):
        parser.error("expected no arguments or --pilot; see --help")
    options = parser.parse_args(args)
    report = check_pilot_compatibility() if options.pilot else check_compatibility()
    print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False))
    return 0 if report["compatible"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
