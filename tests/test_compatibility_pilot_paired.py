"""Exercise the in-memory pilot profile against real and subtly faulty producers."""

import json
import sys
from hashlib import sha256
from inspect import signature
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from lurescope import compatibility

APIS = {
    "replication_report": "replication",
    "replication_accounting": "replication",
    "addendum_report": "addendum",
    "comparison_report": "comparison",
}


@pytest.fixture
def paired():
    replication = pytest.importorskip("lurebench.pilot_replication")
    comparison = pytest.importorskip("lurebench.pilot_comparison")
    modules = {api: comparison if api == "comparison_report" else replication for api in APIS}
    if not all(callable(getattr(module, api, None)) for api, module in modules.items()):
        pytest.skip("requires the paired pilot APIs")
    return modules


def _replace(monkeypatch, module, api, replacement):
    # Keep the producer's internal calls (e.g. addendum -> replication) intact.
    proxy = SimpleNamespace(**vars(module))
    setattr(proxy, api, replacement)
    monkeypatch.setitem(sys.modules, module.__name__, proxy)


def _check(**faults):
    report = compatibility.check_pilot_compatibility()
    assert set(report) == {"compatible", "checks", "profile", "scope", "filesystem", "limitations"}
    assert report["profile"] == "lurescope-pilot-capabilities-v1"
    assert report["checks"] == [
        {"capability": f"pilot-{name}", "status": faults.get(name, "supported")}
        for name in ("replication", "addendum", "comparison")
    ]
    assert report["compatible"] is (not faults)


def test_real_pilot_is_in_memory_only(paired, monkeypatch, capsys):
    from lurescope import compatibility_pilot, pilot_attempt

    def forbidden(*args, **kwargs):
        pytest.fail("pilot preflight attempted storage, bundle, detector or network access")

    emitter = Mock(wraps=pilot_attempt.make_attempt)
    with monkeypatch.context() as patch:
        patch.setattr(compatibility_pilot, "make_attempt", emitter)
        patch.setattr(pilot_attempt, "_verified_manifest", forbidden)
        for name in (
            "lurebench.detectors.get_detector", "socket.socket", "socket.create_connection",
            "socket.getaddrinfo", "builtins.open", "io.open", "os.open", "os.mkdir",
            "tempfile.TemporaryDirectory",
        ):
            patch.setattr(name, forbidden)
        _check()
    assert any(call.kwargs.get("outcome") for call in emitter.call_args_list)
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("api", APIS)
def test_missing_callable_is_local_to_its_check(paired, monkeypatch, api):
    _replace(monkeypatch, paired[api], api, None)
    _check(**{APIS[api]: "missing"})


@pytest.mark.parametrize("fault", ["wrong-range", "equal-boolean", "leaked-row"])
def test_replication_requires_exact_aggregates(paired, monkeypatch, fault):
    api = "replication_accounting" if fault == "leaked-row" else "replication_report"
    original = getattr(paired[api], api)

    def changed(plan_raw, expected_sha256, attempts):
        result = original(plan_raw, expected_sha256, attempts)
        if fault == "leaked-row":
            result[0]["rows"] = [json.loads(attempts[0][0])]
        elif fault == "equal-boolean":
            if result["possible_verified"]["low"] == 1:
                result["possible_verified"]["low"] = True  # True == 1
        else:
            result["possible_verified"]["high"] -= 1
        return result

    _replace(monkeypatch, paired[api], api, changed)
    _check(replication="failed")


def test_ignoring_pairing_fails_even_with_original_pin(paired, monkeypatch):
    module = paired["comparison_report"]

    def aligned(pairing_raw, expected_sha256, *args, **kwargs):
        pairing = json.loads(pairing_raw)
        for pair in pairing["pairs"]:
            pair["candidate_slot"] = pair["baseline_slot"]
        raw = json.dumps(pairing).encode()
        result = module.comparison_report(raw, sha256(raw).hexdigest(), *args, **kwargs)
        result["pairing_sha256"] = expected_sha256
        return result

    _replace(monkeypatch, module, "comparison_report", aligned)
    _check(comparison="failed")


def _manifests(attempts):
    rows = (json.loads(raw) for raw, _ in attempts)
    return {row["slot"]: row["manifest_sha256"] for row in rows if row["outcome"] == "verified"}


@pytest.mark.parametrize("api", ["addendum_report", "comparison_report"])
def test_accepting_replaced_or_reused_manifest_fails(paired, monkeypatch, api):
    original = getattr(paired[api], api)
    accepted = False

    def permissive(*args, **kwargs):
        nonlocal accepted
        try:
            return original(*args, **kwargs)
        except ValueError:
            inputs = signature(original).bind(*args, **kwargs).arguments
            if api == "addendum_report":
                old, new = _manifests(inputs["attempts"]), _manifests(inputs["supplements"])
                accepted = any(old[s] != new[s] for s in old.keys() & new.keys())
            else:
                left = _manifests(inputs["baseline_attempts"])
                right = _manifests(inputs["candidate_attempts"])
                accepted = bool(set(left.values()).intersection(right.values()))
            if not accepted:
                raise
            return {}

    _replace(monkeypatch, paired[api], api, permissive)
    _check(**{APIS[api]: "failed"})
    assert accepted
