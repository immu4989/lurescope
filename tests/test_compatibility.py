"""Offline capability reports distinguish known support from absent/unsafe code."""

import json
import math
import socket
from pathlib import Path
from types import SimpleNamespace

import pytest

from lurescope import compatibility
from lurescope.cli import main


@pytest.mark.parametrize("value", [0., 2**-64, float("nan"), float("inf"), True, None])
def test_small_tail_guard_rejects_unusable_backends(value):
    with pytest.raises(ValueError):
        compatibility.require_small_tail_bounds(lambda *args: value)


def test_small_tail_guard_has_independent_analytic_reference():
    calls = []
    def upper(k, n, confidence):
        calls.append((k, n, confidence))
        return math.sqrt(confidence)
    compatibility.require_small_tail_bounds(upper)
    assert calls == [(1, 2, value) for value in (1e-20, 1e-300, math.ulp(0.))]


@pytest.mark.parametrize("failure,status", [
    (ImportError("private material"), "missing"),
    (compatibility._MissingCapability("private material"), "missing"),
    (RuntimeError("private material"), "failed"),
    (ValueError("private material"), "failed"),
])
def test_reports_all_probes_and_redacts_errors(monkeypatch, failure, status, capsys):
    def fail(*args):
        raise failure
    monkeypatch.setattr(compatibility.importlib, "import_module", fail)
    assert main(["check-compatibility"]) == 1
    raw = capsys.readouterr().out
    assert "private material" not in raw
    report = json.loads(raw)
    assert report["compatible"] is False
    assert len(report["checks"]) == 14
    assert {check["status"] for check in report["checks"]} == {status}


def test_success_requires_every_probe(monkeypatch, capsys):
    monkeypatch.setattr(compatibility, "_PROBES", (
        ("one", "math", lambda module: None),
        ("two", "math", lambda module: None),
    ))
    assert main(["check-compatibility"]) == 0
    assert json.loads(capsys.readouterr().out)["compatible"] is True


def test_probe_failure_does_not_skip_later_checks(monkeypatch):
    called = []
    def fail(module):
        raise ValueError
    monkeypatch.setattr(compatibility, "_PROBES", (
        ("one", "math", fail),
        ("two", "math", lambda module: called.append(module)),
    ))
    report = compatibility.check_compatibility()
    assert not report["compatible"]
    assert [item["status"] for item in report["checks"]] == ["failed", "supported"]
    assert called == [math]


def test_real_report_does_not_construct_models_or_use_network(monkeypatch):
    import lurebench.detectors
    def forbidden(*args, **kwargs):
        pytest.fail("compatibility check used a model/provider/network")
    monkeypatch.setattr(lurebench.detectors, "get_detector", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    report = compatibility.check_compatibility()
    # Both released and paired-source dependencies are valid test environments.
    # This test must not conflate consumer unit coverage with producer readiness.
    assert len(report["checks"]) == 14
    assert report["checks"][-1]["capability"] == "finite-population-audit"
    assert report["compatible"] == all(c["status"] == "supported" for c in report["checks"])


def test_earlier_successes_cannot_mask_a_missing_review_or_audit(monkeypatch):
    required = (
        ("reference-label-sensitivity", "lurebench.label_sensitivity"),
        ("conditional-reference-rates", "lurebench.label_rates"),
        ("private-label-review", "lurebench.label_review"),
        ("private-trial-review", "lurebench.trial_review"),
        ("finite-population-audit", "lurebench.finite_audit"),
    )
    probes = compatibility._PROBES
    assert tuple((name, path) for name, path, _ in probes[9:]) == required
    for missing in range(9, 14):
        monkeypatch.setattr(compatibility, "_PROBES", tuple(
            (name, "math", probe if i == missing else (lambda module: None))
            for i, (name, _, probe) in enumerate(probes)
        ))
        report = compatibility.check_compatibility()
        assert report["profile"] == "lurescope-producer-capabilities-v5"
        assert report["compatible"] is False
        assert report["checks"] == [
            {"capability": name, "status": "missing" if i == missing else "supported"}
            for i, (name, _, _) in enumerate(probes)
        ]


@pytest.mark.parametrize("probe", [compatibility._numerics, compatibility._preflights,
                                   compatibility._bound_policy, compatibility._moderation])
def test_required_symbols_cannot_be_absent_or_noncallable(probe):
    with pytest.raises(compatibility._MissingCapability):
        probe(SimpleNamespace())


def test_preflight_probe_rejects_noop_validation():
    module = SimpleNamespace(validate_calibration_configuration=lambda *a: None,
                             validate_calibration_population=lambda *a: None,
                             validate_calibration_records=lambda *a: None,
                             validate_risk_control_groups=lambda *a: None)
    with pytest.raises(ValueError, match="accepted"):
        compatibility._preflights(module)


def test_moderation_probe_rejects_always_zero_parser():
    module = SimpleNamespace(_category_max=lambda response: 0.,
                             ModerationResponseError=RuntimeError)
    with pytest.raises(ValueError):
        compatibility._moderation(module)


@pytest.mark.parametrize("failure", [ImportError("private"), RuntimeError("private"),
                                    ValueError("private")])
def test_moderation_admission_redacts_dependency_failures(monkeypatch, failure):
    def fail(*args):
        raise failure
    monkeypatch.setattr(compatibility.importlib, "import_module", fail)
    with pytest.raises(RuntimeError, match="compatible strict-result") as caught:
        compatibility.require_moderation_results()
    assert "private" not in str(caught.value)


def test_consumer_fixture_matches_recorded_producer_identity(tmp_path):
    from policy_fixtures import write_policy

    from lurescope.policy import load_policy
    path = tmp_path / "policy.json"
    doc = write_policy(path, artifact="a" * 64)
    expected = "tfidf-logreg-4bf036d29e8ae033b0ccbfcdcefb31ab8a1861de28fc77b814f8306c95dfebfa"
    assert doc["policy_id"] == expected
    assert load_policy(str(path)).policy_id == expected


def test_release_gate_runs_before_artifact_upload_without_publish_authority():
    root = Path(__file__).parents[1]
    text = (root / ".github/workflows/release.yml").read_text()
    build = text.split("\n  build:", 1)[1].split("\n  attest-release:", 1)[0]
    gate = "env -u PYTHONPATH uv run --frozen python -I -m lurescope.compatibility"
    assert "uv sync --locked --extra dev" in build
    assert [line.strip() for line in build.splitlines() if gate in line] == [gate]
    assert (
        build.index(gate) < build.index("python scripts/build_locked.py")
        < build.index("Store distributions")
    )
    assert "continue-on-error" not in build
    assert "contents: write" not in build and "id-token: write" not in build
    ci = (root / ".github/workflows/ci.yml").read_text()
    assert [line.strip() for line in ci.splitlines() if gate in line] == ["run: " + gate]


def test_small_tail_policy_guard_is_fail_closed_with_old_backend(tmp_path, monkeypatch):
    from test_policy import _write_risk_controlled_policy

    from lurescope import policy
    path = tmp_path / "policy.json"
    _write_risk_controlled_policy(path)
    payload = json.loads(path.read_text())
    payload["risk_control"]["confidence"] = .4
    path.write_text(json.dumps(payload))
    monkeypatch.setattr(policy, "clopper_pearson_upper", lambda *args: 2**-64)
    with pytest.raises(ValueError, match="compatible small-tail"):
        policy.load_policy(str(path))
