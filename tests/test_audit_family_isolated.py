"""Reconcile synthetic v1 documents without a producer, Shadow, or site packages."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = """
import sys

class NoProducer:
    def find_spec(self, fullname, path, target=None):
        if fullname in ("lurebench", "lurescope.shadow"):
            raise SystemExit("unexpected import: " + fullname)

sys.meta_path.insert(0, NoProducer())
sys.path.append(sys.argv.pop(1))
from lurescope.cli import main
sys.exit(main())
"""


def _cli(cwd, *args, status=0):
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", BOOTSTRAP, ROOT, "audit-family", *args],
        cwd=cwd, capture_output=True, timeout=15,
    )
    assert result.returncode == status, result.stderr
    if status == 0:
        assert not result.stderr
        return json.loads(result.stdout)
    assert not result.stdout


def _write(path, document):
    raw = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()
    path.touch(mode=0o600, exist_ok=False)
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def _plan(population, sample):
    return {
        "schema": "lurescope-unrouted-plan-v1",
        "method": "fixed-srswor-sorted-case-id-forward-swaps-v1",
        "population": population, "sample": sample, "confidence_bps": 9750,
        "frame": {"candidates": population, "duplicates": 0, "failed": 0,
                  "routed": 0, "unrouted": population},
        "protocol_sha256": "a" * 64,
        "source_sha256": {
            key: hashlib.sha256(f"{key}-{population}".encode()).hexdigest()
            for key in ("run", "summary", "manifest")
        },
    }


def _report(plan, pin, *, upper, fraud=0, uncertain=0, missing=0):
    possible = fraud + uncertain + missing
    cleared = plan["sample"] - possible
    return {
        "schema": "lurescope-unrouted-report-v1",
        "scope": "processed_low_tier_unique_cases_in_this_frozen_run_only",
        "unresolved_policy": "count_all_missing_and_uncertain_as_possible_fraud",
        "assumptions": [
            "single_fixed_simple_random_sample_without_replacement",
            "honest_draw_and_complete_frame_not_verified",
            "cleared_cases_really_benign_not_verified",
            "not_recall_future_risk_or_authorization",
        ],
        "protocol_sha256": plan["protocol_sha256"], "plan_sha256": pin,
        "draw_sha256": hashlib.sha256(f"draw-{pin}".encode()).hexdigest(),
        "labels_sha256": hashlib.sha256(f"labels-{pin}".encode()).hexdigest(),
        "frame": plan["frame"],
        "reviews": {
            "benign": cleared, "fraud": fraud, "uncertain": uncertain, "missing": missing,
            "events": plan["sample"] - missing, "revisions": 0,
        },
        "bound": {
            "schema": "lurebench-finite-audit-v1", "confidence_bps": plan["confidence_bps"],
            "population": plan["population"], "sample": plan["sample"],
            "confirmed": fraud, "unresolved": uncertain + missing, "possible": possible,
            "cleared": cleared, "upper_total": upper,
            "upper_fraction": {"numerator": upper, "denominator": plan["population"]},
        },
    }


def test_family_cli_standalone_round_trip_and_rehashed_wrong_endpoint(tmp_path):
    sampled, census = _plan(6, 3), _plan(4, 4)
    first = _write(tmp_path / "plan1", sampled)
    second = _write(tmp_path / "plan2", census)
    budget = {
        "sites": 2, "confidence_bps": 9500, "site_confidence_bps": 9750,
        "coverage_floor_bps": 9500, "unused_alpha_bps": 0,
    }
    registration = _cli(tmp_path, "register", "--plan", "plan1", first,
                        "--plan", "plan2", second, "--out", "family.json")
    family_pin = hashlib.sha256((tmp_path / "family.json").read_bytes()).hexdigest()
    assert registration == {"family_sha256": family_pin, "budget": budget}

    # At K=3, one of 20 triples is clean: retained at 9750 bps, rejected at 9500.
    report1 = _write(tmp_path / "report1", _report(sampled, first, upper=3))
    report2 = _write(tmp_path / "report2",
                     _report(census, second, upper=3, fraud=1, uncertain=1, missing=1))
    family_args = ["--family", "family.json", "--expected-family-sha256", family_pin]
    args = [*family_args, "--report", "report1", report1, "--report", "report2", report2,
            "--out", "summary.json"]
    receipt = _cli(tmp_path, "report", *args)
    summary = tmp_path / "summary.json"
    raw = summary.read_bytes()
    assert json.loads(raw)["report_sha256"] == [report1, report2]
    assert receipt == {
        "summary_sha256": hashlib.sha256(raw).hexdigest(), "budget": budget,
        "sources_verified": False,
        "totals": {
            "population": 10, "sample": 7, "confirmed": 1, "unresolved": 2, "cleared": 4,
            "possible": 3, "upper_total": 6, "upper_fraction": {"numerator": 6, "denominator": 10},
        },
    }
    assert _cli(tmp_path, "verify", *args) == receipt
    assert summary.read_bytes() == raw

    # Update both endpoint fields and the pin. Only the arithmetic is wrong.
    bad_pin = _write(tmp_path / "wrong", _report(sampled, first, upper=2))
    _cli(tmp_path, "report", *family_args, "--report", "wrong", bad_pin,
         "--report", "report2", report2, "--out", "rejected.json", status=2)
    assert not (tmp_path / "rejected.json").exists()
