"""Reproduce the synthetic operational workflow from a trusted installed wheel.

Run outside the checkout in a fresh interpreter with normal API dependencies.
This is packaging/conformance evidence, not measured detector effectiveness.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib
import io
import json
import os
import socket
import stat
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch


class ForbidModelFrameworks:
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split(".")[0] in {"pickle", "joblib", "sklearn", "numpy", "torch"}:
            raise ImportError("model framework forbidden in installed pilot verification")
        return None


def _reject(action):
    try:
        action()
    except ValueError:
        return
    raise ValueError("installed pilot accepted malformed evidence")


def _network_forbidden(*args, **kwargs):
    raise AssertionError("installed pilot attempted network access")


def _check_pilot_attempt(root, bundle, before):
    from lurescope.cli import main as cli
    from lurescope.json_limits import strict_json_loads
    from lurescope.operational_pilot import verify_operational_pilot

    plan = bundle.parent / "replication-plan.json"
    raw = json.dumps({
        "schema": "lure-pilot-replication-plan-v1", "study_id": "0123456789abcdef" * 2,
        "slots": 2, "target_seconds": 60,
    }, indent=2).encode() + b"\n"
    plan.touch(mode=0o600, exist_ok=False)
    plan.write_bytes(raw)
    plan_pin = hashlib.sha256(raw).hexdigest()
    receipt_pin = hashlib.sha256(before["operational-pilot-receipt.json"]).hexdigest()
    args = [
        "pilot-attempt", str(plan), "--expected-sha256", plan_pin,
        "--slot", "2", "--elapsed-seconds", "45",
        "--bundle", str(bundle), "--receipt-sha256", receipt_pin,
    ]
    attempt = bundle.parent / "attempt.json"
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        if cli([*args, "--out", str(attempt)]) != 0:
            raise ValueError("installed pilot-attempt failed on verified evidence")
    for name in ("lurescope.cli", "lurescope.pilot_attempt_cli", "lurescope.pilot_attempt"):
        if not Path(sys.modules[name].__file__).resolve().is_relative_to(root):
            raise ValueError("pilot-attempt escaped installed root")
    info = attempt.lstat()
    if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1):
        raise ValueError("installed pilot-attempt did not publish a private report")
    payload = attempt.read_bytes()
    report = strict_json_loads(payload)
    if report != {
        "schema": "lure-pilot-attempt-v1", "plan_sha256": plan_pin,
        "slot": 2, "outcome": "verified", "elapsed_seconds": 45,
        "manifest_sha256": hashlib.sha256(before["manifest.jsonl"]).hexdigest(),
    } or type(report["slot"]) is not int or type(report["elapsed_seconds"]) is not int:
        raise ValueError("installed pilot-attempt did not bind the plan and manifest")
    if strict_json_loads(stdout.getvalue()) != {
        "attempt_sha256": hashlib.sha256(payload).hexdigest(), "outcome": "verified",
    }:
        raise ValueError("installed pilot-attempt summary did not bind the report")
    if plan.read_bytes() != raw or before != {p.name: p.read_bytes() for p in bundle.iterdir()}:
        raise ValueError("installed pilot-attempt changed its inputs")

    # Both pins remain valid, so checking the receipt alone would miss the altered export.
    target = bundle / "siem-sentinel.json"
    changed = before[target.name] + b"\n"
    target.write_bytes(changed)
    _reject(lambda: verify_operational_pilot(bundle))
    rejected = bundle.parent / "rejected.json"
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
        status = cli([*args, "--out", str(rejected)])
    if status != 2 or stdout.getvalue() or os.path.lexists(rejected):
        raise ValueError("installed pilot-attempt accepted or published tampered evidence")
    if plan.read_bytes() != raw or attempt.read_bytes() != payload:
        raise ValueError("failed pilot-attempt changed the plan or the verified report")
    if {**before, target.name: changed} != {p.name: p.read_bytes() for p in bundle.iterdir()}:
        raise ValueError("failed verification rewrote tampered evidence")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installed-root", type=Path, required=True)
    args = parser.parse_args(argv)
    root = args.installed_root.resolve(strict=True)
    checkout = Path(__file__).resolve().parents[1]
    if Path.cwd().resolve().is_relative_to(checkout) or root.is_relative_to(checkout):
        parser.error("use an installed wheel outside the source checkout")
    forbidden = {"lurescope", "pickle", "joblib", "sklearn", "numpy", "torch"}
    if any(name.split(".")[0] in forbidden for name in sys.modules):
        parser.error("fresh interpreter without model frameworks required")
    if not (root / "lurescope/__init__.py").is_file():
        parser.error("installed LureScope initializer is missing")
    sys.path.insert(0, str(root))
    sys.meta_path.insert(0, ForbidModelFrameworks())
    with (
        patch.dict(os.environ, {}, clear=True),
        patch.object(socket, "socket", _network_forbidden),
        patch.object(socket, "create_connection", _network_forbidden),
        patch.object(socket, "getaddrinfo", _network_forbidden),
        tempfile.TemporaryDirectory(prefix="lurescope-installed-pilot-") as temporary,
    ):
        pilot = importlib.import_module("lurescope.operational_pilot")
        cli_module = importlib.import_module("lurescope.cli")
        cli = cli_module.main
        compatibility = importlib.import_module("lurescope.compatibility")
        if not compatibility.check_compatibility()["compatible"]:
            raise ValueError("installed producer lacks required finite-probe capabilities")
        strict_json = importlib.import_module("lurescope.json_limits").strict_json_loads
        if not Path(pilot.__file__).resolve().is_relative_to(root):
            raise ValueError("pilot imported from outside installed wheel")
        output = Path(temporary).resolve() / "pilot"
        receipt = pilot.run_operational_pilot(output)
        before = {p.name: p.read_bytes() for p in output.iterdir()}
        integrations = importlib.import_module("lurescope.integrations")
        entries = integrations.parse_inbox_manifest(before["manifest.jsonl"])
        processed = next(row for row in entries if row["status"] == "processed")
        altered_entry = json.loads(json.dumps(processed))
        altered_entry["assessment"]["label"] = (
            "benign" if processed["assessment"]["label"] == "fraud" else "fraud"
        )
        for output_format in integrations.EXPORT_FORMATS:
            _reject(lambda fmt=output_format: integrations.render_export([altered_entry], fmt))
            _reject(
                lambda fmt=output_format: integrations.render_export([processed, processed], fmt)
            )
        proof_module = importlib.import_module("lurescope.proof")
        flagged_proof = proof_module.create_email_proof(
            b"Subject: Synthetic review\n\nA local verification message.", threshold=0.0,
        )
        flagged_proof["predicate"]["assessment"]["risk_tier"] = "low"
        if proof_module.verify_proof(flagged_proof)["valid"]:
            raise ValueError("installed proof accepted downgraded flagged risk")
        context_entry = json.loads(json.dumps(processed))
        context_entry["assessment"].update(
            fraud_probability=0.1, threshold=0.5, label="benign",
            evidence_codes=["authentication_results_uninterpreted"],
        )
        context_entry.update(risk_tier="low", recommended_action="continue_normal_controls")
        context_entry["resilience"].update(
            clean_flagged=False, eligible_attack_count=0, evasion_count=0,
            defense_recovery_count=0,
        )
        for output_format in integrations.EXPORT_FORMATS:
            _reject(lambda fmt=output_format: integrations.render_export([context_entry], fmt))
        context_entry.update(risk_tier="review", recommended_action="hold_and_verify_sender")
        for output_format in integrations.EXPORT_FORMATS:
            integrations.render_export([context_entry], output_format)
        if pilot.verify_operational_pilot(output) != receipt:
            raise ValueError("installed pilot did not reproduce its receipt")
        if before != {p.name: p.read_bytes() for p in output.iterdir()}:
            raise ValueError("installed pilot verification changed evidence")
        registered = Path(temporary) / "retained-plan.json"
        registered.write_bytes(before["pilot-plan.json"])
        arguments = ["shadow", "verify-gate", str(output), "--plan", str(registered)]
        with contextlib.redirect_stdout(io.StringIO()):
            if cli(arguments) != 0:
                raise ValueError("installed read-only gate command failed")
        if before != {p.name: p.read_bytes() for p in output.iterdir()}:
            raise ValueError("installed gate command changed evidence")
        gate_path = output / "pilot-gate.json"
        changed_gate = json.loads(before[gate_path.name])
        changed_gate["metrics"]["processed_count"] += 1
        gate_path.write_text(json.dumps(changed_gate), encoding="utf-8")
        changed_bytes = gate_path.read_bytes()
        with contextlib.redirect_stderr(io.StringIO()):
            if cli(arguments) != 2:
                raise ValueError("installed gate command accepted inconsistent evidence")
        if gate_path.read_bytes() != changed_bytes:
            raise ValueError("installed gate command silently repaired inconsistent evidence")
        gate_path.write_bytes(before[gate_path.name])

        review_module = importlib.import_module("lurescope.label_review")
        first_review = Path(temporary) / "first-review.jsonl"
        second_review = Path(temporary) / "second-review.jsonl"
        first_review.write_bytes(before["analyst-labels.jsonl"])
        label_rows = [json.loads(line) for line in first_review.read_bytes().splitlines()]
        label_rows = label_rows[:-1]
        label_rows[0]["label"] = "uncertain"
        label_rows[0]["reason_code"] = "insufficient_evidence"
        second_review.write_text("".join(json.dumps(row) + "\n" for row in label_rows))
        review_output = Path(temporary) / "review-comparison"
        review_args = [str(output), "--first", str(first_review),
                       "--second", str(second_review), "--out", str(review_output)]
        with contextlib.redirect_stdout(io.StringIO()):
            if cli(["shadow", "compare-labels", *review_args]) != 1:
                raise ValueError("installed comparison lost review gaps")
            if cli(["shadow", "verify-label-comparison", *review_args]) != 0:
                raise ValueError("installed review comparison did not reproduce")
        reviewed = json.loads((review_output / "comparison.json").read_bytes())
        if (reviewed["comparison"]["cases_missing_review"] != 1
                or reviewed["comparison"]["cases_requiring_review"] != 2):
            raise ValueError("installed comparison silently resolved missing or uncertain reviews")
        queue_path = review_output / "review-queue.json"
        queue_path.write_bytes(queue_path.read_bytes() + b"\n")
        with contextlib.redirect_stdout(io.StringIO()):
            if cli(["shadow", "verify-label-comparison", *review_args]) != 1:
                raise ValueError("installed review replay did not bind its queue")
        if before != {p.name: p.read_bytes() for p in output.iterdir()}:
            raise ValueError("installed label comparison changed the pilot")
        if not Path(review_module.__file__).resolve().is_relative_to(root):
            raise ValueError("review comparison escaped installed root")

        policy_module = importlib.import_module("lurescope.policy")
        policy_path = Path(temporary) / "monitor-policy.json"
        policy_path.write_text(json.dumps({
            "schema_version": 1, "policy_id": "synthetic-installed-monitor",
            "detector": "tfidf-logreg", "task": "fraud", "threshold": .5,
            "objective": "max_mcc", "validation_records": 2,
            "validation_sha256": "a" * 64,
        }), encoding="utf-8")
        policy, policy_digest = policy_module.load_policy_with_digest(str(policy_path))
        if policy_digest != hashlib.sha256(policy_path.read_bytes()).hexdigest():
            raise ValueError("installed policy loader did not bind exact bytes")
        monitor = Path(temporary) / "monitor"
        with contextlib.redirect_stdout(io.StringIO()):
            if cli(["monitor", "init", "--out", str(monitor), "--policy", str(policy_path)]) != 0:
                raise ValueError("installed policy-bound monitor setup failed")
        watch = importlib.import_module("lurescope.watch")
        if watch.verify_monitor_bundle(monitor)["valid"] is not True:
            raise ValueError("installed monitor did not verify")
        control = json.loads((monitor / watch.PLAN_FILE).read_bytes())["control"]
        if (control["policy_sha256"] != policy_digest or control["threshold"] != policy.threshold):
            raise ValueError("installed monitor did not bind its validated policy")
        raw_public = before["lureeval-public.pem"]
        if cli_module._read_public_key(str(output / "lureeval-public.pem")) != raw_public:
            raise ValueError("installed public-key reader altered key bytes")
        large_key = Path(temporary) / "oversized-public.pem"
        large_key.write_bytes(b"x" * (64 * 1024 + 1))
        _reject(lambda: cli_module._read_public_key(str(large_key)))
        for payload in (
            b'{"x": 1, "x": 2}', b'{"x": 1e999}', b'{"x": "\\ud800"}',
            b'[' * 129 + b'0' + b']' * 129,
        ):
            _reject(lambda payload=payload: strict_json(payload))
        receipt_path = output / "operational-pilot-receipt.json"
        altered = json.loads(before[receipt_path.name])
        altered["privacy"]["synthetic_only"] = 1
        receipt_path.write_text(json.dumps(altered), encoding="utf-8")
        _reject(lambda: pilot.verify_operational_pilot(output))
        receipt_path.write_bytes(before[receipt_path.name])

        def rebind(*names):
            altered_receipt = json.loads(before[receipt_path.name])
            for item in altered_receipt["artifacts"]:
                if item["file"] in names:
                    raw = (output / item["file"]).read_bytes()
                    item.update(sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw))
            receipt_path.write_text(json.dumps(altered_receipt), encoding="utf-8")

        oscal_path = output / "oscal-assessment-results.json"
        oscal = json.loads(before[oscal_path.name])
        oscal["assessment-results"]["results"][0]["observations"] = []
        oscal_path.write_text(json.dumps(oscal), encoding="utf-8")
        rebind(oscal_path.name)
        _reject(lambda: pilot.verify_operational_pilot(output))
        oscal_path.write_bytes(before[oscal_path.name])
        receipt_path.write_bytes(before[receipt_path.name])

        other = Path(temporary) / "other-pilot"
        pilot.run_operational_pilot(other)
        for name in ("lureeval.dsse.json", "lureeval-public.pem"):
            (output / name).write_bytes((other / name).read_bytes())
        rebind("lureeval.dsse.json", "lureeval-public.pem")
        _reject(lambda: pilot.verify_operational_pilot(output))
        for name in ("lureeval.dsse.json", "lureeval-public.pem", receipt_path.name):
            (output / name).write_bytes(before[name])

        _check_pilot_attempt(root, output, before)
    print("verified installed offline pilot, strict intake, replay, cohort-bound artifacts "
          "and pilot-attempt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
