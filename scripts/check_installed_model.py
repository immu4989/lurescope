"""Check data-only default scoring from a trusted local wheel, outside checkout.

Run in a fresh interpreter after installing the wheel with --no-deps --target.
No providers, downloads, model deserialization, or production traffic are used.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib
import io
import json
import math
import os
import sys
import tempfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch


class ForbidModelFrameworks:
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split(".")[0] in {"pickle", "joblib", "sklearn", "numpy", "torch"}:
            raise ImportError("executable model framework forbidden in portable serving check")
        return None


class SyntheticTerminal(io.StringIO):
    def isatty(self):
        return True


def _check_unrouted(work):
    """A fixed six-case frame, real draw, two clean judgments and one missing."""
    from lurescope import shadow, unrouted, unrouted_inspection
    from lurescope.cli import main

    source, bundle = work / "notices", work / "shadow"
    source.mkdir()
    for i in range(6):
        (source / f"{i}.eml").write_bytes(f"Subject: Library {i}\n\nCalendar notes.".encode())
    shadow.run_shadow_inbox([source], bundle, detector_name="heuristic-v0", threshold=.5)
    plan, draw, log = work / "plan", work / "draw", work / "sample.jsonl"
    design = unrouted.plan(bundle, plan, sample=3, protocol_sha256="a" * 64)
    if design["population"] != 6:
        raise ValueError("installed audit frame lost synthetic cases")
    pins = {"expected_plan_sha256": design["plan_sha256"]}
    drawn = unrouted.draw(bundle, plan, draw, **pins)
    pins["expected_draw_sha256"] = drawn["draw_sha256"]
    if unrouted.verify_draw(bundle, plan, draw, **pins) != drawn:
        raise ValueError("installed sample selection did not reproduce")
    stdout = io.StringIO()
    with (patch.object(sys, "stdin", SyntheticTerminal("b\nb\nq\n")),
          contextlib.redirect_stderr(SyntheticTerminal()), contextlib.redirect_stdout(stdout)):
        status = main([
            "audit-unrouted", "record", str(bundle), "--plan", str(plan),
            "--expected-plan-sha256", design["plan_sha256"], "--draw", str(draw),
            "--expected-draw-sha256", drawn["draw_sha256"], "--out", str(log),
        ])
    if status or "case-" in stdout.getvalue():
        raise ValueError("installed sample recording failed")
    pins["expected_labels_sha256"] = json.loads(stdout.getvalue())["labels_sha256"]
    inputs = bundle, plan, draw, log, work / "bound"
    result = unrouted.report(*inputs, **pins)
    checked = unrouted_inspection.inspect_report(
        inputs[-1], expected_report_sha256=result["report_sha256"],
    )
    if checked["sources_verified"] is not False or checked["bound"] != result["bound"]:
        raise ValueError("installed aggregate inspection misstates source verification")
    if (result["bound"]["upper_total"] != 4 or result["bound"]["unresolved"] != 1
            or result != unrouted.verify(*inputs, **pins)):
        raise ValueError("installed sample audit lost a missing review")


def _check_review_assignments(work, dataset, scope_cli):
    """Exercise the two installed packages with a synthetic one-case terminal."""
    from lurebench.label_assignments import (
        merge_label_responses,
        prepare_label_assignments,
        verify_label_responses,
    )

    folder = work / "assignments"
    dispatch = prepare_label_assignments(
        dataset, folder, reviewers=["synthetic-a", "synthetic-b"],
        rubric="demo-v1", include_private_source=True,
    )
    replies = []
    for slot, answer in (("first", "b"), ("second", "f")):
        output = work / f"{slot}-reply.json"
        stdout, terminal = io.StringIO(), SyntheticTerminal()
        with (patch.object(sys, "stdin", SyntheticTerminal(answer + "\n")),
              contextlib.redirect_stderr(terminal), contextlib.redirect_stdout(stdout)):
            status = scope_cli([
                "review-assignment", "--assignment", str(folder / f"{slot}.json"),
                "--expected-sha256", dispatch[f"{slot}_sha256"],
                "--out", str(output), "--show-private-text",
            ])
        if (status or "Synthetic installed fixture" not in terminal.getvalue()
                or "Synthetic installed fixture" in stdout.getvalue()
                or "Synthetic installed fixture" in output.read_text(encoding="utf-8")):
            raise ValueError("installed assignment boundary failed")
        replies.append(output)
    sources = (dataset, folder / "coordinator.json", *replies, work / "merged.json")
    opts = {"expected_coordinator_sha256": dispatch["coordinator_sha256"]}
    merged = merge_label_responses(*sources, **opts)
    if (merged["coverage"]["pairs"]["benign/fraud"] != 1
            or not verify_label_responses(*sources, **opts)["matches_replay"]):
        raise ValueError("installed reviewer responses did not preserve ordered disagreement")


def _check_label_sensitivity():
    """Exercise both installed CLIs using synthetic inputs, never real inference."""
    from lurebench.label_evidence import prepare_label_evidence
    from lurebench.label_rates import write_label_rates
    from lurebench.label_review import export_label_review
    from lurebench.label_sensitivity import write_label_sensitivity
    from lurebench.schema import Lure, save_jsonl
    from lurebench.trials import prepare_trials

    from lurescope.cli import main as scope_cli

    with tempfile.TemporaryDirectory(prefix="lurescope-reference-install-") as directory:
        work = Path(directory)
        dataset = work / "messages.jsonl"
        save_jsonl([Lure("synthetic", "Synthetic installed fixture", 1, "human", "phishing")],
                   dataset)
        _check_review_assignments(work, dataset, scope_cli)
        sources = [dataset]
        for name, score in (("baseline", .1), ("candidate", .9)):
            study = work / name
            prepare_trials(dataset, study, task="fraud", name=name,
                           context="synthetic-installed-check", trials=2, threshold=.5)
            outcomes = json.loads((study / "outcomes.json").read_bytes())
            for row in outcomes["outcomes"]:
                row.update(status="scored", score=score)
            observed = work / f"{name}-observed.json"
            observed.write_text(json.dumps(outcomes))
            sources.extend((study / "plan.json", observed))
        evidence = work / "evidence.json"
        prepare_label_evidence(dataset, evidence, reviewers=["synthetic-a", "synthetic-b"],
                               rubric="synthetic-installed-check")
        report_path = work / "report.json"
        report = write_label_sensitivity(*sources, evidence, report_path)
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            result = scope_cli(["inspect-label-sensitivity", str(report_path)])
        inspected = json.loads(captured.getvalue())
        if (result != 0 or inspected["status"] != "reported_unverified"
                or inspected["source_verified"] is not False
                or inspected["original"]["correct"] != 2
                or inspected["observed"]["correct"] != {
                    "lower": -2, "upper": 2, "direction": "unresolved",
                }):
            raise ValueError("installed reference inspector lost sensitivity or overstated trust")
        report["analysis"]["observed"]["correct"]["lower"] = 2
        report_path.write_text(json.dumps(report))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            if scope_cli(["inspect-label-sensitivity", str(report_path)]) != 2:
                raise ValueError("installed reference inspector accepted forged arithmetic")
        rate_path = work / "rates.json"
        rates = write_label_rates(*sources, evidence, rate_path)
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            result = scope_cli(["inspect-label-rates", str(rate_path)])
        inspected = json.loads(captured.getvalue())
        false_alarm = inspected["analysis"]["metrics"]["false_positive_response"]
        if (result != 0 or inspected["status"] != "reported_unverified"
                or inspected["source_verified"] is not False
                or false_alarm["class_presence"] != "sometimes_absent"
                or false_alarm["observed"]["lower"] != {"numerator": 2, "denominator": 2}):
            raise ValueError("installed rate inspector lost conditional class or neutral trust")
        bundle = work / "private-handoff"
        receipt = export_label_review(*sources, evidence, rate_path, bundle, kind="rates",
                                      include_private_source=True)
        args = ["check-review-transfer", "--bundle", str(bundle), "--kind", "rates",
                "--expected-manifest-sha256", receipt["manifest_sha256"]]
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            status = scope_cli(args)
        received = json.loads(captured.getvalue())
        if (status != 0 or received["status"] != "bytes_match"
                or received["source_replayed"] is not False
                or received["origin_authenticated"] is not False):
            raise ValueError("installed transfer check lost its independent byte-only boundary")
        (bundle / "report.json").write_bytes(rate_path.read_bytes() + b" ")
        with contextlib.redirect_stdout(io.StringIO()):
            if scope_cli(args) != 1:
                raise ValueError("installed transfer check missed changed report bytes")
        rates["analysis"]["metrics"]["false_positive_response"]["class_presence"] = "always_present"
        rate_path.write_text(json.dumps(rates))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            if scope_cli(["inspect-label-rates", str(rate_path)]) != 2:
                raise ValueError("installed rate inspector accepted a fabricated class guarantee")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installed-root", type=Path, required=True)
    args = parser.parse_args(argv)
    root = args.installed_root.resolve(strict=True)
    checkout = Path(__file__).resolve().parents[1]
    if Path.cwd().resolve().is_relative_to(checkout):
        parser.error("run outside the source checkout")
    forbidden = {"lurescope", "joblib", "pickle", "sklearn", "numpy", "torch"}
    if any(name.split(".")[0] in forbidden for name in sys.modules):
        parser.error("use a fresh interpreter without model frameworks")
    if not (root / "lurescope/__init__.py").is_file():
        parser.error("installed LureScope initializer is missing")
    sys.path.insert(0, str(root))
    sys.meta_path.insert(0, ForbidModelFrameworks())
    service = importlib.import_module("lurescope.service")
    policy_module = importlib.import_module("lurescope.policy")
    calibration = importlib.import_module("lurebench.calibration")
    portable = importlib.import_module("lurescope.portable_tfidf")
    compatibility = importlib.import_module("lurescope.compatibility")
    with patch.object(service, "_detector", side_effect=AssertionError("probe loaded a model")):
        report = compatibility.check_compatibility()
        if (report["profile"] != "lurescope-producer-capabilities-v5"
                or len(report["checks"]) != 14 or report["compatible"] is not True
                or [row["capability"] for row in report["checks"][9:]] != [
                    "reference-label-sensitivity", "conditional-reference-rates",
                    "private-label-review", "private-trial-review", "finite-population-audit",
                ] or any(row["status"] != "supported" for row in report["checks"])):
            raise ValueError("installed producer lacks required evaluation capabilities")
        _check_label_sensitivity()
    with tempfile.TemporaryDirectory(prefix="lurescope-policy-check-") as directory:
        for objective in ("max_mcc", "target_fpr", "risk_controlled_fpr"):
            policy, _ = calibration.build_policy(
                "tfidf-logreg", "fraud", [str(i) for i in range(401)],
                [0] * 400 + [1], [.1] * 400 + [.9], objective, .01,
            )
            path = Path(directory) / f"{objective}.json"
            policy.save(str(path))
            loaded = policy_module.load_policy(str(path))
            status = policy_module.policy_status(loaded)
            if (loaded.policy_id != policy.policy_id or status["detector_binding"] != "name_only"
                    or status["detector_configuration_verified"] is not False):
                raise ValueError("installed policy lost evidence identity or binding limitation")
            binding = calibration.DetectorBinding(**portable.detector_binding(
                service._detector("tfidf-logreg"),
            ))
            bound, _ = calibration.build_policy(
                "tfidf-logreg", "fraud", [str(i) for i in range(401)],
                [0] * 400 + [1], [.1] * 400 + [.9], objective, .01, detector_binding=binding,
            )
            bound.save(str(path))
            loaded = policy_module.load_policy(str(path))
            if (loaded.schema_version != 3 or not service.policy_status_for_deployment(loaded)[
                    "detector_configuration_verified"]):
                raise ValueError("installed bound policy did not match actual detector")
            changed = replace(loaded, detector_binding=replace(
                loaded.detector_binding, runtime_sha256="f" * 64,
            ))
            try:
                service._check_policy_binding(changed, service._detector("tfidf-logreg"))
            except RuntimeError:
                pass
            else:
                raise ValueError("installed runtime mismatch was accepted")
        # The final loop artifact is an actual v3 risk-controlled policy.
        with patch.dict(os.environ, {
            "LURESCOPE_POLICY_PATH": str(path),
            "LURESCOPE_POLICY_SHA256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "LURESCOPE_POLICY_ENFORCEMENT": "risk_controlled_bound",
        }, clear=True):
            if not service.policy_readiness()["ready"]:
                raise ValueError("installed enforced policy was not ready")
            if service.score("Synthetic notes").policy_id != bound.policy_id:
                raise ValueError("installed scoring bypassed approved policy")
            for options in ({"threshold": .5}, {"detector_name": "heuristic-v0"},
                            {"engine": "ignored"}):
                try:
                    service.score("Synthetic notes", **options)
                except policy_module.PolicyRequestError:
                    pass
                else:
                    raise ValueError("installed enforcement accepted a client override")
            try:
                service.attack("Synthetic notes", "homoglyph")
            except policy_module.PolicyRequestError:
                pass
            else:
                raise ValueError("installed enforcement accepted exploration")
            os.environ.pop("LURESCOPE_POLICY_SHA256")
            if service.policy_readiness()["ready"]:
                raise ValueError("installed readiness ignored missing trust pin")
            try:
                service.score("Synthetic notes")
            except policy_module.PolicyRequirementError:
                pass
            else:
                raise ValueError("installed worker reused an unpinned policy")
    try:
        service.score("Synthetic input", detector_name="binoculars")
    except service.DetectorUnavailable:
        pass
    else:
        raise ValueError("installed fraud service accepted a provenance-only detector")
    detector = service._detector("tfidf-logreg")
    if not isinstance(detector, portable.PortableTfidfDetector):
        raise ValueError("default serving did not select the data-only model")
    for index in range(32):
        if service._detector("tfidf-logreg", f"unused-{index}", f"unused-{index}") is not detector:
            raise ValueError("ignored provider options multiplied installed local models")
    if len(service._LOCAL_DETECTORS) != 1:
        raise ValueError("installed detector cache retained unexpected entries")
    original_constructor = service.get_detector
    guard_env = ("LURESCOPE_ALLOW_UNSAFE_LLAMA_GUARD", "LURESCOPE_LLAMA_GUARD_REVISION")
    original_guard_env = {name: os.environ.get(name) for name in guard_env}
    try:
        service.get_detector = lambda *args, **kwargs: object()
        os.environ.pop(guard_env[0], None)
        try:
            service._detector("llama-guard-3")
        except service.DetectorUnavailable:
            pass
        else:
            raise ValueError("installed HTTP service allowed implicit optional model loading")
        os.environ[guard_env[0]] = "1"
        os.environ[guard_env[1]] = "a" * 40
        service._detector("llama-guard-3")  # Synthetic constructor only.
        os.environ.pop(guard_env[0])
        try:
            service._detector("llama-guard-3")
        except service.DetectorUnavailable:
            pass
        else:
            raise ValueError("installed warm model cache bypassed operator revocation")
        for name in ("llm-judge", "openai-moderation"):
            first = service._detector(name, "synthetic")
            if service._detector(name, "synthetic") is first:
                raise ValueError("installed service retained a provider detector")
        for name in ("unknown", "llm-judge-provenance"):
            try:
                service._detector(name)
            except KeyError:
                pass
            else:
                raise ValueError("installed service constructed an unserved detector")
    finally:
        service.get_detector = original_constructor
        for name, value in original_guard_env.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        service._detector.cache_clear()
    # Fixed historical-model anchor plus threshold and signal smoke checks.
    result = service.score("Please verify your bank account", threshold=.5)
    if (
        not math.isclose(result.fraud_probability, .8944714598915419, abs_tol=1e-12,
                         rel_tol=0.)
        or result.label != "fraud" or not result.signals
    ):
        raise ValueError("installed default scoring changed from its reviewed anchor")
    proof_module = importlib.import_module("lurescope.proof")
    statement = proof_module.create_email_proof(
        b"Subject: Team notes\n\nPlease review the project notes.",
        created_at="2026-10-02T00:00:00Z", subject_salt=bytes(range(32)),
    )
    if not proof_module.verify_proof(statement)["valid"]:
        raise ValueError("installed data-only proof failed verification")
    repeated = proof_module.create_email_proof(
        b"Subject: Notes\n\nLinks http://192.0.2.1/ and http://192.0.2.2/",
        created_at="2026-10-02T00:00:00Z", subject_salt=bytes(range(32)),
    )
    assessment = repeated["predicate"]["assessment"]
    if (not proof_module.verify_proof(repeated)["valid"]
            or assessment["evidence_codes"] != ["ip_literal_url"]
            or assessment["url_count"] != 2):
        raise ValueError("installed proof lost repeated findings or emitted duplicate categories")
    with tempfile.TemporaryDirectory(prefix="lurescope-proof-write-") as directory:
        output = Path(directory) / "proof.json"
        publication = proof_module.write_proof(output, repeated)
        before = output.read_bytes()
        if not publication["valid"] or proof_module.load_proof(output) != repeated:
            raise ValueError("installed proof publication changed the artifact")
        if os.name == "posix" and output.stat().st_mode & 0o077:
            raise ValueError("installed proof publication granted group/world access")
        try:
            proof_module.write_proof(output, statement)
        except FileExistsError:
            pass
        else:
            raise ValueError("installed proof publication replaced existing evidence")
        if output.read_bytes() != before or list(Path(directory).glob(".lureproof-*.tmp")):
            raise ValueError("installed proof publication changed evidence or leaked staging files")
    triage = importlib.import_module("lurescope.triage")
    for header, codes in (
        ('mx.example; spf=pass reason="example spf=fail"', []),
        ("mx.example; spf = fail", ["email_authentication_failed"]),
        ("mx.example; spf/2=fail", ["authentication_results_uninterpreted"]),
    ):
        raw = ("Subject: Synthetic notes\nAuthentication-Results: " + header
               + "\n\nRoutine notes.").encode()
        observed_codes = [item.code for item in triage._context_evidence(triage.parse_email(raw))]
        if observed_codes != codes:
            raise ValueError("installed authentication header interpretation changed")
    auth_proof = proof_module.create_email_proof(
        b"Subject: Notes\nAuthentication-Results: mx.example; spf/2=fail\n\nRoutine notes.",
        created_at="2026-10-02T00:00:00Z", subject_salt=bytes(range(32)),
    )
    if (not proof_module.verify_proof(auth_proof)["valid"]
            or "authentication_results_uninterpreted" not in
            auth_proof["predicate"]["assessment"]["evidence_codes"]):
        raise ValueError("installed proof lost authentication interpretation gap")
    auth_proof["predicate"]["assessment"]["risk_tier"] = "low"
    if proof_module.verify_proof(auth_proof)["valid"]:
        raise ValueError("installed proof accepted a hidden context review cue")
    nested = (b"Content-Type: message/rfc822\n\n" * 1200
              + b"Subject: Notes\n\nOrdinary notes")
    wide = (b"Content-Type: multipart/mixed; boundary=wide\n\n"
            + b"--wide\nContent-Type: text/plain\n\nNotes\n" * 256
            + b"--wide--\n")
    nested_header = (b"From: " + b"(" * 1200 + b"comment" + b")" * 1200
                     + b" <sender@example.test>\n\nNotes")
    oversized_header = b"X-Padding: " + b"x" * 16384 + b"\n\nNotes"
    for raw in (nested, wide, nested_header, oversized_header):
        try:
            proof_module.create_email_proof(raw)
        except triage.EmailTooComplex:
            pass
        else:
            raise ValueError("installed proof creation accepted over-complex email")
    from lurebench.schema import Lure, save_jsonl

    from lurescope.regressions import run_local_regressions, verify_local_regressions

    with tempfile.TemporaryDirectory(prefix="lurescope-regression-check-") as directory:
        if not (root / "share/lurescope/spec/local-regression-run-v1.schema.json").is_file():
            raise ValueError("installed local regression schema missing")
        dataset, bundle = Path(directory) / "cases.jsonl", Path(directory) / "run"
        record = Lure(
            "synthetic", "Synthetic routine appointment reminder.", 0, "ai", "benign",
            generator="synthetic-fixture",
            meta={"evaluation_role": "development_regression", "synthetic": True,
                  "license": "Apache-2.0", "family_id": "synthetic",
                  "label_review": "synthetic_fixture"},
        )
        save_jsonl([record], dataset)
        from lurescope import calibrate

        policy_output = Path(directory) / "preserved-policy.json"
        policy_output.write_bytes(b"previous reviewed evidence")
        with patch.object(
            calibrate, "PortableTfidfDetector",
            side_effect=AssertionError("model constructed before metadata admission"),
        ):
            for meta in ({**record.meta, "review": "approved"}, {"review": "pending"}):
                save_jsonl([replace(record, meta=meta)], dataset)
                error = io.StringIO()
                with contextlib.redirect_stderr(error):
                    code = calibrate.main(["-d", str(dataset), "-o", str(policy_output)])
                if (code != 2 or error.getvalue() != "! calibration inputs rejected (ValueError)\n"
                        or policy_output.read_bytes() != b"previous reviewed evidence"):
                    raise ValueError("installed calibration metadata admission failed")
        save_jsonl([record], dataset)
        with patch.dict(os.environ, {}, clear=True):
            result = run_local_regressions(dataset, bundle, threshold=0.)
            if result["expectations_met"] or result["counts"]["mismatched"] != 1:
                raise ValueError("installed local regression hid a model mismatch")
            if verify_local_regressions(bundle) != result:
                raise ValueError("installed local regression did not reproduce")
            (bundle / "predictions.json").write_bytes(b"{}")
            try:
                verify_local_regressions(bundle)
            except ValueError:
                pass
            else:
                raise ValueError("installed regression admitted altered predictions")
        with patch.dict(os.environ, {"LURESCOPE_POLICY_ENFORCEMENT": "bound"}, clear=True):
            try:
                run_local_regressions(dataset, Path(directory) / "blocked", threshold=.5)
            except policy_module.PolicyRequestError:
                pass
            else:
                raise ValueError("installed regression bypassed enforced policy mode")

    from lurebench.trial_handoff import (
        convert_trial_handoff,
        prepare_trial_handoff,
        verify_trial_handoff_outcomes,
    )
    from lurebench.trials import evaluate_trials, prepare_trials

    from lurescope.trial_handoff import describe_evaluator, run_trial_handoff, verify_trial_handoff

    with tempfile.TemporaryDirectory(prefix="lurescope-handoff-check-") as directory:
        work = Path(directory)
        dataset = work / "private.jsonl"
        dataset.write_text(
            '{"id":"private-a","text":"Please verify your bank account","label":1,'
            '"source":"ai","typology":"phishing"}\n'
            '{"id":"private-b","text":"Tomorrow is the weekly meeting","label":0,'
            '"source":"human","typology":"benign"}\n'
        )
        with patch.dict(os.environ, {}, clear=True):
            declaration = describe_evaluator()["detector"]
            prepare_trials(dataset, work / "study", task="fraud", name=declaration["name"],
                           context=declaration["context"], trials=3, threshold=.5)
            plan = work / "study/plan.json"
            prepare_trial_handoff(dataset, plan, work / "handoff")
            result = run_trial_handoff(
                work / "handoff/share/request.json",
                work / "handoff/share/response-template.json", work / "evaluated",
            )
            if result["scoring_calls"] != 6 or result["counts"] != {
                "scored": 6, "error": 0, "abstained": 0, "pending": 0,
            }:
                raise ValueError("installed handoff did not account for six actual local calls")
            if not verify_trial_handoff(work / "evaluated")["matches_replay"]:
                raise ValueError("installed local handoff scores did not reproduce")
            inputs = (dataset, plan, work / "handoff", work / "evaluated/response.json")
            convert_trial_handoff(*inputs, work / "converted")
            if not verify_trial_handoff_outcomes(*inputs, work / "converted")["matches_replay"]:
                raise ValueError("installed assessor rejoin did not reproduce")
            assessed = evaluate_trials(dataset, plan, work / "converted/outcomes.json")
            if assessed["state"] != "completed":
                raise ValueError("installed local handoff lost a completed coordinate")
            response = work / "evaluated/response.json"
            response.write_bytes(response.read_bytes() + b" ")
            if verify_trial_handoff(work / "evaluated")["matches_replay"]:
                raise ValueError("installed handoff replay accepted changed evidence")
        with patch.dict(os.environ, {"LURESCOPE_POLICY_ENFORCEMENT": "bound"}, clear=True):
            try:
                describe_evaluator()
            except policy_module.PolicyRequestError:
                pass
            else:
                raise ValueError("installed trial handoff bypassed enforced policy mode")

    with tempfile.TemporaryDirectory(prefix="lurescope-audit-") as directory:
        _check_unrouted(Path(directory))
    for name, module in list(sys.modules.items()):
        if name == "lurescope" or name.startswith("lurescope."):
            location = getattr(module, "__file__", None)
            if location is None or not Path(location).resolve().is_relative_to(root):
                raise ValueError("LureScope import escaped the installed root")
    print("PASS installed data-only scoring, regression and trial handoff replay, "
          "private proof publication, "
          "and MIME/header limits "
          "with model frameworks blocked")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
