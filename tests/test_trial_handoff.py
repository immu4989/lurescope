"""Offline supplier scoring needs no assessor labels, secret mapping or provider."""

import json
import os
import socket

import pytest

from lurescope import trial_handoff as runner
from lurescope.cli import main
from lurescope.portable_tfidf import PortableTfidfDetector

try:
    from lurebench.trial_handoff import admit_trial_handoff_request
except ImportError:
    HAS_PRODUCER = False
else:
    HAS_PRODUCER = callable(admit_trial_handoff_request)
paired = pytest.mark.skipif(not HAS_PRODUCER, reason="needs matching trial-handoff producer")


@pytest.fixture(autouse=True)
def research_mode(monkeypatch):
    monkeypatch.delenv("LURESCOPE_POLICY_ENFORCEMENT", raising=False)


@pytest.fixture
def shared(tmp_path):
    if not HAS_PRODUCER:
        pytest.skip("needs paired trial-handoff producer")
    from lurebench.schema import Lure, save_jsonl
    from lurebench.trial_handoff import prepare_trial_handoff
    from lurebench.trials import prepare_trials

    identity = runner.describe_evaluator()
    dataset = tmp_path / "private.jsonl"
    save_jsonl(
        [
            Lure("PRIVATE-A", "Please verify your bank account", 1, "ai", "phishing"),
            Lure("PRIVATE-B", "Tomorrow is the weekly team meeting", 0, "human", "benign"),
        ],
        dataset,
    )
    study = tmp_path / "study"
    prepare_trials(
        dataset,
        study,
        task="fraud",
        name=identity["detector"]["name"],
        context=identity["detector"]["context"],
        trials=3,
        threshold=0.5,
    )
    handoff = tmp_path / "handoff"
    prepare_trial_handoff(dataset, study / "plan.json", handoff)
    return handoff / "share/request.json", handoff / "share/response-template.json"


def test_actual_scoring_and_private_assessor_rejoin(shared, tmp_path, monkeypatch):
    from lurebench.trial_handoff import convert_trial_handoff, verify_trial_handoff_outcomes
    from lurebench.trials import evaluate_trials

    from lurescope import service

    def forbidden(*args, **kwargs):
        pytest.fail("network/provider path invoked")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(service, "_detector", forbidden)
    seen, original = [], PortableTfidfDetector.score

    def observe(self, record):
        assert set(vars(record)) == {"text"}
        seen.append(record.text)
        return original(self, record)

    monkeypatch.setattr(PortableTfidfDetector, "score", observe)
    output = tmp_path / "evaluated"
    summary = runner.run_trial_handoff(*shared, output)
    assert len(seen) == 6  # No hidden automatic replay or retry during run.
    assert summary["counts"] == {"scored": 6, "error": 0, "abstained": 0, "pending": 0}
    assert summary["scoring_calls"] == 6 and summary["state"] == "completed"
    request = json.loads(shared[0].read_bytes())
    assert seen == [row["text"] for row in request["records"] for _ in range(3)]
    assert (output / "request.json").read_bytes() == shared[0].read_bytes()
    rows = json.loads((output / "response.json").read_bytes())["outcomes"]
    for identifier in {row["id"] for row in rows}:
        assert len({row["score"] for row in rows if row["id"] == identifier}) == 1
    before = {path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in output.iterdir()}
    assert runner.verify_trial_handoff(output)["matches_replay"]
    assert len(seen) == 12  # Explicit verification recomputes; not another reported run.
    assert before == {
        path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in output.iterdir()
    }
    converted = tmp_path / "converted"
    inputs = (
        tmp_path / "private.jsonl",
        tmp_path / "study/plan.json",
        tmp_path / "handoff",
        output / "response.json",
    )
    conversion = convert_trial_handoff(*inputs, converted)
    assert conversion["state"] == "completed"
    assert verify_trial_handoff_outcomes(*inputs, converted)["matches_replay"]
    assert (
        evaluate_trials(inputs[0], inputs[1], converted / "outcomes.json")["attempts"]["outcomes"][
            "scored"
        ]
        == 6
    )
    assert "Please verify" not in json.dumps(summary) and "PRIVATE-A" not in json.dumps(summary)
    if os.name == "posix":
        assert output.stat().st_mode & 0o777 == 0o700
        assert all(path.stat().st_mode & 0o777 == 0o600 for path in output.iterdir())


@pytest.mark.parametrize("mode", ["bound", "risk_controlled_bound", "invalid"])
def test_enforced_policy_stops_before_producer_or_inputs(tmp_path, monkeypatch, mode):
    monkeypatch.setenv("LURESCOPE_POLICY_ENFORCEMENT", mode)
    monkeypatch.setattr(runner, "_api", lambda: pytest.fail("producer loaded before policy guard"))
    for operation in (
        lambda: runner.describe_evaluator(),
        lambda: runner.run_trial_handoff(
            tmp_path / "missing", tmp_path / "missing", tmp_path / "out"
        ),
        lambda: runner.verify_trial_handoff(tmp_path / "missing"),
    ):
        with pytest.raises(RuntimeError):
            operation()


def test_missing_producer_has_no_compatibility_fallback(tmp_path, monkeypatch, capsys):
    def missing():
        raise RuntimeError("PRIVATE-ERROR")

    monkeypatch.setattr(runner, "_api", missing)
    assert main(["trial-handoff", "describe"]) == 2
    assert "PRIVATE-ERROR" not in capsys.readouterr().err


@pytest.mark.skipif(HAS_PRODUCER, reason="tests actual public producer missing capability")
def test_public_producer_reports_missing_capability(capsys):
    assert main(["trial-handoff", "describe"]) == 2
    assert "ImportError" not in capsys.readouterr().err


def rewrite_request(shared, mutate):
    import hashlib

    request = json.loads(shared[0].read_bytes())
    template = json.loads(shared[1].read_bytes())
    mutate(request)
    raw = json.dumps(request).encode()
    shared[0].write_bytes(raw)
    for key in ("task", "positive_class", "detector", "trials", "score_semantics"):
        template[key] = request[key]
    template["request_sha256"] = hashlib.sha256(raw).hexdigest()
    by_id = {row["id"]: row for row in request["records"]}
    for row in template["outcomes"]:
        row["text_sha256"] = hashlib.sha256(by_id[row["id"]]["text"].encode()).hexdigest()
    shared[1].write_text(json.dumps(template))


def test_provenance_rejects_before_loading_model(shared, tmp_path, monkeypatch):
    rewrite_request(
        shared, lambda value: value.update(task="provenance", positive_class="ai_authored")
    )
    monkeypatch.setattr(runner, "_model", lambda: pytest.fail("model loaded for unsupported task"))
    with pytest.raises(ValueError, match="fraud only"):
        runner.run_trial_handoff(*shared, tmp_path / "absent")
    assert not (tmp_path / "absent").exists()


@pytest.mark.parametrize("field", ["name", "context"])
def test_wrong_identity_cannot_score_under_another_declaration(
    shared, tmp_path, monkeypatch, field
):
    rewrite_request(shared, lambda value: value["detector"].update({field: "other"}))
    monkeypatch.setattr(
        PortableTfidfDetector, "score", lambda *args: pytest.fail("scored mismatched identity")
    )
    with pytest.raises(ValueError, match="exact model"):
        runner.run_trial_handoff(*shared, tmp_path / "absent")


@pytest.mark.parametrize("limit", ["MAX_SCORING_BYTES", "MAX_TEXT_CHARS", "MAX_BYTES"])
def test_work_budget_is_checked_before_loading_or_scoring_model(
    shared, tmp_path, monkeypatch, limit
):
    monkeypatch.setattr(runner, limit, 1)
    monkeypatch.setattr(runner, "_model", lambda: pytest.fail("model loaded before work admission"))
    with pytest.raises(ValueError):
        runner.run_trial_handoff(*shared, tmp_path / "absent")
    assert not (tmp_path / "absent").exists()


@pytest.mark.parametrize("bad", [None, True, float("nan"), float("inf"), -0.1, 1.1, "0.5"])
def test_invalid_model_outputs_are_explicit_errors_not_retries(shared, tmp_path, monkeypatch, bad):
    calls = []

    def invalid(self, record):
        calls.append(record)
        return bad

    monkeypatch.setattr(PortableTfidfDetector, "score", invalid)
    output = tmp_path / "errors"
    report = runner.run_trial_handoff(*shared, output)
    assert report["state"] == "completed_with_errors" and len(calls) == 6
    assert report["counts"]["error"] == 6 and report["counts"]["scored"] == 0
    assert all(
        row["error_code"] == "invalid_output" and row["score"] is None
        for row in json.loads((output / "response.json").read_bytes())["outcomes"]
    )
    assert runner.verify_trial_handoff(output)["matches_replay"]
    assert len(calls) == 12


@pytest.mark.parametrize("error", [ValueError, RuntimeError, OverflowError])
def test_known_execution_failures_are_retained_without_diagnostics(
    shared, tmp_path, monkeypatch, error
):
    original, calls = PortableTfidfDetector.score, []

    def faulty(self, record):
        calls.append(record)
        if len(calls) == 2:
            raise error("PRIVATE diagnostic")
        return original(self, record)

    monkeypatch.setattr(PortableTfidfDetector, "score", faulty)
    output = tmp_path / "errors"
    report = runner.run_trial_handoff(*shared, output)
    assert report["counts"]["error"] == 1 and report["scoring_calls"] == 6
    assert "PRIVATE diagnostic" not in "".join(path.read_text() for path in output.iterdir())
    calls.clear()
    assert runner.verify_trial_handoff(output)["matches_replay"]


@pytest.mark.parametrize("name", ["response.json", "run.json"])
def test_forged_output_is_a_read_only_mismatch(shared, tmp_path, name):
    output = tmp_path / "run"
    runner.run_trial_handoff(*shared, output)
    target = output / name
    target.write_bytes(target.read_bytes() + b" ")
    before = target.read_bytes(), target.stat().st_mtime_ns
    assert not runner.verify_trial_handoff(output)["matches_replay"]
    assert before == (target.read_bytes(), target.stat().st_mtime_ns)


def test_model_identity_mutation_aborts_before_publication(shared, tmp_path, monkeypatch):
    original = runner.detector_binding
    calls = 0

    def changed(model):
        nonlocal calls
        calls += 1
        result = original(model)
        if calls > 1:
            result["artifact_sha256"] = "0" * 64
        return result

    monkeypatch.setattr(runner, "detector_binding", changed)
    with pytest.raises(ValueError, match="binding changed"):
        runner.run_trial_handoff(*shared, tmp_path / "absent")
    assert not (tmp_path / "absent").exists()


def test_request_changes_during_scoring_abort_before_output(shared, tmp_path, monkeypatch):
    original = PortableTfidfDetector.score

    def changing(self, record):
        shared[0].write_bytes(shared[0].read_bytes() + b" ")
        return original(self, record)

    monkeypatch.setattr(PortableTfidfDetector, "score", changing)
    with pytest.raises(ValueError, match="changed while scoring"):
        runner.run_trial_handoff(*shared, tmp_path / "absent")
    assert not (tmp_path / "absent").exists()


def test_existing_output_is_not_overwritten_or_rescored(shared, tmp_path, monkeypatch):
    output = tmp_path / "run"
    runner.run_trial_handoff(*shared, output)
    before = {path.name: path.read_bytes() for path in output.iterdir()}
    monkeypatch.setattr(runner, "_model", lambda: pytest.fail("model loaded for existing output"))
    with pytest.raises(FileExistsError):
        runner.run_trial_handoff(*shared, output)
    assert before == {path.name: path.read_bytes() for path in output.iterdir()}


def test_cli_complete_error_and_replay_states(shared, tmp_path, capsys, monkeypatch):
    assert main(["trial-handoff", "describe"]) == 0
    assert json.loads(capsys.readouterr().out)["task"] == "fraud"
    arguments = ["--request", str(shared[0]), "--template", str(shared[1])]
    output = tmp_path / "run"
    assert main(["trial-handoff", "run", *arguments, "--out", str(output)]) == 0
    assert main(["trial-handoff", "verify", str(output)]) == 0
    monkeypatch.setattr(PortableTfidfDetector, "score", lambda *args: None)
    assert main(["trial-handoff", "verify", str(output)]) == 1
    assert main(["trial-handoff", "run", *arguments, "--out", str(tmp_path / "errors")]) == 1
    shared[0].write_text('{"SECRET":0,"SECRET":1}')
    assert main(["trial-handoff", "run", *arguments, "--out", str(tmp_path / "absent")]) == 2
    assert "SECRET" not in capsys.readouterr().err


@pytest.mark.parametrize("index", [0, 1])
def test_symlink_inputs_are_rejected(shared, tmp_path, index):
    inputs = list(shared)
    link = tmp_path / "link"
    link.symlink_to(inputs[index])
    inputs[index] = link
    with pytest.raises(ValueError):
        runner.run_trial_handoff(*inputs, tmp_path / "absent")


def test_replay_requires_private_complete_bundle(shared, tmp_path):
    output = tmp_path / "run"
    runner.run_trial_handoff(*shared, output)
    if os.name == "posix":
        output.chmod(0o755)
        with pytest.raises(ValueError, match="private"):
            runner.verify_trial_handoff(output)
        output.chmod(0o700)
        (output / "run.json").chmod(0o644)
        with pytest.raises(ValueError):
            runner.verify_trial_handoff(output)
        (output / "run.json").chmod(0o600)
    (output / "extra").write_text("extra")
    with pytest.raises(ValueError, match="extra"):
        runner.verify_trial_handoff(output)


def test_bundle_changes_during_replay_are_rejected(shared, tmp_path, monkeypatch):
    output = tmp_path / "run"
    runner.run_trial_handoff(*shared, output)
    original = runner._evaluate

    def changed(*args):
        result = original(*args)
        (output / "response.json").write_bytes(b"{}")
        return result

    monkeypatch.setattr(runner, "_evaluate", changed)
    with pytest.raises(ValueError, match="changed during replay"):
        runner.verify_trial_handoff(output)


def test_interrupted_publication_does_not_publish_run_record(shared, tmp_path, monkeypatch):
    api = runner._api()
    original = api.write

    def interrupted(path, raw):
        if path.name == "response.json":
            raise OSError("synthetic write interruption")
        return original(path, raw)

    api.write = interrupted
    monkeypatch.setattr(runner, "_api", lambda: api)
    output = tmp_path / "partial"
    with pytest.raises(OSError):
        runner.run_trial_handoff(*shared, output)
    assert not (output / "run.json").exists()
    with pytest.raises(ValueError, match="incomplete"):
        runner.verify_trial_handoff(output)


@paired
def test_actual_offline_demo_and_create_only_output(tmp_path):
    import importlib.util
    from pathlib import Path

    spec = importlib.util.spec_from_file_location(
        "local_trial_demo", Path(__file__).parents[1] / "scripts/run_trial_handoff_demo.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    output = tmp_path / "demo"
    result = module.run(output)
    assert result["synthetic_inputs"] and result["provider_calls"] == 0
    assert result["initial_local_scoring_calls"] == 6
    assert result["reverification_local_scoring_calls"] == 6
    assert result["matches_replay"] and result["state"] == "completed"
    before = (output / "demo.json").read_bytes()
    with pytest.raises(FileExistsError):
        module.run(output)
    assert (output / "demo.json").read_bytes() == before
