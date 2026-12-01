"""Actual local scoring is private, model-bound, offline and development-only."""

import importlib.util
import json
import os
import socket

import pytest

from lurescope import regressions
from lurescope.cli import main
from lurescope.portable_tfidf import PortableTfidfDetector

HAS_PRODUCER = importlib.util.find_spec("lurebench.regressions") is not None
paired = pytest.mark.skipif(not HAS_PRODUCER, reason="requires paired source regression producer")


@pytest.fixture(autouse=True)
def research_mode(monkeypatch):
    monkeypatch.delenv("LURESCOPE_POLICY_ENFORCEMENT", raising=False)


@pytest.fixture
def dataset(tmp_path):
    if not HAS_PRODUCER:
        pytest.skip("requires paired source regression producer")
    from lurebench.schema import Lure, save_jsonl

    source = tmp_path / "cases.jsonl"
    records = [
        Lure(
            "case-a",
            "Synthetic ordinary reminder for a team meeting.",
            0,
            "ai",
            "benign",
            generator="synthetic-fixture",
            meta={
                "evaluation_role": "development_regression",
                "synthetic": True,
                "family_id": "synthetic",
                "label_review": "synthetic_fixture",
                "license": "Apache-2.0",
            },
        ),
    ]
    save_jsonl(records, source)
    return source


@paired
def test_actual_local_run_replays_exactly_without_network(dataset, tmp_path, monkeypatch):
    from lurescope import service

    def forbidden(*args, **kwargs):
        pytest.fail("provider/network path invoked")

    monkeypatch.setattr(service, "_detector", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    output = tmp_path / "run"
    result = regressions.run_local_regressions(dataset, output, threshold=0.0)
    assert result["matches_replay"] is True
    assert result["expectations_met"] is False
    assert result["counts"]["mismatched"] == 1
    assert result["identity"]["binding"]["artifact_sha256"] == service._DEFAULT_TFIDF_SHA256
    assert (output / "cases.jsonl").read_bytes() == dataset.read_bytes()
    before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in output.iterdir()}
    assert regressions.verify_local_regressions(output) == result
    assert before == {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in output.iterdir()}
    assert "Synthetic ordinary" not in json.dumps(result)
    if os.name == "posix":
        assert output.stat().st_mode & 0o777 == 0o700
        assert all(p.stat().st_mode & 0o777 == 0o600 for p in output.iterdir())


@pytest.mark.parametrize("mode", ["bound", "risk_controlled_bound", "invalid"])
def test_enforced_or_invalid_policy_rejects_before_input_or_model(tmp_path, monkeypatch, mode):
    monkeypatch.setenv("LURESCOPE_POLICY_ENFORCEMENT", mode)
    monkeypatch.setattr(
        regressions, "_api", lambda: pytest.fail("producer loaded before policy check")
    )
    with pytest.raises(RuntimeError):
        regressions.run_local_regressions(tmp_path / "absent", tmp_path / "out", threshold=0.5)
    with pytest.raises(RuntimeError):
        regressions.verify_local_regressions(tmp_path / "absent")
    assert not (tmp_path / "out").exists()


def test_missing_producer_fails_cleanly_without_output(tmp_path, monkeypatch, capsys):
    def missing():
        raise RuntimeError("PRIVATE_CANARY")

    monkeypatch.setattr(regressions, "_api", missing)
    result = main(
        [
            "regressions",
            "run",
            "--dataset",
            str(tmp_path / "absent"),
            "--threshold",
            ".5",
            "--out",
            str(tmp_path / "out"),
        ]
    )
    assert result == 2 and not (tmp_path / "out").exists()
    error = capsys.readouterr().err
    assert "PRIVATE_CANARY" not in error and str(tmp_path) not in error


@pytest.mark.skipif(HAS_PRODUCER, reason="checks real public producer's missing capability")
def test_real_public_producer_has_no_accidental_fallback(tmp_path, capsys):
    result = main(
        [
            "regressions",
            "run",
            "--dataset",
            str(tmp_path / "absent"),
            "--threshold",
            ".5",
            "--out",
            str(tmp_path / "out"),
        ]
    )
    assert result == 2 and not (tmp_path / "out").exists()
    assert "matching source packages" in capsys.readouterr().err


@paired
def test_case_labels_and_metadata_are_not_passed_to_scorer(dataset, tmp_path, monkeypatch):
    original, seen = PortableTfidfDetector.score, []

    def score(self, item):
        assert set(vars(item)) == {"text"}
        seen.append(item.text)
        return original(self, item)

    monkeypatch.setattr(PortableTfidfDetector, "score", score)
    regressions.run_local_regressions(dataset, tmp_path / "run", threshold=0.5)
    assert seen and len(set(seen)) == 1


@paired
@pytest.mark.parametrize("value", [None, True, -1.0, 1.1, float("nan"), float("inf")])
def test_invalid_model_outcomes_never_publish_bundle(dataset, tmp_path, monkeypatch, value):
    monkeypatch.setattr(PortableTfidfDetector, "score", lambda self, item: value)
    with pytest.raises(ValueError):
        regressions.run_local_regressions(dataset, tmp_path / "run", threshold=0.5)
    assert not (tmp_path / "run").exists()


@paired
def test_bad_case_rejected_before_model_load(dataset, tmp_path, monkeypatch):
    value = json.loads(dataset.read_text())
    value["meta"]["evaluation_role"] = "heldout"
    dataset.write_text(json.dumps(value) + "\n")
    monkeypatch.setattr(regressions, "_model", lambda: pytest.fail("model loaded on bad input"))
    with pytest.raises(ValueError):
        regressions.run_local_regressions(dataset, tmp_path / "run", threshold=0.5)
    assert not (tmp_path / "run").exists()


@paired
@pytest.mark.parametrize("filename", [*regressions.FILES, "run.json"])
def test_changed_or_missing_bundle_artifact_rejects(dataset, tmp_path, filename):
    output = tmp_path / "run"
    regressions.run_local_regressions(dataset, output, threshold=0.5)
    path = output / filename
    path.write_bytes(b"{}\n")
    with pytest.raises((ValueError, TypeError)):
        regressions.verify_local_regressions(output)
    path.unlink()
    with pytest.raises(ValueError):
        regressions.verify_local_regressions(output)


@paired
def test_rehashed_report_cannot_hide_mismatch(dataset, tmp_path):
    output = tmp_path / "run"
    regressions.run_local_regressions(dataset, output, threshold=0.0)
    report = json.loads((output / "report.json").read_bytes())
    report["expectations_met"] = True
    raw = regressions._json_bytes(report)
    (output / "report.json").write_bytes(raw)
    run = json.loads((output / "run.json").read_bytes())
    run["files"]["report.json"] = {"sha256": regressions._hash(raw), "bytes": len(raw)}
    (output / "run.json").write_bytes(regressions._json_bytes(run))
    with pytest.raises(ValueError, match="report"):
        regressions.verify_local_regressions(output)


@paired
@pytest.mark.parametrize("field", ["artifact_sha256", "implementation_sha256", "runtime_sha256"])
def test_changed_model_binding_rejects_old_evidence(dataset, tmp_path, monkeypatch, field):
    output = tmp_path / "run"
    regressions.run_local_regressions(dataset, output, threshold=0.5)
    original = regressions.detector_binding

    def changed(model):
        return {**original(model), field: "0" * 64}

    monkeypatch.setattr(regressions, "detector_binding", changed)
    with pytest.raises(ValueError, match="identity"):
        regressions.verify_local_regressions(output)


@paired
def test_changed_scoring_wrapper_rejects_old_evidence(dataset, tmp_path, monkeypatch):
    output = tmp_path / "run"
    regressions.run_local_regressions(dataset, output, threshold=0.5)
    monkeypatch.setattr(regressions, "_SCORER_SHA256", "0" * 64)
    with pytest.raises(ValueError, match="identity"):
        regressions.verify_local_regressions(output)


@paired
def test_existing_output_rejected_before_model_load(dataset, tmp_path, monkeypatch):
    output = tmp_path / "run"
    output.mkdir()
    (output / "keep").write_text("retained")
    monkeypatch.setattr(regressions, "_model", lambda: pytest.fail("model loaded unnecessarily"))
    with pytest.raises(FileExistsError):
        regressions.run_local_regressions(dataset, output, threshold=0.5)
    assert (output / "keep").read_text() == "retained"


@paired
def test_publication_failure_leaves_incomplete_not_reusable_bundle(dataset, tmp_path, monkeypatch):
    output = tmp_path / "run"
    original = regressions._write_new

    def fail(path, raw):
        if path.parent == output and path.name == "report.json":
            raise OSError("synthetic write failure")
        return original(path, raw)

    monkeypatch.setattr(regressions, "_write_new", fail)
    with pytest.raises(OSError):
        regressions.run_local_regressions(dataset, output, threshold=0.5)
    assert output.exists() and not (output / "run.json").exists()
    with pytest.raises(ValueError):
        regressions.verify_local_regressions(output)
    with pytest.raises(FileExistsError):
        regressions.run_local_regressions(dataset, output, threshold=0.5)


@paired
def test_publication_uses_private_snapshot_not_later_original_changes(
    dataset, tmp_path, monkeypatch
):
    output = tmp_path / "run"
    original = regressions._model
    source = dataset.read_bytes()

    def changed():
        dataset.write_bytes(b"changed original input")
        return original()

    monkeypatch.setattr(regressions, "_model", changed)
    regressions.run_local_regressions(dataset, output, threshold=0.5)
    assert (output / "cases.jsonl").read_bytes() == source


@paired
@pytest.mark.parametrize("kind", ["bundle-symlink", "file-symlink", "extra-entry", "public-mode"])
def test_private_bundle_boundary(dataset, tmp_path, kind):
    if kind == "public-mode" and os.name != "posix":
        pytest.skip("POSIX permission boundary only")
    output = tmp_path / "run"
    regressions.run_local_regressions(dataset, output, threshold=0.5)
    if kind == "bundle-symlink":
        linked = tmp_path / "linked"
        linked.symlink_to(output, target_is_directory=True)
        output = linked
    elif kind == "file-symlink":
        path = output / "cases.jsonl"
        path.unlink()
        path.symlink_to(dataset)
    elif kind == "extra-entry":
        (output / "extra").write_text("unapproved")
    else:
        output.chmod(0o755)
    with pytest.raises(ValueError):
        regressions.verify_local_regressions(output)


@paired
def test_cli_preserves_real_failure_and_replay_exit_codes(dataset, tmp_path, capsys):
    output = tmp_path / "run"
    assert (
        main(
            [
                "regressions",
                "run",
                "--dataset",
                str(dataset),
                "--threshold",
                "0",
                "--out",
                str(output),
            ]
        )
        == 1
    )
    capsys.readouterr()
    assert main(["regressions", "verify", str(output)]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["matches_replay"] is True and result["expectations_met"] is False


@paired
@pytest.mark.parametrize("field,value", [("profile", "unknown"), ("purpose", "heldout_accuracy")])
def test_invalid_record_profile_rejects_before_scoring(
    dataset, tmp_path, monkeypatch, field, value
):
    output = tmp_path / "run"
    regressions.run_local_regressions(dataset, output, threshold=0.5)
    record = json.loads((output / "run.json").read_bytes())
    record[field] = value
    (output / "run.json").write_bytes(regressions._json_bytes(record))
    monkeypatch.setattr(regressions, "_model", lambda: pytest.fail("bad profile reached model"))
    with pytest.raises(ValueError):
        regressions.verify_local_regressions(output)


@paired
def test_partial_producer_api_fails_closed(monkeypatch):
    from lurebench import predictions

    monkeypatch.setattr(predictions, "_json_bytes", None)
    with pytest.raises(RuntimeError, match="matching"):
        regressions._api()


@paired
def test_run_record_matches_reference_schema(dataset, tmp_path):
    from pathlib import Path

    jsonschema = pytest.importorskip("jsonschema")
    output = tmp_path / "run"
    regressions.run_local_regressions(dataset, output, threshold=.5)
    schema = json.loads(
        (Path(__file__).parents[1] / "spec/local-regression-run-v1.schema.json").read_bytes()
    )
    jsonschema.Draft202012Validator.check_schema(schema)
    record = json.loads((output / "run.json").read_bytes())
    jsonschema.Draft202012Validator(schema).validate(record)
    record["files"]["cases.jsonl"]["bytes"] = True
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.Draft202012Validator(schema).validate(record)
