"""Exercise the label probes directly, independent of the release gate's probe list."""

import importlib
import json
import os
from types import SimpleNamespace

import pytest

from lurescope import compatibility
from lurescope import compatibility_labels as probes

CASES = (
    ("label_sensitivity", probes.reference_label_sensitivity),
    ("label_rates", probes.conditional_reference_rates),
)


def _producer(name):
    # Released producers may predate these APIs. Only real-producer mutation
    # tests depend on them; missing-capability tests below always run.
    def require(dependency, *functions):
        module = pytest.importorskip("lurebench." + dependency)
        if not all(callable(getattr(module, function, None)) for function in functions):
            pytest.skip("requires matching reference-label producer")
        return module

    require("trials", "prepare_trials")
    require("label_evidence", "prepare_label_evidence", "load_label_evidence")
    return require(name, f"compare_{name}", f"write_{name}", f"verify_{name}")


def _stub(name):
    methods = {f"{verb}_{name}": pytest.fail for verb in ("compare", "write", "verify")}
    return SimpleNamespace(**methods)


@pytest.mark.parametrize("name,probe", CASES)
@pytest.mark.parametrize("missing", ["compare", "write", "verify"])
def test_each_public_api_is_required_before_creating_files(name, probe, missing, monkeypatch):
    module = _stub(name)
    setattr(module, f"{missing}_{name}", None)
    monkeypatch.setattr(probes.tempfile, "TemporaryDirectory", pytest.fail)
    with pytest.raises(compatibility._MissingCapability):
        probe(module)


@pytest.mark.parametrize("name,probe", CASES)
@pytest.mark.parametrize(
    "missing", ["prepare_label_evidence", "load_label_evidence", "prepare_trials"],
)
def test_lazy_dependencies_are_required_before_creating_files(name, probe, missing, monkeypatch):
    dependencies = {
        "lurebench.label_evidence": SimpleNamespace(
            prepare_label_evidence=callable, load_label_evidence=callable,
        ),
        "lurebench.trials": SimpleNamespace(prepare_trials=callable),
    }
    name_of_dependency = "trials" if missing == "prepare_trials" else "label_evidence"
    delattr(dependencies["lurebench." + name_of_dependency], missing)
    loader = SimpleNamespace(import_module=dependencies.__getitem__)
    monkeypatch.setattr(probes, "importlib", loader)
    monkeypatch.setattr(probes.tempfile, "TemporaryDirectory", pytest.fail)
    with pytest.raises(compatibility._MissingCapability):
        probe(_stub(name))


@pytest.mark.parametrize("name,probe", CASES)
@pytest.mark.parametrize("failure", [False, True])
def test_real_private_studies_are_cleaned_even_on_failure(name, probe, failure, monkeypatch):
    module = _producer(name)
    writer = getattr(module, "write_" + name)
    directories = []

    def tracked(*paths):
        root = paths[0].parent
        directories.append(root)
        if os.name == "posix":
            assert root.stat().st_mode & 0o777 == 0o700
            assert all(path.stat().st_mode & 0o077 == 0 for path in paths[:-1])
        if failure:
            raise ValueError("synthetic failure")
        return writer(*paths)

    monkeypatch.setattr(module, "write_" + name, tracked)
    if failure:
        with pytest.raises(ValueError, match="synthetic failure"):
            probe(module)
    else:
        probe(module)
    assert directories and all(not path.exists() for path in directories)


@pytest.mark.parametrize("name,probe", CASES)
@pytest.mark.parametrize("mutation", ["disk", "returned", "noncanonical"])
def test_consumer_inspects_actual_file_and_writer_must_agree(name, probe, mutation, monkeypatch):
    module = _producer(name)
    writer = getattr(module, "write_" + name)
    consumer = importlib.import_module("lurescope." + name)
    validate = getattr(consumer, "validate_" + name + "_report")
    supplied, seen = [], []

    def altered(*paths):
        report = writer(*paths)
        if mutation == "disk":
            paths[-1].write_bytes(b"{}")
        elif mutation == "noncanonical":
            paths[-1].write_bytes(paths[-1].read_bytes() + b" ")
        else:
            report["limitations"].reverse()
        supplied.append(paths[-1].read_bytes())
        return report

    def inspect(raw):
        seen.append(raw)
        return validate(raw)

    monkeypatch.setattr(module, "write_" + name, altered)
    monkeypatch.setattr(consumer, "validate_" + name + "_report", inspect)
    with pytest.raises(ValueError):
        probe(module)
    assert seen == supplied and len(seen) == 1


@pytest.mark.parametrize("name,probe", CASES)
@pytest.mark.parametrize("mutation", [
    "dataset", "baseline_plan", "baseline_outcomes", "candidate_plan", "candidate_outcomes",
    "evidence", "pairs", "case", "nonresponses",
])
def test_self_consistent_reports_must_match_the_study(name, probe, mutation, monkeypatch):
    module = _producer(name)
    compare = getattr(module, "compare_" + name)

    def changed(*sources):
        # The writer, comparator and verifier agree and the report is internally
        # valid. Only an independent expectation about these sources catches it.
        report = compare(*sources)
        reference = report.get("reference_report", report)
        if mutation == "pairs":
            pairs = reference["review_coverage"]["pairs"]
            pairs.update({"benign/fraud": 0, "fraud/benign": 1})
        elif mutation == "case":
            reference["analysis"]["cases"][0]["id"] = "different-case"
        elif mutation == "nonresponses":
            cases = reference["analysis"]["cases"]
            cases[0]["candidate"].update(error=0, abstained=1)
            cases[4]["candidate"].update(error=2, abstained=1)
        else:
            reference["sources"][mutation + "_sha256"] = "0" * 64
        return report

    monkeypatch.setattr(module, "compare_" + name, changed)
    with pytest.raises(ValueError, match="finite reference"):
        probe(module)


@pytest.mark.parametrize("name,probe", CASES)
@pytest.mark.parametrize("mutation", ["original", "pending", "error", "wire_type"])
def test_changed_count_math_including_nested_reports_fails(name, probe, mutation, monkeypatch):
    module = _producer(name)
    compare = getattr(module, "compare_" + name)

    def changed(*sources):
        report = compare(*sources)
        counts = report.get("reference_report", report)["analysis"]
        if mutation == "original":
            counts["original"]["wrong"] = 0
        elif mutation == "pending":
            counts["completion"] = counts["observed"]
        elif mutation == "error":
            counts["outcomes"]["candidate"]["error"] = 0
        else:
            counts["cases"][0]["original_label"] = True
        return report

    monkeypatch.setattr(module, "compare_" + name, changed)
    with pytest.raises(ValueError):
        probe(module)


@pytest.mark.parametrize("mutation", ["reduced", "tie", "no_decision", "absent", "optional"])
def test_rate_endpoints_and_class_presence_are_exact(mutation, monkeypatch):
    module = _producer("label_rates")
    compare = module.compare_label_rates
    altered = False

    def changed(*sources):
        nonlocal altered
        report = compare(*sources)
        metrics = report["analysis"]["metrics"]
        response = metrics["false_positive_response"]["observed"]
        fraud = metrics["false_negative_response"]
        if mutation == "reduced":
            response["upper"].update(numerator=1, denominator=3)
        elif mutation == "tie":
            response["lower"].update(numerator=-2, denominator=6)
        elif mutation == "no_decision":
            metrics["benign_no_decision"]["completion"]["upper"]["numerator"] -= 1
        elif mutation == "absent" and fraud["class_presence"] == "always_absent":
            fraud["observed"]["lower"] = {"numerator": 0, "denominator": 3}
        elif mutation == "optional" and fraud["class_presence"] == "sometimes_absent":
            fraud["observed"]["lower"] = None
        else:
            return report
        altered = True
        return report

    monkeypatch.setattr(module, "compare_label_rates", changed)
    with pytest.raises(ValueError):
        probes.conditional_reference_rates(module)
    assert altered


@pytest.mark.parametrize("name,probe", CASES)
@pytest.mark.parametrize("mutation", [
    "ignore_report", "ignore_evidence", "ignore_outcomes", "wrong_digest",
    "touch_match", "touch_mismatch", "touch_invalid",
])
def test_verification_binds_bytes_without_repair(name, probe, mutation, monkeypatch):
    module = _producer(name)
    verify = getattr(module, "verify_" + name)
    altered = False

    def touch(path):
        nonlocal altered
        stat = path.stat()
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns - 2_000_000_000))
        altered = True

    def changed(*paths):
        nonlocal altered
        try:
            result = verify(*paths)
        except ValueError:
            if mutation == "touch_invalid":
                touch(paths[-2])
            raise
        if mutation == "touch_match" and result["matches_replay"]:
            touch(paths[0])
        elif mutation == "touch_mismatch" and not result["matches_replay"]:
            touch(paths[-1])
        elif mutation == "wrong_digest":
            result["supplied_report_sha256"] = "0" * 64
            altered = True
        elif mutation.startswith("ignore_"):
            index = {"ignore_report": -1, "ignore_evidence": -2, "ignore_outcomes": -3}[mutation]
            if paths[index].read_bytes().endswith(b"\n\n"):
                result["matches_replay"] = True
                altered = True
        return result

    monkeypatch.setattr(module, "verify_" + name, changed)
    with pytest.raises(ValueError):
        probe(module)
    assert altered


@pytest.mark.parametrize("name,probe", CASES)
@pytest.mark.parametrize("verb", ["compare", "write", "verify"])
@pytest.mark.parametrize("tampered", ["evidence", "outcomes"])
def test_invalid_text_bindings_require_refusal(name, probe, verb, tampered, monkeypatch):
    module = _producer(name)
    function = getattr(module, f"{verb}_{name}")
    index, rows = (5, "records") if tampered == "evidence" else (4, "outcomes")

    def permissive(*paths):
        if json.loads(paths[index].read_bytes())[rows][0]["text_sha256"] == "0" * 64:
            return {}
        return function(*paths)

    monkeypatch.setattr(module, f"{verb}_{name}", permissive)
    with pytest.raises(ValueError, match="invalid evaluation evidence was accepted"):
        probe(module)
