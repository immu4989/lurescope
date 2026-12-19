"""Actual producer / independent Python / browser compatibility, not authentication.

Run producer checks against the paired checkout with
``PYTHONPATH=../lurebench .venv/bin/pytest tests/test_browser_label_evidence.py``.
Literal checks remain usable without that checkout. The existing Python literal
fixtures are reused, not a second Node arithmetic oracle. Node only invokes the
public helper and parseArtifact; Python's independent consumers supply expected
inspections.

The browser intentionally admits fewer shapes than the producer: its unchanged
125,000-value budget can reject valid reports below both the producer's case/slot
limits and the 8 MiB consumer byte cap. The private Python CLI remains available.
"""

import base64
import copy
import hashlib
import importlib.util
import itertools
import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_label_rates import AMBIGUOUS_REPORT, COUPLED_REPORT, PENDING_REPORT

from lurescope.label_rates import validate_label_rates_report
from lurescope.label_sensitivity import validate_label_sensitivity_report

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
BYTE_LIMIT = 8 * 1024 * 1024
VALUE_LIMIT = 125_000
SOURCE_NAMES = (
    "dataset", "baseline_plan", "baseline_outcomes", "candidate_plan",
    "candidate_outcomes", "evidence",
)
STATES = ("benign", "fraud", "uncertain", "unreviewed")
OUTCOMES = ("positive", "negative", "abstained", "error", "pending")
CONSUMERS = {
    "sensitivity": validate_label_sensitivity_report,
    "rates": validate_label_rates_report,
}
pytestmark = pytest.mark.skipif(NODE is None, reason="Node required for browser label parity")


def _wire(value, *, ascii=False):
    return json.dumps(value, ensure_ascii=ascii, separators=(",", ":")).encode("utf-8")


def _reference(report):
    return report.get("reference_report", report)


def _kind(report):
    return "rates" if "reference_report" in report else "sensitivity"


def _request(report):
    return {"kind": _kind(report), "text": _wire(report).decode("utf-8")}


def _envelope(raw):
    # Deliberately unauthenticated synthetic signature; no signing keys are used.
    return _wire({
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64.b64encode(raw).decode("ascii"),
        "signatures": [{"keyid": "synthetic-not-trusted", "sig": "AA=="}],
    }).decode("utf-8")


def _node(requests):
    result = subprocess.run(
        [NODE, "-e", """
const fs = require('node:fs');
const helper = require(process.argv[1]), viewer = require(process.argv[2]);
const capture = fn => {
  try { return {ok: true, value: fn()}; }
  catch (error) { return {ok: false, error: error.message}; }
};
const results = JSON.parse(fs.readFileSync(0, 'utf8')).map(request => {
  if (request.strict) return {browser: capture(() => {
    viewer.parseStrictJson(request.text); return true;
  })};
  const result = {browser: capture(() => viewer.parseArtifact(request.text))};
  if (request.helper !== false) {
    const value = JSON.parse(request.objectText ?? request.text);
    const before = JSON.stringify(value);
    result.helper = capture(() => request.kind === 'rates'
      ? helper.validateRates(value) : helper.validateSensitivity(value));
    result.unchanged = JSON.stringify(value) === before;
  }
  return result;
});
process.stdout.write(JSON.stringify({byteLimit: viewer.MAX_ARTIFACT_BYTES, results}));
""", str(ROOT / "lurescope/static/label-evidence.js"),
         str(ROOT / "lurescope/static/evidence-explorer.js")],
        input=json.dumps(requests), capture_output=True, text=True, timeout=60, check=True,
    )
    decoded = json.loads(result.stdout)
    assert decoded["byteLimit"] == BYTE_LIMIT
    return decoded["results"]


def _assert_parity(report, result=None):
    raw = _wire(report)
    expected = CONSUMERS[_kind(report)](raw)
    reference = _reference(report)
    reference_expected = validate_label_sensitivity_report(_wire(reference))
    if result is None:
        result = _node([_request(report)])[0]
    assert result["helper"]["ok"], result
    assert result["unchanged"], "standalone helper mutated its input"
    assert result["helper"]["value"] == expected
    assert result["browser"]["ok"], result
    summary = result["browser"]["value"]
    assert summary["labelInspection"] == expected
    assert summary["referenceInspection"] == reference_expected
    assert summary["kind"] == (
        "LureBench conditional reference rates" if _kind(report) == "rates"
        else "LureBench reference-label sensitivity"
    )
    assert summary["status"] == "Reported / unverified"
    assert summary["tone"] == "neutral"
    assert summary["signature"]["authenticated"] is False
    assert expected["status"] == "reported_unverified"
    assert expected["source_verified"] is False
    assert len(summary["bindings"]) == 6
    assert {row["value"] for row in summary["bindings"]} == {
        "sha256:" + digest for digest in reference["sources"].values()
    }
    for name, length, fields in (
        ("labelCounts", 2, {"label", "original", "observed", "completion"}),
        ("labelRates", 4 if _kind(report) == "rates" else 0,
         {"label", "presence", "classRecords", "original", "observed", "completion"}),
        ("labelCoverage", 5, {"label", "count"}),
        ("labelPairs", 16, {"label", "count"}),
    ):
        assert len(summary[name]) == length
        for row in summary[name]:
            assert set(row) == fields
            assert all(type(cell) is str for cell in row.values())
    for row, metric in zip(summary["labelCounts"], ("correct", "wrong"), strict=True):
        value = reference_expected["original"][metric]
        assert row["original"] == (f"+{value}" if value > 0 else str(value))
    assert [row["count"] for row in summary["labelPairs"]] == [
        str(reference["review_coverage"]["pairs"][f"{a}/{b}"])
        for a, b in itertools.product(STATES, repeat=2)
    ]
    serialized = json.dumps(summary, ensure_ascii=False)
    for case in reference["analysis"]["cases"]:
        assert case["id"] not in serialized, "summary exposed a private case identifier"
    return summary


def _assert_rejected(reports):
    results = _node([{"kind": _kind(report), "text": _wire(report, ascii=True).decode("ascii")}
                     for report in reports])
    for report, result in zip(reports, results, strict=True):
        with pytest.raises(ValueError):
            CONSUMERS[_kind(report)](_wire(report, ascii=True))
        assert not result["helper"]["ok"], result
        assert not result["browser"]["ok"], result
        assert result["unchanged"]
        for case in _reference(report)["analysis"]["cases"]:
            for layer in ("helper", "browser"):
                assert case["id"] not in result[layer]["error"]


@pytest.fixture(scope="module")
def producer():
    # Do not skip independent literal checks when only the released dependency
    # is installed. Paired-source runs select the actual checkout via PYTHONPATH.
    return SimpleNamespace(**{
        name: pytest.importorskip("lurebench." + name)
        for name in ("label_rates", "label_sensitivity", "label_evidence",
                     "trials", "schema", "predictions")
    })


def _sources(producer, directory, fixtures):
    """Use real six-source admission; fixture rows supply judgments and slots."""
    directory.mkdir()
    dataset = directory / "messages.jsonl"
    producer.schema.save_jsonl([
        producer.schema.Lure(
            id=identifier, text="Synthetic résumé / 釣り / 🧪; no real message.",
            label=label, source="human", typology="phishing" if label else "benign",
        ) for identifier, label, _, _, _ in fixtures
    ], dataset)
    sources = [dataset]
    trials = len(fixtures[0][3])
    for name, column in (("baseline", 3), ("candidate", 4)):
        study = directory / name
        producer.trials.prepare_trials(
            dataset, study, task="fraud", name=f"synthetic/{name}",
            context="browser-parity-fixed-outcomes-not-model-execution",
            trials=trials, threshold=0.5,
        )
        outcomes = json.loads((study / "outcomes.json").read_bytes())
        slots = {row[0]: row[column] for row in fixtures}
        for row in outcomes["outcomes"]:
            outcome = slots[row["id"]][row["trial"] - 1]
            scored = outcome in ("positive", "negative")
            row.update(
                status="scored" if scored else outcome,
                score=(0.5 if outcome == "positive" else 0.49) if scored else None,
                error_code="timeout" if outcome == "error" else None,
            )
        observed = directory / f"{name}-observed.json"
        observed.write_bytes(producer.predictions._json_bytes(outcomes))
        sources.extend((study / "plan.json", observed))
    evidence = producer.label_evidence.prepare_label_evidence(
        dataset, directory / "evidence-template.json",
        reviewers=["synthetic-reviewer-α", "synthetic-reviewer-β"], rubric="synthetic-v1",
    )
    judgments = {row[0]: list(row[2]) for row in fixtures}
    for row in evidence["records"]:
        row["judgments"] = judgments[row["id"]]
    evidence_path = directory / "evidence.json"
    evidence_path.write_bytes(producer.predictions._json_bytes(evidence))
    return (*sources, evidence_path)


def _source_reports(producer, sources):
    before = [path.read_bytes() for path in sources]
    sensitivity = producer.label_sensitivity.compare_label_sensitivity(*sources)
    rates = producer.label_rates.compare_label_rates(*sources)
    assert rates["reference_report"] == sensitivity
    assert sensitivity["sources"] == {
        name + "_sha256": hashlib.sha256(raw).hexdigest()
        for name, raw in zip(SOURCE_NAMES, before, strict=True)
    }
    assert [path.read_bytes() for path in sources] == before
    return sensitivity, rates


@pytest.mark.parametrize("kind", ["sensitivity", "rates"])
def test_exact_respective_demo_regenerates_packaged_fixture(producer, tmp_path, kind):
    module = getattr(producer, "label_" + kind)
    script = Path(module.__file__).resolve().parents[1] / f"scripts/run_label_{kind}_demo.py"
    if not script.is_file():
        pytest.skip("producer source demo is not installed; run with paired checkout PYTHONPATH")
    spec = importlib.util.spec_from_file_location("browser_label_" + kind + "_demo", script)
    demo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(demo)
    raw = (ROOT / f"tests/fixtures/label-{kind}.json").read_bytes()
    for run in ("first", "second"):
        output = tmp_path / run
        summary = demo.run(output)
        assert summary["provider_calls"] == 0
        assert summary["matches_replay"] is True
        report_path = output / summary["report"]
        assert report_path.read_bytes() == raw
        sources = tuple(output / summary["sources"][name] for name in SOURCE_NAMES)
        replay = getattr(module, "verify_label_" + kind)(*sources, report_path)
        assert replay["matches_replay"] is True
        assert replay["sources"] == {
            name + "_sha256": hashlib.sha256(path.read_bytes()).hexdigest()
            for name, path in zip(SOURCE_NAMES, sources, strict=True)
        }
    report = json.loads(raw)
    direct, signed = _node([
        _request(report),
        {**_request(report), "text": _envelope(raw), "objectText": raw.decode("utf-8")},
    ])
    _assert_parity(report, direct)
    signed_summary = _assert_parity(report, signed)
    assert "present" in signed_summary["signature"]["label"]


def test_all_six_sources_all_review_pairs_all_outcomes_and_unicode(producer, tmp_path):
    fixtures = []
    for index, pair in enumerate(itertools.product(STATES, repeat=2)):
        fixtures.append((
            f"synthetic-釣り-🧪-e\u0301-{index}", 1 if index == 0 else index % 2, pair,
            tuple(OUTCOMES[(index + offset) % 5] for offset in range(3)),
            tuple(OUTCOMES[(index + offset + 2) % 5] for offset in range(3)),
        ))
    reports = _source_reports(producer, _sources(producer, tmp_path / "study", fixtures))
    coverage = reports[0]["review_coverage"]
    assert coverage == {
        "records": 16, "agreed_benign": 1, "agreed_fraud": 1,
        "disagreed": 2, "uncertain": 5, "unreviewed": 7,
        "pairs": {f"{a}/{b}": 1 for a, b in itertools.product(STATES, repeat=2)},
    }
    assert reports[0]["analysis"]["cases"][0]["original_label"] == 1
    assert reports[0]["analysis"]["cases"][0]["allowed_labels"] == [0]
    for system in ("baseline", "candidate"):
        assert all(reports[0]["analysis"]["outcomes"][system][key] > 0 for key in OUTCOMES)
    for report, result in zip(reports, _node([_request(r) for r in reports]), strict=True):
        _assert_parity(report, result)


@pytest.mark.parametrize("literal", [COUPLED_REPORT, AMBIGUOUS_REPORT, PENDING_REPORT],
                         ids=["coupled", "conditional", "no-decision-and-absent"])
def test_existing_independent_literals_match_both_browser_layers(literal):
    reports = [literal["reference_report"], literal]
    for report, result in zip(reports, _node([_request(r) for r in reports]), strict=True):
        _assert_parity(report, result)


def test_literal_no_decision_and_class_absence_are_not_zero_or_answered_only():
    summary = _assert_parity(PENDING_REPORT)
    rows = summary["labelRates"]
    assert rows[0]["original"] == "Not measurable"
    assert rows[0]["presence"] == "Always present"
    assert rows[1]["presence"] == "Always absent — undefined"
    assert "-1/4" in rows[1]["original"]
    assert "Not measurable" in rows[1]["observed"]
    assert "0/4" in rows[2]["observed"]
    assert "2/4" in rows[2]["completion"]
    assert "1/2" not in rows[2]["completion"]
    conditional = _assert_parity(AMBIGUOUS_REPORT)
    assert all(row["presence"] == "Sometimes absent — conditional on presence"
               for row in conditional["labelRates"])


def test_nonminimal_equal_denominators_are_rejected_not_normalized(producer, tmp_path):
    fixtures = [
        (f"synthetic-tie-{i}", 1, pair, ("positive", "negative"), ("negative", "negative"))
        for i, pair in enumerate((("benign", "benign"), ("fraud", "benign"),
                                  ("uncertain", "unreviewed")))
    ]
    _, rates = _source_reports(producer, _sources(producer, tmp_path / "ties", fixtures))
    _assert_parity(rates)
    metrics = rates["analysis"]["metrics"]
    assert metrics["false_positive_response"]["observed"]["lower"] == {
        "numerator": -1, "denominator": 2,
    }
    assert metrics["false_negative_response"]["original"] == {
        "numerator": 3, "denominator": 6,
    }
    bad = []
    for metric, numerator in (("false_positive_response", -2), ("false_negative_response", 2),
                              ("benign_no_decision", 0), ("fraud_no_decision", 0)):
        for mode, edge in itertools.product(("observed", "completion"), ("lower", "upper")):
            forged = copy.deepcopy(rates)
            forged["analysis"]["metrics"][metric][mode][edge] = {
                "numerator": numerator, "denominator": 4,
            }
            bad.append(forged)
    forged = copy.deepcopy(rates)
    forged["analysis"]["metrics"]["false_negative_response"]["original"] = {
        "numerator": 1, "denominator": 2,
    }
    bad.append(forged)
    _assert_rejected(bad)


@pytest.mark.parametrize("kind", ["sensitivity", "rates"])
def test_forged_counts_coverage_sources_limits_and_schema_have_rejection_parity(kind):
    original = COUPLED_REPORT if kind == "rates" else COUPLED_REPORT["reference_report"]
    prefix = ("reference_report",) if kind == "rates" else ()
    changes = [
        ((*prefix, "analysis", "cases", 0, "original", "correct"), 0),
        ((*prefix, "analysis", "outcomes", "baseline", "positive"), 2),
        ((*prefix, "analysis", "observed", "wrong", "direction"), "decreased"),
        ((*prefix, "analysis", "cases", 0, "allowed_labels"), [0, 1]),
        ((*prefix, "review_coverage", "unreviewed"), 1),
        ((*prefix, "review_coverage", "pairs", "fraud/benign"), 0),
        ((*prefix, "sources", "evidence_sha256"), "A" * 64),
        ((*prefix, "analysis", "records"), 10_001),
        ((*prefix, "analysis", "trials_per_record"), 101),
        ((*prefix, "analysis", "total_observations_per_system"), 50_001),
        ((*prefix, "analysis", "cases", 0, "baseline", "pending"), True),
        ((*prefix, "analysis", "cases", 0, "original_label"), None),
        ((*prefix, "analysis", "cases", 0, "id"), "\ud800"),
        ((*prefix, "analysis", "cases", 0, "id"), "\x00synthetic-private"),
        ((*prefix, "analysis", "cases", 0, "id"), "🧪" * 257),
        ((*prefix, "limitations"), list(reversed(_reference(original)["limitations"]))),
        ((*prefix, "schema"), "lurebench-label-sensitivity-v2"),
    ]
    if kind == "rates":
        changes.extend([
            (("analysis", "metrics", "false_negative_response", "class_presence"),
             "always_present"),
            (("analysis", "metrics", "false_positive_response", "original"),
             {"numerator": 0, "denominator": 2}),
            (("analysis", "metrics", "false_positive_response", "observed", "lower"),
             {"numerator": -3, "denominator": 2}),
            (("analysis", "metrics", "fraud_no_decision", "completion", "upper"), None),
            (("analysis", "denominator_policy"), "answered_only"),
            (("limitations",), list(reversed(original["limitations"]))),
        ])
    bad = []
    for path, replacement in changes:
        forged = copy.deepcopy(original)
        parent = forged
        for part in path[:-1]:
            parent = parent[part]
        parent[path[-1]] = replacement
        bad.append(forged)
    for name in SOURCE_NAMES:
        forged = copy.deepcopy(original)
        del _reference(forged)["sources"][name + "_sha256"]
        bad.append(forged)
    forged = copy.deepcopy(original)
    _reference(forged)["sources"]["extra_sha256"] = "a" * 64
    bad.append(forged)
    _assert_rejected(bad)


@pytest.mark.parametrize("kind", ["sensitivity", "rates"])
def test_raw_integer_token_and_duplicate_key_parity_in_supported_envelopes(kind):
    report = COUPLED_REPORT if kind == "rates" else COUPLED_REPORT["reference_report"]
    text = _wire(report).decode("utf-8")
    assert '"records":3' in text
    malformed = [text.replace('"records":3', '"records":' + token, 1)
                 for token in ("3.0", "3e0", "3E+0", "9007199254740993",
                               "NaN", "Infinity", "-Infinity")]
    malformed.append(text.replace('"records":3', '"records":3,"records":3', 1))
    requests = []
    for raw in malformed:
        with pytest.raises(ValueError):
            CONSUMERS[kind](raw.encode("utf-8"))
        requests.extend([
            {"kind": kind, "text": raw, "helper": False},
            {"kind": kind, "text": _envelope(raw.encode("utf-8")), "helper": False},
        ])
    assert all(not result["browser"]["ok"] for result in _node(requests))
    # Object APIs intentionally cannot recover integer token spelling or keys
    # discarded by JSON.parse. Do not mistake that distinction for an oracle bug.
    for raw in (malformed[0], malformed[-1]):
        result = _node([{"kind": kind, "text": raw}])[0]
        assert result["helper"]["ok"] and not result["browser"]["ok"]


@pytest.mark.parametrize("kind", ["sensitivity", "rates"])
def test_malformed_utf8_is_rejected_at_real_envelope_byte_boundary(kind):
    report = PENDING_REPORT if kind == "rates" else PENDING_REPORT["reference_report"]
    raw = _wire(report).replace(b"baseline-pending", b"synthetic-\xff", 1)
    with pytest.raises(ValueError):
        CONSUMERS[kind](raw)
    result = _node([{"kind": kind, "text": _envelope(raw), "helper": False}])[0]
    assert not result["browser"]["ok"]


@pytest.mark.parametrize("identifier", ["🧪" * 256, "e\u0301-釣り-\u2028-synthetic",
                                       "<script>synthetic-private</script>"])
def test_unicode_scalar_length_and_escaped_spelling_remain_compatible(identifier):
    report = copy.deepcopy(PENDING_REPORT)
    report["reference_report"]["analysis"]["cases"][0]["id"] = identifier
    reports = [report["reference_report"], report]
    for item in reports:
        expected = CONSUMERS[_kind(item)](_wire(item))
        assert CONSUMERS[_kind(item)](_wire(item, ascii=True)) == expected
        requests = [_request(item), {"kind": _kind(item),
                                    "text": _wire(item, ascii=True).decode("ascii")}]
        for result in _node(requests):
            _assert_parity(item, result)


@pytest.mark.parametrize("kind", ["sensitivity", "rates"])
def test_exact_eight_mib_cap_is_preserved(kind):
    report = PENDING_REPORT if kind == "rates" else PENDING_REPORT["reference_report"]
    raw = _wire(report)
    at_limit = raw + b" " * (BYTE_LIMIT - len(raw))
    assert CONSUMERS[kind](at_limit) == CONSUMERS[kind](raw)
    with pytest.raises(ValueError):
        CONSUMERS[kind](at_limit + b" ")
    results = _node([
        {"kind": kind, "text": at_limit.decode("utf-8"), "helper": False},
        {"kind": kind, "text": (at_limit + b" ").decode("utf-8"), "helper": False},
    ])
    assert results[0]["browser"]["ok"]
    assert not results[1]["browser"]["ok"]


def test_shared_strict_depth_and_value_budgets_are_not_raised_for_other_formats():
    texts = ["[" * depth + "0" + "]" * depth for depth in (64, 65)]
    texts.extend("[" + ",".join(["0"] * count) + "]"
                 for count in (VALUE_LIMIT - 1, VALUE_LIMIT))
    assert [result["browser"]["ok"] for result in
            _node([{"text": text, "strict": True} for text in texts])] == [
                True, False, True, False,
            ]


def _values(value):
    """Count JSON values (not keys), matching the documented browser budget."""
    if type(value) is dict:
        return 1 + sum(_values(item) for item in value.values())
    if type(value) is list:
        return 1 + sum(_values(item) for item in value)
    return 1


@pytest.mark.parametrize("records,trials,admitted", [(500, 100, True), (4000, 2, False)],
                         ids=["maximum-slots", "valid-producer-exceeds-browser-values"])
def test_actual_source_shapes_preserve_slot_limit_and_stricter_browser_budget(
    producer, tmp_path, records, trials, admitted,
):
    fixtures = [
        (f"synthetic-budget-{i}", i % 2, ("unreviewed", "unreviewed"),
         ("pending",) * trials, ("pending",) * trials)
        for i in range(records)
    ]
    reports = _source_reports(producer, _sources(producer, tmp_path / "bounded", fixtures))
    results = _node([_request(report) for report in reports])
    for report, result in zip(reports, results, strict=True):
        assert len(_wire(report)) < BYTE_LIMIT
        assert (_values(report) <= VALUE_LIMIT) == admitted
        expected = CONSUMERS[_kind(report)](_wire(report))
        assert result["helper"] == {"ok": True, "value": expected}
        assert result["unchanged"]
        assert result["browser"]["ok"] == admitted
        if admitted:
            assert _reference(report)["analysis"]["total_observations_per_system"] == 50_000
            _assert_parity(report, result)
