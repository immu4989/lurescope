"""Finite producer/viewer agreement is not source authentication or population validation."""

import itertools
import json
import shutil
import subprocess
from pathlib import Path

import pytest

trials = pytest.importorskip("lurebench.trials")
from lurebench.predictions import _json_bytes  # noqa: E402
from lurebench.schema import Lure, save_jsonl  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node required for trial browser checks")


def _browser(reports):
    result = subprocess.run([NODE, "-e", """
const fs = require('node:fs');
const explorer = require(process.argv[1]);
const reports = JSON.parse(fs.readFileSync(0, 'utf8'));
process.stdout.write(JSON.stringify(reports.map(report => {
  try {
    const summary = explorer.parseArtifact(JSON.stringify(report));
    return {accepted: true, tone: summary.tone, status: summary.status,
      authenticated: summary.signature.authenticated,
      values: summary.metrics.map(m => m.value), trials: summary.trials.length};
  } catch (error) { return {accepted: false, error: error.message}; }
})));
""", str(ROOT / "lurescope/static/evidence-explorer.js")],
        input=json.dumps(reports), capture_output=True, text=True, timeout=30, check=True)
    return json.loads(result.stdout)


def _prepare(tmp_path, labels, count=2):
    dataset = tmp_path / "messages.jsonl"
    save_jsonl([Lure(id=f"synthetic-{i}", text=f"Synthetic trial case {i}; no real message.",
                    label=label, source="ai" if i % 2 == 0 else "human",
                    typology="phishing" if label else "benign") for i, label in enumerate(labels)],
               dataset)
    study = tmp_path / "study"
    trials.prepare_trials(dataset, study, task="fraud", name="synthetic/not-a-model",
                          context="fixed-fixture-no-inference", trials=count, threshold=.5)
    return dataset, study / "plan.json", study / "outcomes.json"


def test_checked_in_fixture_reproduces_from_actual_producer(tmp_path):
    dataset, plan, outcomes = _prepare(tmp_path, [1, 1, 0, 0], count=3)
    value = json.loads(outcomes.read_bytes())
    pattern = ((.9, .9, .9), (.9, .1, "error"), (.1, "abstained", .1), (.9, .9, .9))
    for row in value["outcomes"]:
        observed = pattern[int(row["id"].split("-")[1])][row["trial"] - 1]
        if isinstance(observed, float):
            row.update(status="scored", score=observed)
        else:
            row.update(status=observed, score=None,
                       error_code="timeout" if observed == "error" else None)
    outcomes.write_bytes(_json_bytes(value))
    report = trials.evaluate_trials(dataset, plan, outcomes)
    assert _json_bytes(report) == (ROOT / "tests/fixtures/trial-report.json").read_bytes()
    assert _browser([report])[0]["accepted"]


@pytest.mark.parametrize("labels", [(0, 0), (0, 1), (1, 1)])
def test_every_two_case_two_trial_outcome_pattern_remains_unverified(tmp_path, labels):
    dataset, plan, outcomes = _prepare(tmp_path, labels)
    value = json.loads(outcomes.read_bytes())
    reports = []
    for pattern in itertools.product((0., 1., "abstained", "error", "pending"), repeat=4):
        for row, item in zip(value["outcomes"], pattern, strict=True):
            scored = isinstance(item, float)
            row.update(status="scored" if scored else item, score=item if scored else None,
                       error_code="other" if item == "error" else None)
        outcomes.write_bytes(_json_bytes(value))
        reports.append(trials.evaluate_trials(dataset, plan, outcomes))
    observed = _browser(reports)
    assert len(observed) == 625
    for report, result in zip(reports, observed, strict=True):
        assert result["accepted"], (report, result)
        assert result["tone"] == "neutral" and not result["authenticated"]
        assert result["status"] == "Reported " + report["state"].replace("_", " ") + " · unverified"
        assert result["trials"] == 2
        if not report["attempts"]["outcomes"]["scored"]:
            assert "Not measurable (0 / 0)" in result["values"]
        if 0 not in labels or 1 not in labels:
            assert "No cases in class" in result["values"]


def test_zero_denominator_cannot_be_displayed_as_perfect_accuracy(tmp_path):
    dataset, plan, outcomes = _prepare(tmp_path, [0, 1])
    report = trials.evaluate_trials(dataset, plan, outcomes)
    assert report["state"] == "incomplete"
    report["attempts"]["answered_only_accuracy"]["value"] = 1.
    assert not _browser([report])[0]["accepted"]
