"""Finite producer/viewer agreement does not authenticate group membership."""

import importlib.util
import itertools
import json
import shutil
import subprocess
from pathlib import Path

import pytest

slices = pytest.importorskip("lurebench.trial_slices")
from lurebench.predictions import _json_bytes  # noqa: E402
from lurebench.schema import Lure, save_jsonl  # noqa: E402
from lurebench.trials import prepare_trials  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(
    NODE is None, reason="Node required for operational-group display checks"
)


def _browser(reports):
    result = subprocess.run(
        [
            NODE,
            "-e",
            """
const fs = require('node:fs');
const explorer = require(process.argv[1]);
const reports = JSON.parse(fs.readFileSync(0, 'utf8'));
process.stdout.write(JSON.stringify(reports.map(report => {
  try {
    const summary = explorer.parseArtifact(JSON.stringify(report));
    return {accepted: true, tone: summary.tone, status: summary.status,
      authenticated: summary.signature.authenticated, groups: summary.groups};
  } catch (error) { return {accepted: false, error: error.message}; }
})));
""",
            str(ROOT / "lurescope/static/evidence-explorer.js"),
        ],
        input=json.dumps(reports),
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return json.loads(result.stdout)


def test_group_fixture_reproduces_from_actual_producer_demo(tmp_path):
    script = Path(slices.__file__).resolve().parents[1] / "scripts/run_trial_slice_demo.py"
    if not script.is_file():
        pytest.skip("producer source-distribution demo is not installed")
    spec = importlib.util.spec_from_file_location("producer_slice_demo", script)
    demo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(demo)
    output = tmp_path / "demo"
    demo.run(output)
    raw = (output / "slice-report.json").read_bytes()
    assert raw == (ROOT / "tests/fixtures/trial-slice-report.json").read_bytes()
    result = _browser([json.loads(raw)])[0]
    assert result["accepted"] and result["tone"] == "neutral" and not result["authenticated"]
    assert result["groups"][1]["answered"] == "0 / 2 (0.0%)"


@pytest.mark.parametrize("labels", [(0, 0), (0, 1), (1, 1)])
def test_every_two_case_grid_retains_empty_groups_and_duplicate_text(tmp_path, labels):
    dataset = tmp_path / "messages.jsonl"
    save_jsonl(
        [
            Lure(
                f"synthetic-{i}",
                "Shared synthetic body",
                label,
                "ai" if i else "human",
                "phishing" if label else "benign",
                meta={"cohort": "A"} if i == 0 else {},
            )
            for i, label in enumerate(labels)
        ],
        dataset,
    )
    study = tmp_path / "study"
    prepare_trials(
        dataset, study, task="fraud", name="synthetic", context="no-model", trials=2, threshold=0.5
    )
    declaration = tmp_path / "groups.json"
    slices.prepare_trial_slices(
        dataset, study / "plan.json", declaration, field="meta.cohort", values=["A", "empty"]
    )
    outcomes_path = study / "outcomes.json"
    outcomes = json.loads(outcomes_path.read_bytes())
    batch = []
    checked = 0

    def check(reports):
        for report, result in zip(reports, _browser(reports), strict=True):
            assert result["accepted"], (report, result)
            assert result["tone"] == "neutral" and not result["authenticated"]
            assert "coverage gaps" in result["status"] and "unverified" in result["status"]
            assert len(result["groups"]) == 5
            assert result["groups"][1]["state"] == "no records"
            assert result["groups"][1]["answered"] == "Not measurable (0 / 0)"
            assert result["groups"][2]["records"] == "1"
            assert report["overall"]["study"]["unique_texts"] == 1

    for pattern in itertools.product((0.0, 1.0, "abstained", "error", "pending"), repeat=4):
        for row, value in zip(outcomes["outcomes"], pattern, strict=True):
            scored = type(value) is float
            row.update(
                status="scored" if scored else value,
                score=value if scored else None,
                error_code="timeout" if value == "error" else None,
            )
        outcomes_path.write_bytes(_json_bytes(outcomes))
        batch.append(
            slices.evaluate_trial_slices(dataset, study / "plan.json", declaration, outcomes_path)
        )
        if len(batch) == 50:
            check(batch)
            checked += len(batch)
            batch.clear()
    check(batch)
    assert checked + len(batch) == 625


def test_maximum_grid_and_declared_groups_fit_the_browser_profile(tmp_path):
    dataset = tmp_path / "messages.jsonl"
    save_jsonl(
        (
            Lure(
                f"synthetic-{i}",
                "Shared synthetic body",
                i % 2,
                "human",
                "phishing" if i % 2 else "benign",
                meta={"cohort": str(i % 32)},
            )
            for i in range(500)
        ),
        dataset,
    )
    study = tmp_path / "study"
    prepare_trials(
        dataset,
        study,
        task="fraud",
        name="synthetic",
        context="no-model",
        trials=100,
        threshold=0.5,
    )
    declaration = tmp_path / "groups.json"
    slices.prepare_trial_slices(
        dataset,
        study / "plan.json",
        declaration,
        field="meta.cohort",
        values=[str(i) for i in range(32)],
    )
    report = slices.evaluate_trial_slices(
        dataset, study / "plan.json", declaration, study / "outcomes.json"
    )
    assert len(_json_bytes(report)) < 8 * 1024 * 1024
    result = _browser([report])[0]
    assert result["accepted"], result
    assert len(result["groups"]) == 35
    assert result["status"] == "Reported incomplete · unverified"
