"""Finite producer/browser agreement, not authentication or population inference."""

import importlib.util
import itertools
import json
import shutil
import subprocess
from pathlib import Path

import pytest

comparison = pytest.importorskip("lurebench.trial_slice_comparison")
from lurebench.predictions import _json_bytes  # noqa: E402
from lurebench.schema import Lure, save_jsonl  # noqa: E402
from lurebench.trial_slices import prepare_trial_slices  # noqa: E402
from lurebench.trials import prepare_trials  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node required for group comparison checks")


def _browser(reports):
    result = subprocess.run(
        [
            NODE,
            "-e",
            """
const fs = require('node:fs'), viewer = require(process.argv[1]);
process.stdout.write(JSON.stringify(JSON.parse(fs.readFileSync(0, 'utf8')).map(r => {
  try { return {ok: true, summary: viewer.parseArtifact(JSON.stringify(r))}; }
  catch (error) { return {ok: false, error: error.message}; }
})));
""",
            str(ROOT / "lurescope/static/evidence-explorer.js"),
        ],
        input=json.dumps(reports),
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return json.loads(result.stdout)


def _study(tmp_path, labels, *, trials=2, groups=("A", "empty"), maximum=False, task="fraud"):
    dataset = tmp_path / "messages.jsonl"
    save_jsonl(
        [
            Lure(
                f"synthetic-{i}",
                "Shared synthetic body",
                label,
                "ai" if i % 2 else "human",
                "phishing" if label else "benign",
                meta={"cohort": str(i % 32)} if maximum else {"cohort": "A"} if i == 0 else {},
            )
            for i, label in enumerate(labels)
        ],
        dataset,
    )
    sources = [dataset]
    for name in ("baseline", "candidate"):
        study = tmp_path / name
        prepare_trials(
            dataset,
            study,
            task=task,
            name=name,
            context="synthetic-not-measured",
            trials=trials,
            threshold=0.5,
        )
        partition = tmp_path / f"{name}-groups.json"
        prepare_trial_slices(
            dataset, study / "plan.json", partition, field="meta.cohort", values=list(groups)
        )
        sources.extend([study / "plan.json", study / "outcomes.json", partition])
    return sources


def _assert_display(report, result):
    assert result["ok"], result
    summary = result["summary"]
    assert summary["tone"] == "neutral" and not summary["signature"]["authenticated"]
    assert "unverified" in summary["status"]
    assert len(summary["bindings"]) == 7
    source_rows = [report["overall"], *report["groups"]]
    assert len(summary["comparisons"]) == len(source_rows)
    for source, rendered in zip(source_rows, summary["comparisons"], strict=True):
        assert rendered["newWrong"] == str(source["case_changes"]["new_any_wrong_response"])
        assert rendered["removedWrong"] == str(source["case_changes"]["removed_any_wrong_response"])
        assert rendered["unresolved"] == str(
            source["case_changes"]["unresolved_pattern_comparison"]
        )
        assert rendered["records"] == str(source["study"]["records"])
        if not source["study"]["records"]:
            assert rendered["state"] == "no records"
            assert "Not measurable" in rendered["baseline"]
    for source, rendered in zip(
        (r["case_changes"][key] for r in source_rows for key in comparison.CHANGES),
        summary["patternChanges"],
        strict=True,
    ):
        assert rendered["total"] == str(source)
    for row, rendered in zip(
        (
            r["count_change_summary"][key]
            for r in source_rows
            for key in ("correct", "wrong", "abstained", "error", "no_decision")
        ),
        summary["frequencyChanges"],
        strict=True,
    ):
        for direction, number in row.items():
            assert rendered[direction] == str(number)


def test_actual_demo_is_the_packaged_fixture(tmp_path):
    script = (
        Path(comparison.__file__).resolve().parents[1]
        / "scripts/run_trial_slice_comparison_demo.py"
    )
    if not script.is_file():
        pytest.skip("producer source-distribution demo is not installed")
    spec = importlib.util.spec_from_file_location("group_comparison_demo", script)
    demo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(demo)
    demo.run(tmp_path / "demo")
    raw = (tmp_path / "demo/comparison.json").read_bytes()
    assert raw == (ROOT / "tests/fixtures/trial-slice-comparison.json").read_bytes()
    report = json.loads(raw)
    _assert_display(report, _browser([report])[0])


@pytest.mark.parametrize(
    "labels,task", [([0, 0], "fraud"), ([0, 1], "fraud"), ([1, 1], "fraud"), ([1, 0], "provenance")]
)
def test_two_run_finite_outcome_patterns_keep_nonresponses_and_changes(tmp_path, labels, task):
    sources = _study(tmp_path, labels, task=task)
    before, after = (json.loads(sources[i].read_bytes()) for i in (2, 5))
    batch = []
    checked = 0

    def check(reports):
        for report, result in zip(reports, _browser(reports), strict=True):
            _assert_display(report, result)
            assert "coverage gaps" in result["summary"]["status"]
            assert report["overall"]["study"]["unique_texts"] == 1

    # Each run has two trials per case. Reversing the second case also exercises
    # offsetting case directions without silently collapsing their counts.
    for pattern in itertools.product((0.0, 1.0, "abstained", "error", "pending"), repeat=4):
        for run, values in [(before, pattern[:2]), (after, pattern[2:])]:
            for row in run["outcomes"]:
                index = row["trial"] - 1
                value = values[index if row["id"] == "synthetic-0" else 1 - index]
                scored = type(value) is float
                row.update(
                    status="scored" if scored else value,
                    score=value if scored else None,
                    error_code="timeout" if value == "error" else None,
                )
        sources[2].write_bytes(_json_bytes(before))
        sources[5].write_bytes(_json_bytes(after))
        batch.append(comparison.compare_trial_slices(*sources))
        if len(batch) == 25:
            check(batch)
            checked += len(batch)
            batch.clear()
    check(batch)
    assert checked == 625


def test_maximum_two_run_grid_and_groups_remain_bounded(tmp_path):
    sources = _study(
        tmp_path,
        [i % 2 for i in range(500)],
        trials=100,
        groups=[str(i) for i in range(32)],
        maximum=True,
    )
    report = comparison.compare_trial_slices(*sources)
    assert len(_json_bytes(report)) < 8 * 1024 * 1024
    result = _browser([report])[0]
    _assert_display(report, result)
    assert len(result["summary"]["comparisons"]) == 36
    assert result["summary"]["status"] == "Reported incomplete · unverified"
