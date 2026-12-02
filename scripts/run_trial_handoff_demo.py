"""Actual offline detector on synthetic messages, with private assessor rejoining."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from lurebench.predictions import _json_bytes, _write_new
from lurebench.receipts import canonical_json
from lurebench.schema import Lure
from lurebench.trial_handoff import (
    convert_trial_handoff,
    prepare_trial_handoff,
    verify_trial_handoff_outcomes,
)
from lurebench.trials import prepare_trials, verify_trial_report, write_trial_report

from lurescope.trial_handoff import describe_evaluator, run_trial_handoff, verify_trial_handoff


def run(output):
    declaration = describe_evaluator()["detector"]
    output = Path(output)
    if output.parent.is_symlink():
        raise ValueError("demo output parent must not be a symlink")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    dataset = output / "private-dataset.jsonl"
    records = [
        Lure("internal-positive", "Please verify your bank account", 1, "ai", "phishing"),
        Lure("internal-negative", "Tomorrow is the weekly team meeting", 0, "human", "benign"),
    ]
    _write_new(dataset, b"".join(canonical_json(record.to_dict()) + b"\n" for record in records))
    prepare_trials(
        dataset,
        output / "study",
        task="fraud",
        name=declaration["name"],
        context=declaration["context"],
        trials=3,
        threshold=0.5,
    )
    plan, handoff = output / "study/plan.json", output / "handoff"
    prepare_trial_handoff(dataset, plan, handoff)
    evaluated = output / "evaluated"
    initial = run_trial_handoff(
        handoff / "share/request.json", handoff / "share/response-template.json", evaluated
    )
    replayed = verify_trial_handoff(evaluated)
    if not replayed["matches_replay"]:
        raise ValueError("local recipient scores did not reproduce")
    inputs = (dataset, plan, handoff, evaluated / "response.json")
    converted = output / "converted"
    convert_trial_handoff(*inputs, converted)
    if not verify_trial_handoff_outcomes(*inputs, converted)["matches_replay"]:
        raise ValueError("private assessor rejoin did not reproduce")
    report = output / "trial-report.json"
    write_trial_report(dataset, plan, converted / "outcomes.json", report)
    if not verify_trial_report(dataset, plan, converted / "outcomes.json", report)[
        "matches_replay"
    ]:
        raise ValueError("assessor trial report did not reproduce")
    summary = {
        "profile": "lurescope-local-trial-handoff-demo-v1",
        "synthetic_inputs": True,
        "provider_calls": 0,
        "initial_local_scoring_calls": initial["scoring_calls"],
        "reverification_local_scoring_calls": replayed["scoring_calls"],
        "state": initial["state"],
        "counts": initial["counts"],
        "matches_replay": True,
        "warning": (
            "Deterministic local model on synthetic text, "
            "not stochastic reliability or held-out accuracy."
        ),
    }
    _write_new(output / "demo.json", _json_bytes(summary))
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = run(args.out)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.exit(
            2, f"local trial demo rejected ({type(exc).__name__}); existing outputs retained\n"
        )
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
