"""Create a synthetic two-reviewer example, not real independent human judgments."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from lurescope.label_review import verify_label_comparison, write_label_comparison
from lurescope.operational_pilot import run_operational_pilot, verify_operational_pilot
from lurescope.shadow import _write_new


def run(output: Path) -> dict:
    output = Path(output)
    if output.is_symlink() or output.parent.is_symlink():
        raise ValueError("demo output must not be a symlink")
    output.mkdir(mode=0o700)
    cohort = output / "synthetic-pilot"
    run_operational_pilot(cohort)
    original = (cohort / "analyst-labels.jsonl").read_bytes()
    rows = [json.loads(line) for line in original.splitlines()]
    if len(rows) != 5:
        raise ValueError("synthetic pilot case contract changed")
    first = output / "first-review.jsonl"
    second = output / "second-review.jsonl"
    _write_new(first, original)
    # Deliberately introduce a binary conflict, an uncertain decision and a
    # missing review. This is a toy demonstration, never a real label generator.
    changed = [dict(row) for row in rows[:-1]]
    changed[0]["label"] = "benign" if rows[0]["label"] == "fraud" else "fraud"
    changed[0]["reason_code"] = "other"
    changed[1]["label"] = "uncertain"
    changed[1]["reason_code"] = "insufficient_evidence"
    _write_new(
        second, ("".join(json.dumps(row, sort_keys=True) + "\n" for row in changed)).encode()
    )
    comparison = output / "review-comparison"
    report = write_label_comparison(cohort, first, second, comparison)
    replay = verify_label_comparison(cohort, first, second, comparison)
    if (
        report["state"] != "incomplete"
        or not replay["matches_replay"]
        or report["comparison"]["cases_requiring_review"] != 3
    ):
        raise ValueError("synthetic comparison did not preserve its three review gaps")
    verify_operational_pilot(cohort)
    if (cohort / "analyst-labels.jsonl").read_bytes() != original:
        raise ValueError("comparison changed the pilot's labels")
    return {
        "synthetic_only": True,
        "independent_human_reviews": False,
        "state": report["state"],
        "cases_requiring_review": 3,
        "matches_replay": True,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    arguments = parser.parse_args()
    print(json.dumps(run(arguments.out), sort_keys=True))
