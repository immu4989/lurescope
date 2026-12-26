"""Compare a referral census with a random audit of the same synthetic Shadow run."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from lurescope import operational_pilot, shadow, unrouted
from lurescope.local_io import read_regular_file

PROTOCOL = b"""Offline synthetic exercise only. Local pins demonstrate replay, not approval.
Use the packaged pilot and benign office notices. Freeze processed unique cases.
Review all high and review referrals. Draw 12 of 20 low cases once, uniformly
without replacement. Use fixture truth, never the score, for final decisions.
Compare no low decisions with ten final decisions in draw order, one uncertain
and one missing. Never replace or redraw. Both scenarios use the same referrals.
Count uncertain and missing selections as possible fraud. The single 95% upper
count covers the entire low queue including selections. The ranges assume
accurate decisions and describe this run only, not future mail or prevention.
"""


def _line(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True) + "\n").encode()


def _pilot(bundle: Path) -> tuple[dict[str, str], dict[str, str]]:
    fixtures = operational_pilot.DEFAULT_FIXTURE_DIR
    operational_pilot._verify_fixtures(fixtures)
    truth = {
        fixtures / name: item["label"]
        for name, item in operational_pilot.FIXTURE_CONTRACT.items()
    }
    # Add ordinary traffic, including a legitimate training notice that triggers
    # the keyword rules. Only these files and the reviewed pack enter discovery.
    with TemporaryDirectory(dir=bundle.parent) as folder:
        notices = [
            f"Subject: Room booking\r\n\r\nConference room reserved for May {day} at noon."
            for day in range(1, 19)
        ]
        notices.append("Subject: IT Support training\r\n\r\n"
                       "Today's lesson: never sign in through a link marked urgent.")
        for index, notice in enumerate(notices):
            path = Path(folder) / f"{index}.eml"
            shadow._write_new(path, notice.encode("ascii"))
            truth[path] = "benign"
        run = shadow.run_shadow_inbox(
            list(truth), bundle, input_format="eml", detector_name="heuristic-v0",
            threshold=0.75, max_messages=len(truth),
        )
    if (run.failed_count or run.discovery.duplicate_count != 1
            or run.inbox.summary["risk_counts"] != {"high": 1, "review": 3, "low": 20}):
        raise ValueError("unexpected synthetic ingestion")
    # Retain the source-to-case linkage only in memory, never in a label log.
    low, routed = {}, {}
    for item in run.inbox.items:
        queue = low if item.risk_tier == "low" else routed
        queue[item.case_id] = truth[Path(item.source)]
    return low, routed


def _log(path: Path, decisions: dict[str, str]) -> str:
    reasons = {
        "fraud": "confirmed_external", "benign": "known_legitimate",
        "uncertain": "insufficient_evidence",
    }
    raw = b"".join(_line({
        "schema": shadow.SHADOW_LABEL_SCHEMA, "schema_version": 1,
        "labeled_at": shadow._timestamp(), "case_id": case_id,
        "label": label, "reason_code": reasons[label],
    }) for case_id, label in decisions.items())
    shadow._write_new(path, raw)
    return hashlib.sha256(raw).hexdigest()


def _draw(bundle: Path, plan: Path, draw: Path, protocol_pin: str):
    design = unrouted.plan(bundle, plan, sample=12, protocol_sha256=protocol_pin)
    pins = {"expected_plan_sha256": design["plan_sha256"]}
    receipt = unrouted.draw(bundle, plan, draw, **pins)
    pins["expected_draw_sha256"] = receipt["draw_sha256"]
    if unrouted.verify_draw(bundle, plan, draw, **pins) != receipt:
        raise ValueError("synthetic draw did not replay")
    raw = read_regular_file(draw, maximum=128 * 1024, private=True)
    if hashlib.sha256(raw).hexdigest() != receipt["draw_sha256"]:
        raise ValueError("synthetic draw changed after verification")
    return json.loads(raw)["case_ids"], pins


def _summary(assessment: dict) -> dict:
    result = assessment["result"]
    return {
        "sample_reviews": assessment["sample_reviews"],
        "missed_fraud": result["counts"]["fn"], "rates": result["rates"],
    }


def run(output: Path) -> dict:
    output = Path(output)
    if output.is_symlink() or output.parent.is_symlink() or os.getenv("LURESCOPE_POLICY_PATH"):
        raise ValueError("expected a private synthetic workspace without a deployment policy")
    output.mkdir(mode=0o700)
    shadow._write_new(output / "protocol.txt", PROTOCOL)
    protocol_pin = hashlib.sha256(PROTOCOL).hexdigest()
    bundle = output / "shadow"
    low, routed = _pilot(bundle)
    inputs = bundle, output / "plan.json", output / "draw.json"
    selected, pins = _draw(*inputs, protocol_pin)

    referrals = output / "routed-labels.jsonl"
    routed_pin = _log(referrals, dict(sorted(routed.items())))
    recorded = {
        "protocol_sha256": protocol_pin, "plan_sha256": pins["expected_plan_sha256"],
        "draw_sha256": pins["expected_draw_sha256"], "routed_labels_sha256": routed_pin,
    }
    audited = {key: low[key] for key in selected[:-2]}
    audited[selected[-2]] = "uncertain"  # Last selection gets no event at all.
    assessments = {}
    for name, decisions in (("routed_census_only", {}), ("with_unrouted_audit", audited)):
        site = output / name
        site.mkdir(mode=0o700)
        labels, report = site / "sample-labels.jsonl", site / "report.json"
        labels_pin = _log(labels, decisions)
        review_pins = {**pins, "expected_labels_sha256": labels_pin}
        evidence = (*inputs, labels, report)
        saved = unrouted.report(*evidence, **review_pins)
        if unrouted.verify(*evidence, **review_pins) != saved:
            raise ValueError("synthetic report did not replay")
        recorded[name] = {"labels_sha256": labels_pin, "report_sha256": saved["report_sha256"]}
        assessments[name] = unrouted.routing(
            *evidence, referrals, expected_report_sha256=saved["report_sha256"],
            expected_routed_labels_sha256=routed_pin,
        )
        shadow._write_new(site / "assessment.json", _line(assessments[name]))
    census = assessments["routed_census_only"]
    audited_run = assessments["with_unrouted_audit"]
    shared = ("scope", "sources_authenticated", "frame", "routed_reviews")
    if any(census[key] != audited_run[key] for key in shared):
        raise ValueError("expected the same frozen referral census")
    shadow._write_new(output / "pins.json", _line(recorded))
    return {
        "synthetic_only": True, "confidence_bps": census["result"]["bound"]["confidence_bps"],
        **{key: census[key] for key in shared},
        **{name: _summary(assessment) for name, assessment in assessments.items()},
    }


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "invalid synthetic routing arguments\n")


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--out", type=Path, required=True, metavar="FRESH_ROOT")
    args = parser.parse_args(argv)
    try:
        result = run(args.out)
    except ImportError:
        parser.exit(2, "synthetic routing needs paired LureScope and LureBench sources\n")
    except FileExistsError:
        parser.exit(2, "synthetic routing requires a new output directory\n")
    except (OSError, ValueError, RuntimeError, KeyError):
        parser.exit(2, "synthetic routing failed\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
