"""Exercise a synthetic unrouted audit. An unresolved census gives no clearance."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from lurescope.local_io import read_regular_file
from lurescope.shadow import SHADOW_LABEL_SCHEMA, _timestamp, _write_new

PROTOCOL = b"""Synthetic exercise only. Local pins illustrate replay, not external approval.
Draw once: simple random sample of one processed, unique low-risk case without
replacement from the packaged pilot. No redraws. This is a one-case census.
Record a synthetic uncertain review independent of the pilot's labels.
Count fraud as confirmed and uncertain or missing reviews as possible fraud.
Use a one-sided 95% upper bound on the whole low-risk frame including the sample.
With the only case unresolved, zero confirmed clears nothing: the upper total
is still one. This is not evidence of safety, recall or risk in future mail.
"""


def _write_json(path: Path, value: dict) -> None:
    _write_new(path, (json.dumps(value, sort_keys=True) + "\n").encode())


def run(output: Path) -> dict:
    from lurescope.operational_pilot import run_operational_pilot, verify_operational_pilot
    from lurescope.unrouted import draw, plan, report, verify, verify_draw

    output = Path(output)
    if output.is_symlink() or output.parent.is_symlink():
        raise ValueError("demo output must not be a symlink")
    output.mkdir(mode=0o700)
    pilot = output / "synthetic-pilot"
    plan_path = output / "plan.json"
    draw_path = output / "draw.json"
    labels = output / "audit-labels.jsonl"
    report_path = output / "report.json"

    _write_new(output / "protocol.txt", PROTOCOL)
    protocol_sha256 = hashlib.sha256(PROTOCOL).hexdigest()
    run_operational_pilot(pilot)
    planned = plan(pilot, plan_path, sample=1, protocol_sha256=protocol_sha256)
    if planned["population"] != 1:
        raise ValueError("synthetic low-risk frame changed")
    plan_sha256 = planned["plan_sha256"]
    drawn = draw(pilot, plan_path, draw_path, expected_plan_sha256=plan_sha256)
    draw_sha256 = drawn["draw_sha256"]
    recorded = {
        "protocol_sha256": protocol_sha256,
        "plan_sha256": plan_sha256,
        "draw_sha256": draw_sha256,
    }
    pins = {"expected_plan_sha256": plan_sha256, "expected_draw_sha256": draw_sha256}
    if verify_draw(pilot, plan_path, draw_path, **pins) != drawn:
        raise ValueError("synthetic draw did not replay")

    # Only the verified draw supplies a case ID. Never append to the pilot log.
    raw = read_regular_file(draw_path, maximum=128 * 1024, private=True)
    if hashlib.sha256(raw).hexdigest() != draw_sha256:
        raise ValueError("draw changed after verification")
    (case_id,) = json.loads(raw)["case_ids"]
    event = {
        "schema": SHADOW_LABEL_SCHEMA,
        "schema_version": 1,
        "labeled_at": _timestamp(),
        "case_id": case_id,
        "label": "uncertain",
        "reason_code": "insufficient_evidence",
    }
    _write_json(labels, event)
    recorded["labels_sha256"] = hashlib.sha256(labels.read_bytes()).hexdigest()
    pins["expected_labels_sha256"] = recorded["labels_sha256"]
    _write_json(output / "pins.json", recorded)
    inputs = pilot, plan_path, draw_path, labels, report_path
    result = report(*inputs, **pins)
    if verify(*inputs, **pins) != result:
        raise ValueError("synthetic report did not replay")
    verify_operational_pilot(pilot)
    bound = result["bound"]
    if bound["unresolved"] != 1 or bound["upper_total"] != 1:
        raise ValueError("synthetic audit did not retain the unresolved case")
    keys = ("population", "sample", "confirmed", "unresolved", "cleared", "possible", "upper_total")
    return {key: bound[key] for key in keys}


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "invalid synthetic audit arguments\n")


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        counts = run(args.out)
    except ImportError:
        parser.exit(2, "synthetic audit needs paired LureScope and LureBench sources\n")
    except FileExistsError:
        parser.exit(2, "synthetic audit requires a new output directory\n")
    except (OSError, ValueError, RuntimeError):
        parser.exit(2, "synthetic audit failed\n")
    print(json.dumps(counts, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
