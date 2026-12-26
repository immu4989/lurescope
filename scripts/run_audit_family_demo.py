"""Run a private two-site audit on synthetic calendar notices, entirely offline."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from lurescope import shadow, unrouted
from lurescope.local_io import read_regular_file

PROTOCOL = b"""Synthetic exercise only. Local pins illustrate replay, not provenance.
Freeze two disjoint low-tier frames and register both plans before either draw.
Draw 3 of 8 and 7 of 12, once per frame, by simple random sampling without
replacement. No redraws. For 9500 bps family confidence use 9750 bps per site.
All notices are benign by construction. Simulate an uncertain final review
in the first sample and a missing final review in the second. Count both as
possible fraud. Clear only known benign cases. Sum the two upper totals over
the combined population. No cross-site independence is required or verified.
This is not a measure of recall or future risk.
"""


def _line(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True) + "\n").encode()


def _plan(site: Path, month: str, population: int, sample: int, protocol_pin: str):
    site.mkdir(mode=0o700)
    bundle = site / "shadow"
    # Pass only files we just generated. No mailbox discovery or retained raw mail.
    with TemporaryDirectory(dir=site) as folder:
        inputs = []
        for day in range(1, population + 1):
            notice = Path(folder) / f"{day:02d}.eml"
            message = f"Subject: Calendar reminder\r\n\r\nTeam lunch on {month} {day} at noon.\r\n"
            shadow._write_new(notice, message.encode("ascii"))
            inputs.append(notice)
        shadow.run_shadow_inbox(
            inputs, bundle, input_format="eml", detector_name="heuristic-v0",
            threshold=0.5, max_messages=population,
        )
    plan = site / "plan.json"
    receipt = unrouted.plan(
        bundle, plan, sample=sample, protocol_sha256=protocol_pin, confidence_bps=9750,
    )
    if receipt["population"] != population:
        raise ValueError("unexpected synthetic low-tier population")
    return plan, receipt["plan_sha256"]


def _draw(plan: Path, plan_pin: str) -> dict:
    inputs = plan.parent / "shadow", plan, plan.parent / "draw.json"
    pins = {"expected_plan_sha256": plan_pin}
    receipt = unrouted.draw(*inputs, **pins)
    pins["expected_draw_sha256"] = receipt["draw_sha256"]
    if unrouted.verify_draw(*inputs, **pins) != receipt:
        raise ValueError("synthetic draw did not replay")
    return pins


def _report(site: Path, pins: dict, decisions: tuple[str | None, ...]):
    draw = site / "draw.json"
    raw = read_regular_file(draw, maximum=128 * 1024, private=True)
    if hashlib.sha256(raw).hexdigest() != pins["expected_draw_sha256"]:
        raise ValueError("synthetic draw changed after verification")
    events = []
    for case_id, label in zip(json.loads(raw)["case_ids"], decisions, strict=True):
        if label is None:
            continue  # No event: the selection remains missing, not cleared.
        events.append(_line({
            "schema": shadow.SHADOW_LABEL_SCHEMA,
            "schema_version": 1,
            "labeled_at": shadow._timestamp(),
            "case_id": case_id,
            "label": label,
            "reason_code": "known_legitimate" if label == "benign" else "insufficient_evidence",
        }))
    labels = site / "audit-labels.jsonl"
    log = b"".join(events)
    shadow._write_new(labels, log)
    pins = {**pins, "expected_labels_sha256": hashlib.sha256(log).hexdigest()}
    shadow._write_new(site / "pins.json", _line(pins))
    report = site / "report.json"
    inputs = site / "shadow", site / "plan.json", draw, labels, report
    receipt = unrouted.report(*inputs, **pins)
    if unrouted.verify(*inputs, **pins) != receipt:
        raise ValueError("synthetic site report did not replay")
    return report, receipt["report_sha256"]


def run(output: Path) -> dict:
    from lurescope import audit_family

    output = Path(output)
    if output.is_symlink() or output.parent.is_symlink():
        raise ValueError("demo output must not be a symlink")
    output.mkdir(mode=0o700)
    shadow._write_new(output / "protocol.txt", PROTOCOL)
    protocol_pin = hashlib.sha256(PROTOCOL).hexdigest()
    first, second = output / "site-1", output / "site-2"
    plans = [
        _plan(first, "May", 8, 3, protocol_pin),
        _plan(second, "June", 12, 7, protocol_pin),
    ]
    family = output / "family.json"
    registered = audit_family.register(plans, family)
    family_pin = registered["family_sha256"]
    first_draw, second_draw = [_draw(*plan) for plan in plans]
    reports = [
        _report(first, first_draw, ("benign", "benign", "uncertain")),
        _report(second, second_draw, ("benign",) * 6 + (None,)),
    ]
    inputs = family, reports, output / "summary.json"
    receipt = audit_family.report(*inputs, expected_family_sha256=family_pin)
    if audit_family.verify(*inputs, expected_family_sha256=family_pin) != receipt:
        raise ValueError("synthetic family summary did not replay")
    shadow._write_new(output / "pins.json", _line({
        "protocol_sha256": protocol_pin,
        "family_sha256": family_pin,
        "report_sha256": [pin for _, pin in reports],
        "summary_sha256": receipt["summary_sha256"],
    }))
    return {
        "synthetic_only": True,
        "budget": receipt["budget"],
        "totals": receipt["totals"],
        "sources_verified": receipt["sources_verified"],
    }


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "invalid synthetic audit family arguments\n")


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--out", type=Path, required=True, metavar="NEW_DIRECTORY")
    args = parser.parse_args(argv)
    try:
        result = run(args.out)
    except ImportError:
        parser.exit(2, "synthetic audit family needs paired LureScope and LureBench sources\n")
    except FileExistsError:
        parser.exit(2, "synthetic audit family requires a new output directory\n")
    except (OSError, ValueError, RuntimeError):
        parser.exit(2, "synthetic audit family failed\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
