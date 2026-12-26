"""Compare two fixed referral policies on 100 synthetic cases offline.

Draw all 10 added and 10 removed referrals once. Replay that same pinned draw
with no labels (pending), then with one disputed case per direction (reviewed).
Both missing and disputed cases remain unresolved. Deltas are candidate minus
baseline for this roster only. Local pins illustrate replay, not proof of randomness.
"""

from __future__ import annotations

import json
import secrets
from pathlib import Path

from lurescope import referral_shift
from lurescope.audit_io import _digest, _encode, _publish
from lurescope.unrouted_cli import _Once, _path, _PrivateParser

PROTOCOL = b"""Freeze 25 shared referrals, 55 shared non-referrals and 10 changes each way.
Use one mixed census draw at 9500 bps confidence. Compare no reviews with
seven confirmed frauds among additions and two among removals, one dispute
in each direction and all other changed cases confirmed benign. Never redraw.
"""


def _roster() -> tuple[list[dict], dict[str, str]]:
    cases, reviews = [], {}
    for baseline, candidate, size, frauds in (
        (True, True, 25, 0),
        (False, False, 55, 0),
        (False, True, 10, 7),
        (True, False, 10, 2),
    ):
        for index in range(size):
            token = secrets.token_hex(16)
            cases.append({"id": token, "baseline": baseline, "candidate": candidate})
            if baseline != candidate:
                truth = "fraud" if index < frauds else "benign"
                reviews[token] = "uncertain" if index == size - 1 else truth
    return cases, reviews


def run(output: Path) -> dict:
    output = Path(output)
    if any(parent.is_symlink() for parent in output.parents):
        raise ValueError("expected a trusted output directory")
    output.mkdir(mode=0o700)
    _publish(output / "protocol.txt", PROTOCOL)
    cases, reviews = _roster()
    frame, draw = output / "frame.json", output / "draw.json"
    roster = _encode({
        "schema": "lurescope-referral-frame-v1", "protocol_sha256": _digest(PROTOCOL),
        "confidence_bps": 9500, "sample_added": 10, "sample_removed": 10, "cases": cases,
    })
    _publish(frame, roster)
    frame_pin = _digest(roster)
    receipt = referral_shift.draw(frame, draw, expected_frame_sha256=frame_pin)
    pins = {"frame_sha256": frame_pin, "draw_sha256": receipt["draw_sha256"]}

    results = {}
    for name, decisions in (("pending", {}), ("reviewed", reviews)):
        labels = output / f"{name}-labels.json"
        raw = _encode({"schema": "lurescope-referral-labels-v1", "labels": decisions})
        _publish(labels, raw)
        label_pin = _digest(raw)
        results[name] = referral_shift.report(
            frame, draw, labels, expected_frame_sha256=frame_pin,
            expected_draw_sha256=receipt["draw_sha256"], expected_labels_sha256=label_pin,
        )
        pins[f"{name}_labels_sha256"] = label_pin
    _publish(output / "pins.json", _encode(pins))
    return results


def main(argv=None) -> int:
    parser = _PrivateParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--out", action=_Once, type=_path, required=True, metavar="NEW_DIRECTORY")
    try:
        args = parser.parse_args(argv)
        result = run(args.out)
    except Exception:
        # Neither argument errors nor failed replays should disclose local evidence.
        parser.exit(2, "synthetic referral shift failed; use --out with a new directory\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
