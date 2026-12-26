"""Compare two fixed referral policies on one frozen cohort offline."""

from __future__ import annotations

import argparse
import json
import sys

from .unrouted_cli import _count, _Once, _path, _pin, _PrivateParser


def _pinned_input(cmd: argparse.ArgumentParser, name: str) -> None:
    cmd.add_argument(f"--{name}", type=_path, action=_Once, required=True, metavar="PATH")
    cmd.add_argument(
        f"--expected-{name}-sha256", type=_pin, action=_Once, required=True, metavar="HEX",
        help=f"independently retained lowercase SHA-256 of the {name}",
    )


def _parser() -> argparse.ArgumentParser:
    parser = _PrivateParser(
        prog="lurescope referral-shift", description=__doc__, allow_abbrev=False
    )
    commands = parser.add_subparsers(dest="command", required=True)
    assess = commands.add_parser(
        "assess", allow_abbrev=False, help="check fixed quotas before drawing",
        description="Check maximum count width across all review outcomes within the reserves.",
    )
    _pinned_input(assess, "frame")
    for direction in ("added", "removed"):
        assess.add_argument(f"--reserve-{direction}", action=_Once, type=_count(1000, 0),
                            required=True, help="maximum unresolved cases to plan for")
    assess.add_argument("--max-width", action=_Once, type=_count(2000, 0), required=True,
                        help="maximum high minus low, in cases")
    draw = commands.add_parser(
        "draw", allow_abbrev=False, help="sample changed referrals from the pinned frame"
    )
    _pinned_input(draw, "frame")
    draw.add_argument(
        "--out", type=_path, action=_Once, required=True, metavar="NEW",
        help="new private draw file",
    )
    report = commands.add_parser(
        "report", allow_abbrev=False, help="replay the draw and report aggregate changes",
        description="Check membership and quotas, not randomness. Missing labels are unresolved.",
    )
    for name in ("frame", "draw", "labels"):
        _pinned_input(report, name)
    return parser


def _run(args: argparse.Namespace) -> dict:
    from . import referral_shift

    if args.command == "assess":
        from .shift_precision import assess

        return assess(
            args.frame, expected_frame_sha256=args.expected_frame_sha256,
            reserve_added=args.reserve_added, reserve_removed=args.reserve_removed,
            max_width=args.max_width,
        )
    if args.command == "draw":
        return referral_shift.draw(
            args.frame, args.out, expected_frame_sha256=args.expected_frame_sha256
        )
    return referral_shift.report(
        args.frame, args.draw, args.labels,
        expected_frame_sha256=args.expected_frame_sha256,
        expected_draw_sha256=args.expected_draw_sha256,
        expected_labels_sha256=args.expected_labels_sha256,
    )


def main(argv=None) -> int:
    try:
        args = _parser().parse_args(argv)
    except ValueError:
        print("! Invalid referral-shift arguments; see --help.", file=sys.stderr)
        return 2
    try:
        result = _run(args)
        print(json.dumps(result, sort_keys=True, allow_nan=False))
        if args.command == "assess" and not result["meets_target"]:
            return 1
        return 0
    except (EOFError, KeyboardInterrupt):
        print("! Referral shift interrupted.", file=sys.stderr)
    except Exception:
        # Filesystem and validation errors can contain private paths or evidence.
        print("! Referral shift failed; check inputs, pins and permissions.", file=sys.stderr)
    return 2
