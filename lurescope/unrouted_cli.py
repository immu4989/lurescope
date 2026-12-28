"""Audit processed unique cases and routing in one fixed Shadow bundle, not future mail."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

_RECORD_COMMANDS = ("record", "record-routed")


class _PrivateParser(argparse.ArgumentParser):
    # argparse also uses this class for each subcommand. Its diagnostics can
    # include arbitrary user input, even before a subcommand has been selected.
    def error(self, message):
        raise ValueError("invalid audit arguments")


class _Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("duplicate option")
        setattr(namespace, self.dest, values)


def _pin(value: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError
    return value


def _count(maximum: int, minimum: int = 1):
    def parse(value: str) -> int:
        if not value.isascii() or not value.isdecimal():
            raise ValueError
        # Bound conversion by significant digits, independent of Python's
        # configurable decimal-string limit or the amount of zero padding.
        digits = value.lstrip("0") or "0"
        if len(digits) > len(str(maximum)):
            raise ValueError
        number = int(digits)
        if not minimum <= number <= maximum:
            raise ValueError
        return number

    return parse


def _path(value: str) -> Path:
    if not value or "\x00" in value:
        raise ValueError
    return Path(value)


def _pinned_report(cmd: argparse.ArgumentParser) -> None:
    cmd.add_argument("--report", type=_path, action=_Once, required=True)
    cmd.add_argument("--expected-report-sha256", type=_pin, action=_Once, required=True,
                     metavar="HEX", help="independently retained digest of the report")


def _parser() -> argparse.ArgumentParser:
    parser = _PrivateParser(
        prog="lurescope audit-unrouted", description=__doc__, allow_abbrev=False
    )
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser(
        "inspect", allow_abbrev=False,
        help="check a private aggregate report without sources or LureBench",
        description="Check reported arithmetic only. Does not verify sources or randomness.",
    )
    _pinned_report(inspect)
    inspect.add_argument("--max-total", type=_count(1000, 0), action=_Once,
                         help="stress-test this count target against mistaken clearances")
    for name, description in (
        ("plan", "bind the sample size and approved protocol to the bundle"),
        ("draw", "sample without replacement from the pinned plan"),
        ("verify-draw", "replay the pinned draw without writing"),
        ("record", "save reviews to a new log; stdin and stderr must be private terminals"),
        ("record-routed", "log outcomes for all high and review cases on private terminals"),
        ("report", "bound the total, counting uncertain and missing reviews as possible fraud"),
        ("verify", "replay the retained report without writing"),
        ("routing", "assess routing from the pinned report and routed log without writing"),
    ):
        cmd = commands.add_parser(
            name, help=description, description=description, allow_abbrev=False
        )
        cmd.add_argument("bundle", type=_path, metavar="BUNDLE")
        if name == "routing":
            # The approved report already pins the plan, draw and sample log.
            for option in ("--plan", "--draw", "--labels"):
                cmd.add_argument(option, type=_path, action=_Once, required=True)
            _pinned_report(cmd)
            cmd.add_argument(
                "--routed-labels", type=_path, action=_Once, required=True,
                help="dedicated private Shadow analyst JSONL log for routed cases (0600)",
            )
            cmd.add_argument(
                "--expected-routed-labels-sha256", type=_pin, action=_Once, required=True,
                metavar="HEX", help="separately retained digest of the approved routed log",
            )
            continue
        if name == "plan":
            cmd.add_argument("--sample", type=_count(1000), action=_Once, required=True)
            cmd.add_argument(
                "--confidence-bps", type=_count(9999), action=_Once,
                help="confidence in basis points (1-9999, default: 9500)",
            )
            cmd.add_argument(
                "--protocol-sha256", type=_pin, action=_Once, required=True, metavar="HEX",
                help="retained lowercase SHA-256 of the approved sampling/review protocol",
            )
        else:
            cmd.add_argument("--plan", type=_path, action=_Once, required=True)
            cmd.add_argument(
                "--expected-plan-sha256", type=_pin, action=_Once, required=True, metavar="HEX"
            )
        if name in {"verify-draw", *_RECORD_COMMANDS, "report", "verify"}:
            cmd.add_argument("--draw", type=_path, action=_Once, required=True)
            cmd.add_argument(
                "--expected-draw-sha256", type=_pin, action=_Once, required=True, metavar="HEX"
            )
        if name in _RECORD_COMMANDS:
            cmd.add_argument(
                "--previous", type=_path, action=_Once, metavar="OLDLOG",
                help="resume a private log with its retained digest",
            )
            cmd.add_argument(
                "--expected-previous-sha256", type=_pin, action=_Once, metavar="HEX",
                help="independently retained digest of --previous",
            )
        if name in {"report", "verify"}:
            cmd.add_argument(
                "--expected-labels-sha256", type=_pin, action=_Once, required=True, metavar="HEX",
                help="separately retained digest of the final approved sample log",
            )
            cmd.add_argument(
                "--labels", type=_path, action=_Once, required=True,
                help="dedicated private Shadow analyst JSONL log for the sample (0600)",
            )
        if name != "verify-draw":
            cmd.add_argument(
                "--out", type=_path, action=_Once, required=True,
                help="retained report to verify" if name == "verify" else "new private file",
            )
    return parser


def _run(args: argparse.Namespace) -> dict:
    if args.command == "inspect":
        from .unrouted_inspection import inspect_report

        return inspect_report(args.report, expected_report_sha256=args.expected_report_sha256,
                              max_total=args.max_total)

    from . import unrouted

    if args.command == "routing":
        return unrouted.routing(
            args.bundle, args.plan, args.draw, args.labels, args.report, args.routed_labels,
            expected_report_sha256=args.expected_report_sha256,
            expected_routed_labels_sha256=args.expected_routed_labels_sha256,
        )
    if args.command == "plan":
        return unrouted.plan(
            args.bundle, args.out, sample=args.sample, protocol_sha256=args.protocol_sha256,
            confidence_bps=args.confidence_bps if args.confidence_bps is not None else 9500,
        )
    if args.command == "draw":
        return unrouted.draw(
            args.bundle, args.plan, args.out, expected_plan_sha256=args.expected_plan_sha256
        )
    pins = {
        "expected_plan_sha256": args.expected_plan_sha256,
        "expected_draw_sha256": args.expected_draw_sha256,
    }
    if args.command == "verify-draw":
        return unrouted.verify_draw(args.bundle, args.plan, args.draw, **pins)
    if args.command in _RECORD_COMMANDS:
        options = {"routed": True} if args.command == "record-routed" else {}
        return unrouted.record(
            args.bundle, args.plan, args.draw, args.out, **pins,
            previous=args.previous, expected_previous_sha256=args.expected_previous_sha256,
            **options,
        )
    operation = unrouted.report if args.command == "report" else unrouted.verify
    return operation(args.bundle, args.plan, args.draw, args.labels, args.out,
                     expected_labels_sha256=args.expected_labels_sha256, **pins)


def main(argv=None) -> int:
    try:
        args = _parser().parse_args(argv)
        if args.command in _RECORD_COMMANDS and (
            (args.previous is None) != (args.expected_previous_sha256 is None)
        ):
            raise ValueError("incomplete resume options")
    except ValueError:
        print("! Invalid audit-unrouted arguments; see --help.", file=sys.stderr)
        return 2
    try:
        receipt = _run(args)
        print(json.dumps(receipt, sort_keys=True, allow_nan=False))
        return 0
    except ImportError:
        if args.command in {"record-routed", "routing"}:
            print("! Local audit support unavailable.", file=sys.stderr)
        else:
            print("! Paired LureBench finite_audit support unavailable; check PYTHONPATH.",
                  file=sys.stderr)
    except (EOFError, KeyboardInterrupt):
        print("! Audit interrupted.", file=sys.stderr)
    except Exception:
        # Even unexpected failures can carry private paths or evidence in their text.
        print("! Audit failed; check evidence, pins and file permissions.", file=sys.stderr)
    return 2
