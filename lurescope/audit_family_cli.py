"""Combine private unrouted audits for disjoint sites without verifying their sources."""

from __future__ import annotations

import argparse
import json
import sys

from .unrouted_cli import _count, _Once, _path, _pin, _PrivateParser


def _parser() -> argparse.ArgumentParser:
    parser = _PrivateParser(prog="lurescope audit-family", description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, description in (
        ("register", "freeze the ordered site plans before observing outcomes"),
        ("assess", "check capacity and a fixed-reserve projection before any draws"),
        ("report", "sum site upper totals for the registered family"),
        ("verify", "replay the retained family summary without writing"),
    ):
        cmd = commands.add_parser(
            name, help=description, description=description, allow_abbrev=False
        )
        if name == "register":
            cmd.add_argument(
                "--confidence-bps", type=_count(9999), action=_Once, metavar="C",
                help="family confidence (default: 9500); allow at least 1 bp of error per site",
            )
        else:
            cmd.add_argument("--family", type=_path, action=_Once, required=True, metavar="PATH")
            cmd.add_argument(
                "--expected-family-sha256", type=_pin, action=_Once, required=True, metavar="PIN",
                help="independently retained lowercase SHA-256 of the registration",
            )
        if name == "assess":
            cmd.add_argument(
                "--site", dest="sites", action="append", nargs=2, required=True,
                metavar=("CAPACITY", "RESERVE"),
                help="repeat in registration order; reserve counts confirmed, missing and "
                     "uncertain reviews as possible events",
            )
            cmd.add_argument(
                "--max-total", type=_count(512, 0), action=_Once, required=True, metavar="K",
                help="target for the projected upper total (0-512); does not verify "
                     "outcomes, sources or optimality",
            )
            continue
        cmd.add_argument(
            "--plan" if name == "register" else "--report",
            dest="sites", action="append", nargs=2, required=True, metavar=("PATH", "PIN"),
            help="repeat for 2-32 sites in registration order with independent lowercase SHA-256s",
        )
        cmd.add_argument(
            "--out", type=_path, action=_Once, required=True,
            metavar="NEW" if name == "register" else "SUMMARY",
            help="retained private summary" if name == "verify" else "new private file",
        )
    return parser


def _arguments(argv) -> argparse.Namespace:
    args = _parser().parse_args(argv)
    if not 2 <= len(args.sites) <= 32:
        raise ValueError
    if args.command == "assess":
        args.limits = []
        for raw_capacity, raw_reserve in args.sites:
            capacity = _count(1000)(raw_capacity)
            reserve = _count(min(10, capacity), 0)(raw_reserve)
            args.limits.append({"capacity": capacity, "reserve": reserve})
        return args
    args.sites = [(_path(path), _pin(pin)) for path, pin in args.sites]
    if len({pin for _, pin in args.sites}) != len(args.sites):
        raise ValueError
    if args.command == "register":
        if args.confidence_bps is None:
            args.confidence_bps = 9500
        if 10_000 - args.confidence_bps < len(args.sites):
            raise ValueError
    return args


def _run(args: argparse.Namespace) -> dict:
    from . import audit_family

    if args.command == "register":
        return audit_family.register(args.sites, args.out, confidence_bps=args.confidence_bps)
    if args.command == "assess":
        return audit_family.assess(
            args.family, args.limits, expected_family_sha256=args.expected_family_sha256,
            max_total=args.max_total,
        )
    operation = audit_family.report if args.command == "report" else audit_family.verify
    return operation(
        args.family, args.sites, args.out, expected_family_sha256=args.expected_family_sha256
    )


def main(argv=None) -> int:
    try:
        args = _arguments(argv)
    except ValueError:
        print("! Invalid audit-family arguments; see --help.", file=sys.stderr)
        return 2
    try:
        receipt = _run(args)
        status = 1 if args.command == "assess" and not receipt["ready"] else 0
        print(json.dumps(receipt, sort_keys=True, allow_nan=False))
        return status
    except (EOFError, KeyboardInterrupt):
        print("! Audit interrupted.", file=sys.stderr)
    except Exception:
        # Filesystem and validation errors can include private paths and evidence.
        print("! Family audit failed; check inputs, pins and permissions.", file=sys.stderr)
    return 2
