"""Record one preassigned attempt at the offline synthetic operational pilot."""

import os
import re
import sys
from pathlib import Path

from .audit_io import _digest, _encode, _pin, _publish
from .local_io import artifact_path, read_regular_file
from .payment_io import check_directory, check_private_file
from .unrouted_cli import _Once, _PrivateParser

_LIMIT = 4096
_RECEIPT = "operational-pilot-receipt.json"
_OUTCOMES = ("setup_failed", "run_failed", "verification_failed", "stopped")


def _number(text: str, maximum: int) -> int:
    if len(text) > len(str(maximum)) or not re.fullmatch(r"[1-9][0-9]*", text):
        raise ValueError("expected a canonical positive integer")
    number = int(text)
    if number > maximum:
        raise ValueError("number out of range")
    return number


def _bundle_path(name: str) -> Path:
    if (not name or not name.isprintable() or ":" in name
            or name.startswith(("//", "\\\\")) or ".." in Path(name).parts):
        raise ValueError("expected a local pilot directory")
    return Path(name).absolute()


def _looks_like_pilot(directory: Path) -> bool:
    # A damaged pilot may lack its receipt. Require corroborating names so a
    # standalone plan or inbox manifest doesn't block an unrelated directory.
    markers = ("pilot-plan.json", "pilot-gate.json", "pilot-gate.md", "manifest.jsonl")
    return os.path.lexists(directory / _RECEIPT) or sum(
        os.path.lexists(directory / name) for name in markers
    ) >= 2


def _read(plan: Path, plan_pin: str, bundle: Path | None, receipt_pin: str | None,
          output: Path, *, manifest_pin: str | None = None) -> tuple[bytes, bytes | None]:
    check_private_file(plan)
    check_directory(output)
    # Even a self-reported failure must not add a file to an existing pilot.
    if os.path.lexists(output) or _looks_like_pilot(output.parent):
        raise ValueError("expected a new output outside the pilot")
    raw = read_regular_file(plan, maximum=_LIMIT, private=True)
    if _digest(raw) != plan_pin:
        raise ValueError("unapproved plan")
    if bundle is None:
        return raw, None

    receipt = bundle / _RECEIPT
    check_private_file(receipt)
    if plan.samefile(receipt) or any(parent.samefile(bundle) for parent in output.parents):
        raise ValueError("expected distinct inputs and output outside the pilot")

    from .operational_pilot import MAX_ARTIFACT_BYTES

    receipt_raw = read_regular_file(receipt, maximum=MAX_ARTIFACT_BYTES, private=True)
    if _digest(receipt_raw) != receipt_pin:
        raise ValueError("unapproved receipt")
    # Once verified, recheck the exact manifest the attempt will identify.
    if manifest_pin is not None:
        manifest = bundle / "manifest.jsonl"
        check_private_file(manifest)
        payload = read_regular_file(manifest, maximum=MAX_ARTIFACT_BYTES, private=True)
        if _digest(payload) != manifest_pin:
            raise ValueError("pilot manifest changed")
    return raw, receipt_raw


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = _PrivateParser(
        prog="lurescope pilot-attempt", description=__doc__, allow_abbrev=False,
        add_help=argv in (["--help"], ["-h"]),
        epilog="Use private files (0600) in trusted 0700 directories. Only a complete "
               "locally verified bundle can produce a verified outcome.",
    )
    parser.add_argument("plan", metavar="PLAN.json", help="replication plan (up to 4096 bytes)")
    parser.add_argument("--expected-sha256", required=True, action=_Once, metavar="HEX",
                        help="approved lowercase SHA-256 of the exact plan bytes")
    parser.add_argument("--slot", required=True, action=_Once, metavar="N",
                        help="preassigned one-based slot in the plan (1 to 200)")
    parser.add_argument("--elapsed-seconds", action=_Once, metavar="N",
                        help="elapsed whole seconds (1 to 604800); omit if unknown")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--bundle", action=_Once, metavar="DIR",
                        help="private operational pilot bundle; requires --receipt-sha256")
    source.add_argument("--outcome", action=_Once, choices=_OUTCOMES,
                        help="report a failed or stopped attempt without a bundle")
    parser.add_argument("--receipt-sha256", action=_Once, metavar="HEX",
                        help=f"pin for {_RECEIPT} (lowercase SHA-256; only with --bundle)")
    parser.add_argument("--out", required=True, action=_Once, metavar="NEW.json",
                        help="new private attempt file outside the bundle")
    try:
        args = parser.parse_args(argv)
        if (args.bundle is None) != (args.receipt_sha256 is None):
            raise ValueError("bundle and receipt pin must be supplied together")
        _pin(args.expected_sha256)
        if args.receipt_sha256 is not None:
            _pin(args.receipt_sha256)
        slot = _number(args.slot, 200)
        elapsed = None
        if args.elapsed_seconds is not None:
            elapsed = _number(args.elapsed_seconds, 604800)
        plan = artifact_path(args.plan, ".json").absolute()
        output = artifact_path(args.out, ".json").absolute()
        bundle = _bundle_path(args.bundle) if args.bundle is not None else None
        sources = (plan, args.expected_sha256, bundle, args.receipt_sha256, output)
        inputs = _read(*sources)

        from .pilot_attempt import make_attempt

        attempt = make_attempt(
            inputs[0], args.expected_sha256, slot, elapsed_seconds=elapsed,
            bundle=bundle, receipt_sha256=args.receipt_sha256, outcome=args.outcome,
        )
        payload = _encode(attempt)
        if len(payload) > _LIMIT:
            raise ValueError("oversized attempt")
        summary = _encode({"attempt_sha256": _digest(payload), "outcome": attempt["outcome"]})
        if _read(*sources, manifest_pin=attempt["manifest_sha256"]) != inputs:
            raise ValueError("pilot inputs changed")
        _publish(output, payload, maximum=_LIMIT)
        check_private_file(output)
        sys.stdout.write(summary.decode("utf-8"))
        return 0
    except (Exception, KeyboardInterrupt):
        print("! Pilot attempt failed. Check arguments, digests, files and permissions. "
              "A requested output file may remain.", file=sys.stderr)
        return 2
