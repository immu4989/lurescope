"""Compare planned and observed reductions in missed-fraud uncertainty after payment review."""

import os
import sys
from pathlib import Path

from .audit_io import _digest, _encode, _pin, _publish
from .json_limits import strict_json_loads
from .local_io import artifact_path, read_regular_file
from .payment_io import check_directory, check_private_file
from .unrouted_cli import _Once, _PrivateParser

_MAX_REGISTER = 2 * 1024 * 1024
_MAX_REVIEW_LIST = 512 * 1024
_MAX_CHANGES = 64 * 1024
_MAX_REPORT = 16 * 1024


def _read(sources: tuple[Path, Path, Path], output: Path | None) -> tuple[bytes, bytes, bytes]:
    # Unchanged registers can have identical bytes, but must be distinct files.
    identities = set()
    for source in sources:
        check_private_file(source)
        info = source.lstat()
        identities.add((info.st_dev, info.st_ino))
    if len(identities) != len(sources):
        raise ValueError("expected distinct payment inputs")
    if output is not None:
        check_directory(output)
        if os.path.lexists(output):
            raise ValueError("expected a new output")
    before, worklist, after = sources
    return (
        read_regular_file(before, maximum=_MAX_REGISTER, private=True),
        read_regular_file(worklist, maximum=_MAX_REVIEW_LIST, private=True),
        read_regular_file(after, maximum=_MAX_REGISTER, private=True),
    )


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = _PrivateParser(
        prog="lurescope payment-followup", description=__doc__, allow_abbrev=False,
        add_help=argv in (["--help"], ["-h"]),
        epilog="Use distinct private files (0600) in trusted 0700 directories.",
    )
    parser.add_argument("before", metavar="BEFORE.json", help="original register (up to 2 MiB)")
    parser.add_argument("worklist", metavar="LIST.json",
                        help="review list from payment-exposure (up to 512 KiB)")
    parser.add_argument("after", metavar="AFTER.json", help="updated register (up to 2 MiB)")
    for name in ("before", "list", "after"):
        parser.add_argument(
            f"--{name}-sha256", required=True, action=_Once, metavar="HEX",
            help=f"approved lowercase SHA-256 of the exact {name.upper()}.json bytes",
        )
    parser.add_argument("--changes-out", action=_Once, metavar="NEW.json",
                        help="save private aggregate changes to a new file (up to 64 KiB)")
    try:
        args = parser.parse_args(argv)
        pins = (args.before_sha256, args.list_sha256, args.after_sha256)
        for pin in pins:
            _pin(pin)
        sources = (
            artifact_path(args.before, ".json"),
            artifact_path(args.worklist, ".json"),
            artifact_path(args.after, ".json"),
        )
        output = artifact_path(args.changes_out, ".json") if args.changes_out is not None else None
        raw = _read(sources, output)
        if tuple(map(_digest, raw)) != pins:
            raise ValueError("unapproved payment inputs")

        from .payment_followup import payment_followup

        before, worklist, after = map(strict_json_loads, raw)
        changes, report = payment_followup(before, worklist, after, args.before_sha256)
        payload = _encode(changes)
        receipt = _encode({**report, "changes_sha256": _digest(payload)})
        if len(payload) > _MAX_CHANGES or len(receipt) > _MAX_REPORT:
            raise ValueError("oversized aggregate output")
        if _read(sources, output) != raw:
            raise ValueError("payment inputs changed")
        if output is not None:
            _publish(output, payload, maximum=_MAX_CHANGES)
            check_private_file(output)
        sys.stdout.write(receipt.decode("utf-8"))
        return 0
    except (Exception, KeyboardInterrupt):
        print("! Payment follow-up failed. Check arguments, digests, files and permissions. "
              "A requested output file may remain.", file=sys.stderr)
        return 2
