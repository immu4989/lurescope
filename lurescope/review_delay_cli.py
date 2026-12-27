"""Measure observed review deadlines offline from an approved private case register."""

import os
import sys
from pathlib import Path

from .audit_io import _digest, _encode, _pin, _publish
from .json_limits import strict_json_loads
from .local_io import artifact_path, read_regular_file
from .unrouted_cli import _Once, _PrivateParser


def _read_cohort(source: Path, output: Path | None) -> bytes:
    # Require trusted local directories. Check every ancestor on both passes,
    # including those above the immediate parent checked by the I/O helpers.
    for path in (source, output):
        if path is not None and any(parent.is_symlink() for parent in reversed(path.parents)):
            raise ValueError("symlink in local path")
    if source.lstat().st_nlink != 1 or (output is not None and os.path.lexists(output)):
        raise ValueError("expected a single-link source and a new output")
    return read_regular_file(source, maximum=2 * 1024 * 1024, private=True)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # argparse's help action exits before validating other or repeated flags.
    parser = _PrivateParser(
        prog="lurescope review-delay", description=__doc__, allow_abbrev=False,
        add_help=argv in (["--help"], ["-h"]),
    )
    parser.add_argument("cohort", metavar="COHORT.json", help="private register (up to 2 MiB)")
    parser.add_argument("--expected-sha256", required=True, action=_Once, metavar="HEX",
                        help="independently approved lowercase SHA-256 of the exact register")
    parser.add_argument("--counts-out", action=_Once, metavar="NEW.json",
                        help="save private period counts in a trusted local directory")
    try:
        args = parser.parse_args(argv)
        _pin(args.expected_sha256)
        source = artifact_path(args.cohort, ".json")
        output = artifact_path(args.counts_out, ".json") if args.counts_out is not None else None
        raw = _read_cohort(source, output)
        if _digest(raw) != args.expected_sha256:
            raise ValueError("unapproved cohort")

        from .review_cohort import analyze_cohort

        counts, summary = analyze_cohort(strict_json_loads(raw))
        payload = _encode(counts)
        receipt = _encode({**summary, "counts_sha256": _digest(payload)})
        if _read_cohort(source, output) != raw:
            raise ValueError("cohort changed")
        if output is not None:
            _publish(output, payload, maximum=256 * 1024)
        sys.stdout.write(receipt.decode("utf-8"))
        return 0
    except (Exception, KeyboardInterrupt):
        # Neither parser nor filesystem errors are safe to display. Post-link
        # verification can fail; never remove a file at the requested path.
        print("! Review delay failed. Check arguments, digest, files and permissions. "
              "A requested counts file may remain.", file=sys.stderr)
        return 2
