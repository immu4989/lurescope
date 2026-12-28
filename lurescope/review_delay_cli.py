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
    return _run(argv, rollover=False)


def rollover_main(argv=None) -> int:
    return _run(argv, rollover=True)


def _run(argv, *, rollover: bool) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    command = "review-rollover" if rollover else "review-delay"
    description = "Reconcile adjacent private review registers without resetting deadlines."
    names = ("left", "right") if rollover else ("cohort",)
    # argparse's help action exits before validating other or repeated flags.
    parser = _PrivateParser(
        prog=f"lurescope {command}", description=description if rollover else __doc__,
        allow_abbrev=False,
        add_help=argv in (["--help"], ["-h"]),
    )
    for name in names:
        parser.add_argument(name, metavar=f"{name.upper()}.json", help=(
            "private lurescope-review-cohort-v1 or lurescope-review-window-v1 "
            "register including all opening cases (up to 2 MiB)"
        ))
        flag = f"--expected-{name}-sha256" if rollover else "--expected-sha256"
        parser.add_argument(flag, dest=f"{name}_pin", required=True, action=_Once, metavar="HEX",
                            help="independently approved lowercase SHA-256 of the exact register")
    parser.add_argument("--counts-out", action=_Once, metavar="NEW.json",
                        help="save private period counts in a trusted local directory")
    try:
        args = parser.parse_args(argv)
        pins = [getattr(args, f"{name}_pin") for name in names]
        for pin in pins:
            _pin(pin)
        sources = [artifact_path(getattr(args, name), ".json") for name in names]
        output = artifact_path(args.counts_out, ".json") if args.counts_out is not None else None
        raw = [_read_cohort(source, output) for source in sources]
        if [_digest(item) for item in raw] != pins:
            raise ValueError("unapproved cohort")

        if rollover:
            from .review_rollover import reconcile_windows

            counts, summary = reconcile_windows(*(strict_json_loads(item) for item in raw))
        else:
            from .review_cohort import analyze_cohort

            counts, summary = analyze_cohort(strict_json_loads(raw[0]))
        payload = _encode(counts)
        receipt = _encode({**summary, "counts_sha256": _digest(payload)})
        if [_read_cohort(source, output) for source in sources] != raw:
            raise ValueError("cohort changed")
        if output is not None:
            _publish(output, payload, maximum=256 * 1024)
        sys.stdout.write(receipt.decode("utf-8"))
        return 0
    except (Exception, KeyboardInterrupt):
        # Neither parser nor filesystem errors are safe to display. Post-link
        # verification can fail; never remove a file at the requested path.
        task = "Review rollover" if rollover else "Review delay"
        print(f"! {task} failed. Check arguments, digest, files and permissions. "
              "A requested counts file may remain.", file=sys.stderr)
        return 2
