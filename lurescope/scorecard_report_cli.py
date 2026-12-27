"""Render a local scorecard as a private, offline HTML report."""

import argparse
import json
import sys
from pathlib import Path

from .audit_io import _digest, _pin, _publish
from .json_limits import strict_json_loads
from .local_io import artifact_path, read_regular_file

_MAX_BYTES = 4 * 1024 * 1024


class _PrivateParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse diagnostics can include private paths or unexpected input.
        raise ValueError("invalid scorecard-report arguments")


def _check_parents(source: Path, output: Path) -> None:
    if any(parent.is_symlink() for path in (source, output) for parent in path.parents):
        raise ValueError("unexpected symlink in local path")


def main(argv=None) -> int:
    parser = _PrivateParser(
        prog="lurescope scorecard-report", description=__doc__, allow_abbrev=False
    )
    parser.add_argument("card", metavar="CARD.json", help="local scorecard (up to 4 MiB)")
    parser.add_argument("--out", required=True, action="append", metavar="NEW.html",
                        help="new private file in a trusted local directory")
    parser.add_argument("--expected-sha256", action="append", default=[], metavar="HEX",
                        help="independently retained lowercase SHA-256 of CARD.json")
    parser.add_argument("--show-names", action="count", default=0,
                        help="include names in the HTML report (hidden by default)")
    try:
        args = parser.parse_args(argv)
        if len(args.out) != 1 or len(args.expected_sha256) > 1 or args.show_names > 1:
            raise ValueError("duplicate option")
        show_names = bool(args.show_names)
        output = artifact_path(args.out[0], ".html")
        source = artifact_path(args.card, ".json")
        _check_parents(source, output)
        raw = read_regular_file(source, maximum=_MAX_BYTES)
        source_sha256 = _digest(raw)
        if args.expected_sha256:
            expected = args.expected_sha256[0]
            _pin(expected)
            if source_sha256 != expected:
                raise ValueError("scorecard digest mismatch")

        from .scorecard_report import render_card

        html = render_card(strict_json_loads(raw), show_names=show_names)
        _check_parents(source, output)
        if not html or read_regular_file(source, maximum=_MAX_BYTES) != raw:
            raise ValueError("empty report or changed scorecard")
    except Exception:
        # Even unexpected renderer and filesystem errors may contain identifiers.
        print("! Cannot create scorecard report. Check input, digest and permissions.",
              file=sys.stderr)
        return 2
    try:
        _publish(output, html, maximum=_MAX_BYTES)
    except (OSError, ValueError):
        # Publication is no-overwrite, but post-link verification can still fail.
        # Never delete an unknown file or assume an unsuccessful write left no trace.
        print("! Cannot confirm publication. A private file may remain at the output path.",
              file=sys.stderr)
        return 2
    print(json.dumps({
        "schema": "lurescope-scorecard-report-v1",
        "source_sha256": source_sha256,
        "html_sha256": _digest(html),
        "bytes": len(html),
        "show_names": show_names,
    }, separators=(",", ":")))
    return 0
