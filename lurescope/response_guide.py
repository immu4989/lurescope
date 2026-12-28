"""Copy bundled guides and worksheets for offline use."""

import argparse
import json
import sys
from pathlib import Path

from .audit_io import _digest, _publish
from .local_io import read_regular_file

_STATIC = Path(__file__).parent / "static"
_GUIDE = _STATIC / "response.html"
_WORKSHEET = _STATIC / "referrals.html"
_REVIEW = _STATIC / "review.html"


class _PrivateParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse diagnostics can include private paths or unexpected input.
        raise ValueError("invalid copy arguments")


def main(argv=None) -> int:
    return _copy_html(
        argv, command="response-guide", source=_GUIDE, label="guide", languages=("en", "es"),
        description="Copy the bundled English and Spanish scam response guide for offline use.",
    )


def referral_worksheet_main(argv=None) -> int:
    return _copy_html(
        argv, command="referral-worksheet", source=_WORKSHEET, label="worksheet", languages=("en",),
        description="Copy the bundled U.S. referral range worksheet for offline use.",
    )


def review_worksheet_main(argv=None) -> int:
    return _copy_html(
        argv, command="review-worksheet", source=_REVIEW, label="worksheet", languages=("en",),
        description="Copy the bundled review staffing worksheet for offline use.",
    )


def _copy_html(
    argv, *, command: str, source: Path, label: str, languages: tuple[str, ...], description: str,
) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = _PrivateParser(
        prog=f"lurescope {command}", description=description, allow_abbrev=False,
        add_help=argv in (["--help"], ["-h"]),
    )
    parser.add_argument("--out", required=True, action="append", metavar="NEW.html",
                        help="new private file in a trusted local directory")
    try:
        (name,) = parser.parse_args(argv).out
        output = Path(name)
        if (
            not name.isprintable() or ":" in name or name.startswith(("//", "\\\\"))
            or ".." in output.parts or output.suffix != ".html" or not name.endswith(".html")
            or any(parent.is_symlink() for parent in output.parents)
        ):
            raise ValueError("expected a local .html file")
        raw = read_regular_file(source, maximum=128 * 1024, label=f"bundled {label}")
        _publish(output, raw)
    except (OSError, ValueError):
        print(f"! Cannot copy {label}. Check --out NEW.html and permissions.", file=sys.stderr)
        return 2
    print(json.dumps({
        "schema": f"lurescope-{command}-v1",
        "sha256": _digest(raw),
        "bytes": len(raw),
        "languages": languages,
    }, separators=(",", ":")))
    return 0
