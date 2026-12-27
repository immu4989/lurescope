"""Show why identical review totals can meet or miss a 75% deadline target.

Two synthetic histories link the same closures to different arrivals. All
four cases are due by the cutoff. This offline example describes those cases
only; it is not a forecast, compliance finding or automated case decision.
"""

from __future__ import annotations

import sys
from pathlib import Path

from lurescope import review_cohort
from lurescope.audit_io import _digest, _encode, _publish
from lurescope.unrouted_cli import _Once, _path, _PrivateParser

# Random tokens frozen for reproducible synthetic fixtures only.
_ARRIVALS = (
    ("764429092829e5c6318b67320d3a3b2d", 0),
    ("93767896062e5f6b5dd2f9cdf7786e4b", 0),
    ("6830cc14394d30892ecc3871facf3792", 1),
    ("b0c5475c32cd039998454c8230d8d2a8", 1),
)


def _cohort(closures: tuple[int | None, ...]) -> dict:
    return {
        "schema": "lurescope-review-cohort-v1",
        "within": 1,
        "target_bps": 7500,
        "periods": 3,
        "cases": [
            {"id": token, "arrived": arrived, "closed": closed}
            for (token, arrived), closed in zip(_ARRIVALS, closures, strict=True)
        ],
    }


def run(output: Path) -> dict:
    output = Path(output)
    if any(parent.is_symlink() for parent in output.parents):
        raise ValueError("expected a trusted output directory")
    output.mkdir(mode=0o700)

    # The two period-2 closures are on time for period-1 arrivals only.
    met = _cohort((1, None, 2, 2))
    missed = _cohort((2, 2, 1, None))
    counts, met_summary = review_cohort.analyze_cohort(met)
    other_counts, missed_summary = review_cohort.analyze_cohort(missed)
    if (counts != other_counts or met_summary["target_status"] != "met"
            or missed_summary["target_status"] != "missed"):
        raise ValueError("unexpected synthetic review outcomes")

    payload = _encode(counts)
    result = {"counts_sha256": _digest(payload), "met": met_summary, "missed": missed_summary}
    _publish(output / "met-cohort.json", _encode(met))
    _publish(output / "missed-cohort.json", _encode(missed))
    _publish(output / "counts.json", payload)
    _publish(output / "summary.json", _encode(result))
    return result


def main(argv=None) -> int:
    parser = _PrivateParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--out", action=_Once, type=_path, required=True, metavar="NEW_DIRECTORY")
    try:
        args = parser.parse_args(argv)
        result = run(args.out)
        sys.stdout.write(_encode(result).decode("utf-8"))
    except (Exception, KeyboardInterrupt):
        parser.exit(2, "synthetic review delay failed; use --out with a new directory\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
