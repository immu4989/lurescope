"""Reconcile five synthetic payments and compare referral policies offline.

Use a new directory under a trusted private (0700) parent. The local pins
illustrate replay, not independent approval. Amounts are face values only.
"""

from __future__ import annotations

import sys
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from lurescope import cli
from lurescope.audit_io import _digest, _encode, _publish
from lurescope.json_limits import strict_json_loads
from lurescope.local_io import artifact_path, read_regular_file
from lurescope.payment_io import check_directory
from lurescope.unrouted_cli import _Once, _path, _PrivateParser

# The three documented payments, then one missing pair of observations and
# one explicitly uncertain row. Omitted observations have no side-file entry.
_PAYMENTS = (
    {"id": "1" * 32, "usd_cents": 1_000, "baseline": "not_referred",
     "candidate": "referred", "label": "fraud"},
    {"id": "2" * 32, "usd_cents": 2_000, "baseline": "not_referred",
     "candidate": "referred", "label": "fraud"},
    {"id": "3" * 32, "usd_cents": 50_000, "baseline": "referred",
     "candidate": "not_referred", "label": "fraud"},
    {"id": "4" * 32, "usd_cents": 200, "baseline": "not_referred"},
    {"id": "5" * 32, "usd_cents": 400, "baseline": "unknown",
     "candidate": "unknown", "label": "unresolved"},
)


def _write_delivery(directory: Path) -> str:
    frame = _encode({
        "schema": "lurescope-payment-frame-v1",
        "payments": [{"id": row["id"], "usd_cents": row["usd_cents"]} for row in _PAYMENTS],
    })
    frame_pin = _digest(frame)
    files = {"frame": frame}
    for policy in ("baseline", "candidate"):
        files[policy] = _encode({
            "schema": "lurescope-payment-decisions-v1",
            "frame_sha256": frame_pin,
            "policy": policy,
            "decisions": [
                {"id": row["id"], "decision": row[policy]} for row in _PAYMENTS if policy in row
            ],
        })
    files["labels"] = _encode({
        "schema": "lurescope-payment-labels-v1",
        "frame_sha256": frame_pin,
        "labels": [{"id": row["id"], "label": row["label"]} for row in _PAYMENTS if "label" in row],
    })
    manifest = _encode({
        "schema": "lurescope-payment-delivery-v1",
        "payments": len(_PAYMENTS),
        "usd_cents": sum(row["usd_cents"] for row in _PAYMENTS),
        **{f"{name}_sha256": _digest(raw) for name, raw in files.items()},
    })
    for name, raw in files.items():
        _publish(directory / f"{name}.json", raw)
    _publish(directory / "manifest.json", manifest)
    return _digest(manifest)


def _command(*args: str) -> dict:
    # Withhold all commands' output until the whole replay succeeds.
    with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()):
        try:
            status = cli.main(list(args))
        except SystemExit as exc:
            raise ValueError("payment command exited") from exc
    if status != 0:
        raise ValueError("payment command failed")
    return strict_json_loads(stdout.getvalue())


def _followup(output: Path, pin: str, cells_pin: str) -> dict:
    """Resolve just the label on the single highest-value information gap."""
    source, plan = output / "register.json", output / "review.json"
    after = output / "after.json"
    review = _command(
        "payment-exposure", str(source), "--expected-sha256", pin,
        "--review-budget", "1", "--review-list-out", str(plan),
    )
    raw = read_regular_file(source, maximum=2 * 1024 * 1024, private=True)
    if _digest(raw) != pin:
        raise ValueError("demo register changed")
    updated = strict_json_loads(raw)
    for row in updated["payments"]:
        if row["id"] == _PAYMENTS[-1]["id"]:
            row["label"] = "benign"
    payload = _encode(updated)
    _publish(after, payload)
    comparison = _command(
        "payment-exposure", str(after), "--expected-sha256", _digest(payload),
        "--cells-out", str(output / "after-cells.json"),
    )
    result = _command(
        "payment-followup", str(source), str(plan), str(after), "--before-sha256", pin,
        "--list-sha256", review["review_list_sha256"], "--after-sha256", _digest(payload),
        "--changes-out", str(output / "changes.json"),
    )
    if (result["before_cells_sha256"] != cells_pin
            or result["after_cells_sha256"] != comparison["cells_sha256"]
            or result["before"] != review["change"]["missed_fraud"]
            or result["after"] != comparison["change"]["missed_fraud"]):
        raise ValueError("demo follow-up differs from the independent comparisons")
    return {"review_list_sha256": review["review_list_sha256"],
            "after_register_sha256": _digest(payload), "followup": result}


def run(output: Path, *, followup: bool = False) -> dict:
    output = Path(output).absolute()
    # Check local path syntax, including '..', before creating anything.
    register = artifact_path(str(output / "register.json"), ".json")
    delivery = output / "delivery"
    check_directory(output)
    output.mkdir(mode=0o700)
    check_directory(delivery)
    delivery.mkdir(mode=0o700)
    check_directory(delivery / "manifest.json")
    manifest_pin = _write_delivery(delivery)

    receipt = _command(
        "reconcile-payments", str(delivery), "--expected-sha256", manifest_pin,
        "--register-out", str(register),
    )
    report = _command(
        "payment-exposure", str(register), "--expected-sha256", receipt["register_sha256"],
        "--cells-out", str(output / "cells.json"),
    )
    result = {
        "manifest_sha256": manifest_pin,
        "register_sha256": receipt["register_sha256"],
        "cells_sha256": report["cells_sha256"],
        "incomplete": receipt["incomplete"],
        "change": report["change"],
    }
    if followup:
        result.update(_followup(output, receipt["register_sha256"], report["cells_sha256"]))
    return result


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = _PrivateParser(
        description=__doc__, allow_abbrev=False, add_help=argv in (["--help"], ["-h"]),
    )
    parser.add_argument("--out", action=_Once, type=_path, required=True, metavar="NEW_DIR")
    parser.add_argument("--followup", action="count", default=0,
                        help="also run a one-slot review and replay the partial update")
    try:
        args = parser.parse_args(argv)
        if args.followup > 1:
            raise ValueError("repeated follow-up")
        result = run(args.out, followup=bool(args.followup))
        sys.stdout.write(_encode(result).decode("utf-8"))
    except (Exception, KeyboardInterrupt):
        parser.exit(2, "synthetic payment demo failed; use --out with a new private directory\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
