"""Verify an offline review schedule or proof of infeasibility in trusted local directories."""

import stat
import sys
from pathlib import Path

from .audit_io import _digest, _encode, _pin
from .json_limits import strict_json_loads
from .local_io import artifact_path, read_regular_file
from .unrouted_cli import _count, _Once, _PrivateParser


def _read_private(path: Path) -> bytes:
    # Check from the root down on both passes, without resolving away symlinks.
    if any(not stat.S_ISDIR(parent.lstat().st_mode) for parent in reversed(path.parents)):
        raise ValueError("expected local directories")
    info = path.lstat()
    if info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError("expected a private, single-link file")
    return read_regular_file(path, maximum=256 * 1024, private=True)


def main(argv=None) -> int:
    return _run(argv, outage=False)


def outage_main(argv=None) -> int:
    return _run(argv, outage=True)


def _run(argv, *, outage: bool) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    command = "review-outage" if outage else "verify-review-plan"
    description = (
        "Replay one full review outage against a verified plan. Exit 0 includes missed deadlines."
        if outage else __doc__
    )
    # Only standalone help may exit before all arguments have been checked.
    parser = _PrivateParser(
        prog=f"lurescope {command}", description=description, allow_abbrev=False,
        add_help=argv in (["--help"], ["-h"]),
    )
    for name in ("scenario", "plan"):
        parser.add_argument(name, metavar=f"{name.upper()}.json",
                            help=f"private {name} (0600, up to 256 KiB)")
        parser.add_argument(
            f"--expected-{name}-sha256", required=True, action=_Once, metavar="HEX",
            help=f"independently retained lowercase SHA-256 of the exact {name} file",
        )
    if outage:
        parser.add_argument("--start", required=True, type=_count(3659, 0), action=_Once,
                            metavar="N", help="first period of the outage (zero-based)")
        parser.add_argument("--length", required=True, type=_count(3660), action=_Once,
                            metavar="N", help="positive number of whole periods lost")
    try:
        args = parser.parse_args(argv)
        if outage and args.start + args.length > 3660:
            raise ValueError("outage exceeds maximum horizon")
        _pin(args.expected_scenario_sha256)
        _pin(args.expected_plan_sha256)
        scenario_path = artifact_path(args.scenario, ".json")
        plan_path = artifact_path(args.plan, ".json")
        scenario_raw = _read_private(scenario_path)
        plan_raw = _read_private(plan_path)
        if (_digest(scenario_raw) != args.expected_scenario_sha256
                or _digest(plan_raw) != args.expected_plan_sha256):
            raise ValueError("input digest mismatch")

        data = strict_json_loads(scenario_raw)
        plan = strict_json_loads(plan_raw)
        if (not isinstance(plan, dict)
                or plan.pop("scenario_sha256", None) != args.expected_scenario_sha256):
            raise ValueError("plan does not bind this scenario")

        if outage:
            from .review_outage import review_outage

            result = review_outage(data, plan, start=args.start, length=args.length)
        else:
            from .review_schedule import verify_plan

            result = verify_plan(data, plan)
        receipt = _encode(result)
        if _read_private(scenario_path) != scenario_raw or _read_private(plan_path) != plan_raw:
            raise ValueError("input changed during verification")
        sys.stdout.write(receipt.decode("utf-8"))
        return 0
    except (Exception, KeyboardInterrupt):
        # Parser, filesystem and verification errors can contain private evidence.
        action = "Review outage replay" if outage else "Review plan verification"
        print(f"! {action} failed. Check arguments, files, digests and permissions.",
              file=sys.stderr)
        return 2
