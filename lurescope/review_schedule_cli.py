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
    return _run(argv, "verify-review-plan")


def outage_main(argv=None) -> int:
    return _run(argv, "review-outage")


def burst_main(argv=None) -> int:
    return _run(argv, "review-burst")


def reserve_main(argv=None) -> int:
    return _run(argv, "verify-review-reserve")


def _run(argv, command: str) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    outage = command == "review-outage"
    burst = command == "review-burst"
    reserve = command == "verify-review-reserve"
    names = ("scenario", "plan", "extra") if burst else ("scenario", "plan")
    description = __doc__
    if reserve:
        description = "Verify a minimum advance reservation or proof of insufficient capacity."
    if outage or burst:
        event = "extra arrivals" if burst else "one full review outage"
        description = (
            f"Replay {event} against a verified plan. Exit 0 includes missed deadlines."
        )
    # Only standalone help may exit before all arguments have been checked.
    parser = _PrivateParser(
        prog=f"lurescope {command}", description=description, allow_abbrev=False,
        add_help=argv in (["--help"], ["-h"]),
    )
    for name in names:
        parser.add_argument(name, metavar=f"{name.upper()}.json",
                            help=f"private {name} (0600, up to 256 KiB)")
        parser.add_argument(
            f"--expected-{name}-sha256", required=True, action=_Once, metavar="HEX",
            help=f"independently retained lowercase SHA-256 of the exact {name} file",
        )
    if reserve:
        parser.add_argument("--extra", required=True, type=_count(10_000_000_000_000, 0),
                            action=_Once, metavar="K",
                            help="independently expected total extra arrivals (0–10^13)")
    if outage:
        parser.add_argument("--start", required=True, type=_count(3659, 0), action=_Once,
                            metavar="N", help="first period of the outage (zero-based)")
        parser.add_argument("--length", required=True, type=_count(3660), action=_Once,
                            metavar="N", help="positive number of whole periods lost")
    try:
        args = parser.parse_args(argv)
        if outage and args.start + args.length > 3660:
            raise ValueError("outage exceeds maximum horizon")
        pins = {name: getattr(args, f"expected_{name}_sha256") for name in names}
        for pin in pins.values():
            _pin(pin)
        paths = {name: artifact_path(getattr(args, name), ".json") for name in names}
        raw = {name: _read_private(path) for name, path in paths.items()}
        if any(_digest(raw[name]) != pins[name] for name in names):
            raise ValueError("input digest mismatch")

        data = strict_json_loads(raw["scenario"])
        plan = strict_json_loads(raw["plan"])
        if (not isinstance(plan, dict)
                or plan.pop("scenario_sha256", None) != args.expected_scenario_sha256):
            raise ValueError("plan does not bind this scenario")

        if reserve:
            from .review_reserve import verify_reserve

            if plan.get("extra") != args.extra:
                raise ValueError("unexpected extra arrivals")
            result = verify_reserve(data, plan)
        elif burst:
            from .review_burst import review_burst

            result = review_burst(data, plan, strict_json_loads(raw["extra"]))
        elif outage:
            from .review_outage import review_outage

            result = review_outage(data, plan, start=args.start, length=args.length)
        else:
            from .review_schedule import verify_plan

            result = verify_plan(data, plan)
        receipt = _encode(result)
        if any(_read_private(paths[name]) != raw[name] for name in names):
            raise ValueError("input changed during verification")
        sys.stdout.write(receipt.decode("utf-8"))
        return 0
    except (Exception, KeyboardInterrupt):
        # Parser, filesystem and verification errors can contain private evidence.
        action = {
            "review-burst": "Review burst replay", "review-outage": "Review outage replay",
            "verify-review-plan": "Review plan verification",
            "verify-review-reserve": "Review reservation verification",
        }[command]
        print(f"! {action} failed. Check arguments, files, digests and permissions.",
              file=sys.stderr)
        return 2
