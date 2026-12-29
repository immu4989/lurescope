"""Compare offline referral policies by payment count and face value, not losses or savings."""

import os
import re
import sys
from pathlib import Path

from .audit_io import _digest, _encode, _pin, _publish
from .json_limits import strict_json_loads
from .local_io import artifact_path, read_regular_file
from .payment_io import check_directory, check_private_file
from .unrouted_cli import _Once, _PrivateParser

_MAX_OUTPUT = 16 * 1024
_MAX_REVIEW_LIST = 512 * 1024


def _missed_change(text: str) -> int:
    if not re.fullmatch(r"0|-?(?:[1-9][0-9]{0,3}|10000)", text):
        raise ValueError("expected a signed change from -10000 through 10000")
    return int(text)


def _review_budget(text: str) -> int:
    if not re.fullmatch(r"0|[1-9][0-9]{0,3}|10000", text):
        raise ValueError("expected a review budget from 0 through 10000")
    return int(text)


def _read_register(source: Path, output: Path | None) -> bytes:
    check_private_file(source)
    if output is not None:
        check_directory(output)
        if os.path.lexists(output):
            raise ValueError("expected a new output")
    return read_regular_file(source, maximum=2 * 1024 * 1024, private=True)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Help must not bypass validation of other arguments or repeated flags.
    parser = _PrivateParser(
        prog="lurescope payment-exposure", description=__doc__, allow_abbrev=False,
        add_help=argv in (["--help"], ["-h"]),
    )
    parser.add_argument("register", metavar="REGISTER.json", help=(
        "private lurescope-payment-register-v1 (0600, up to 2 MiB in a trusted 0700 directory)"
    ))
    parser.add_argument("--expected-sha256", required=True, action=_Once, metavar="HEX",
                        help="independently approved lowercase SHA-256 of the exact register")
    outputs = parser.add_mutually_exclusive_group()
    outputs.add_argument("--cells-out", action=_Once, metavar="NEW.json",
                         help="save private aggregate cells in a trusted 0700 directory")
    outputs.add_argument("--review-list-out", action=_Once, metavar="NEW.json",
                         help="save private payment IDs prioritized by face-value uncertainty "
                              "in a trusted 0700 directory (requires --review-budget)")
    parser.add_argument("--missed-change", action=_Once, type=_missed_change, metavar="K",
                        help="also bound face value given exactly K more missed fraud payments "
                             "(negative for fewer; private register amounts)")
    parser.add_argument("--include-burden", action=_Once, nargs=0,
                        help="also bound changes in benign referral count and face value "
                             "for the same K (requires --missed-change)")
    parser.add_argument("--review-budget", action=_Once, type=_review_budget, metavar="K",
                        help="bound the reduction in missed-fraud change uncertainty from "
                             "reviewing up to K payments (0 to 10000), independent of "
                             "--missed-change")
    try:
        args = parser.parse_args(argv)
        include_burden = args.include_burden is not None
        if include_burden and args.missed_change is None:
            raise ValueError("burden requires a missed change")
        save_list = args.review_list_out is not None
        if save_list and args.review_budget is None:
            raise ValueError("review list requires a budget")
        _pin(args.expected_sha256)
        source = artifact_path(args.register, ".json")
        destination = args.review_list_out if save_list else args.cells_out
        output = artifact_path(destination, ".json") if destination is not None else None
        raw = _read_register(source, output)
        if _digest(raw) != args.expected_sha256:
            raise ValueError("unapproved register")

        from .payment_exposure import payment_exposure

        register = strict_json_loads(raw)
        cells, report = payment_exposure(register)
        if args.missed_change is not None:
            from .payment_tradeoff import payment_tradeoff

            report["tradeoff"] = payment_tradeoff(register, args.missed_change)
            if include_burden:
                from .payment_burden import payment_burden

                report["burden"] = payment_burden(register, args.missed_change)
        if args.review_budget is not None:
            from .payment_review import payment_review

            report["review"] = payment_review(register, args.review_budget)

        cells_payload = _encode(cells)
        report["cells_sha256"] = _digest(cells_payload)
        if save_list:
            from .payment_review import review_list

            payload = _encode(review_list(register, args.review_budget, args.expected_sha256))
            maximum = _MAX_REVIEW_LIST
            if len(payload) > maximum:
                raise ValueError("oversized review list")
            report["review_list_sha256"] = _digest(payload)
        else:
            payload = cells_payload
            maximum = _MAX_OUTPUT
        receipt = _encode(report)
        if len(cells_payload) > _MAX_OUTPUT or len(receipt) > _MAX_OUTPUT:
            raise ValueError("oversized aggregate output")
        if _read_register(source, output) != raw:
            raise ValueError("register changed")
        if output is not None:
            _publish(output, payload, maximum=maximum)
            check_private_file(output)
        sys.stdout.write(receipt.decode("utf-8"))
        return 0
    except (Exception, KeyboardInterrupt):
        # Never echo arguments or evidence, or unlink a file after publication.
        print("! Payment exposure failed. Check arguments, digest, files and permissions. "
              "A requested output file may remain.", file=sys.stderr)
        return 2
