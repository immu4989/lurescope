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


def _missed_change(text: str) -> int:
    if not re.fullmatch(r"0|-?(?:[1-9][0-9]{0,3}|10000)", text):
        raise ValueError("expected a signed change from -10000 through 10000")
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
    parser.add_argument("--cells-out", action=_Once, metavar="NEW.json",
                        help="save private aggregate cells in a trusted 0700 directory")
    parser.add_argument("--missed-change", action=_Once, type=_missed_change, metavar="K",
                        help="also bound face value given exactly K more missed fraud payments "
                             "(negative for fewer; private register amounts)")
    try:
        args = parser.parse_args(argv)
        _pin(args.expected_sha256)
        source = artifact_path(args.register, ".json")
        output = artifact_path(args.cells_out, ".json") if args.cells_out is not None else None
        raw = _read_register(source, output)
        if _digest(raw) != args.expected_sha256:
            raise ValueError("unapproved register")

        from .payment_exposure import payment_exposure

        register = strict_json_loads(raw)
        cells, report = payment_exposure(register)
        if args.missed_change is not None:
            from .payment_tradeoff import payment_tradeoff

            report["tradeoff"] = payment_tradeoff(register, args.missed_change)
        payload = _encode(cells)
        receipt = _encode({**report, "cells_sha256": _digest(payload)})
        if len(payload) > _MAX_OUTPUT or len(receipt) > _MAX_OUTPUT:
            raise ValueError("oversized aggregate output")
        if _read_register(source, output) != raw:
            raise ValueError("register changed")
        if output is not None:
            _publish(output, payload, maximum=_MAX_OUTPUT)
            check_private_file(output)
        sys.stdout.write(receipt.decode("utf-8"))
        return 0
    except (Exception, KeyboardInterrupt):
        # Never echo arguments or evidence, or unlink a file after publication.
        print("! Payment exposure failed. Check arguments, digest, files and permissions. "
              "A requested cells file may remain.", file=sys.stderr)
        return 2
