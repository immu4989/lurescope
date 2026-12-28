"""Reconcile a private payment frame, decisions and labels without dropping gaps."""

import os
import sys
from pathlib import Path

from .audit_io import _digest, _encode, _pin, _publish
from .local_io import artifact_path, read_regular_file
from .payment_io import check_directory, check_private_file
from .unrouted_cli import _Once, _PrivateParser

_NAMES = ("manifest.json", "frame.json", "baseline.json", "candidate.json", "labels.json")
_LIMIT = 2 * 1024 * 1024


def _layout(folder: Path, output: Path) -> None:
    check_directory(folder / "manifest.json")
    check_directory(output)
    if (output.is_relative_to(folder) or output.parent.samefile(folder)
            or os.path.lexists(output)):
        raise ValueError("expected new register outside delivery")
    remaining = set(_NAMES)
    with os.scandir(folder) as entries:
        for entry in entries:
            if entry.name not in remaining:
                raise ValueError("unexpected delivery entry")
            remaining.remove(entry.name)
    if remaining:
        raise ValueError("incomplete delivery")


def _read(folder: Path, output: Path, pin: str) -> dict[str, bytes]:
    _layout(folder, output)
    files = {}
    for name in _NAMES:
        source = folder / name
        check_private_file(source)
        limit = 16 * 1024 if name == "manifest.json" else _LIMIT
        files[name] = read_regular_file(source, maximum=limit, private=True)
        if name == "manifest.json" and _digest(files[name]) != pin:
            raise ValueError("unexpected manifest")
    _layout(folder, output)
    return files


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = _PrivateParser(
        prog="lurescope reconcile-payments", description=__doc__, allow_abbrev=False,
        add_help=argv in (["--help"], ["-h"]),
    )
    parser.add_argument("source", metavar="SOURCE", help="trusted 0700 directory with five files")
    parser.add_argument("--expected-sha256", required=True, action=_Once, metavar="HEX",
                        help="independently approved lowercase SHA-256 of manifest.json")
    parser.add_argument("--register-out", required=True, action=_Once, metavar="NEW.json",
                        help="new register outside SOURCE, in a trusted 0700 directory")
    try:
        args = parser.parse_args(argv)
        _pin(args.expected_sha256)
        if (not args.source.isprintable() or ":" in args.source
                or args.source.startswith(("//", "\\\\")) or ".." in Path(args.source).parts):
            raise ValueError("expected a local payment directory")
        folder = Path(args.source).absolute()
        output = artifact_path(args.register_out, ".json").absolute()
        files = _read(folder, output, args.expected_sha256)
        from .payment_reconcile import reconcile_payments

        register, receipt = reconcile_payments(files, args.expected_sha256)
        payload = _encode(register)
        summary = _encode(receipt)
        if receipt["register_sha256"] != _digest(payload) or len(summary) > 16 * 1024:
            raise ValueError("inconsistent receipt")
        if _read(folder, output, args.expected_sha256) != files:
            raise ValueError("payment delivery changed")
        _publish(output, payload, maximum=_LIMIT)
        check_private_file(output)
        sys.stdout.write(summary.decode("utf-8"))
        return 0
    except (Exception, KeyboardInterrupt):
        print("! Payment reconciliation failed. Check the delivery, permissions and pin. "
              "Do not use a register left by a failed run.", file=sys.stderr)
        return 2
