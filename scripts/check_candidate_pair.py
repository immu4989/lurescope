"""Compare two reviewed local wheels, their installation and the producer lock.

Use a fresh interpreter with -B -I -S and trusted, quiescent local storage.
By default neither package is imported. --probe-reviewed-pair explicitly
executes both reviewed packages; it is not a sandbox for untrusted code.
"supported" refers only to the candidate's finite synthetic v5 results.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import stat
import sys
from pathlib import Path


def _helper(name):
    # In isolated mode even the script directory is absent from sys.path.
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _OptIn(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest):
            raise ValueError("duplicate execution option")
        setattr(namespace, self.dest, True)


def _arguments(checker, argv):
    parser = checker._Parser(description=__doc__, allow_abbrev=False)
    for project in ("bench", "scope"):
        for field in ("root", "wheel", "sha256"):
            parser.add_argument(
                f"--{project}-{field}", type=str if field == "sha256" else Path,
                action=checker._Once, required=True,
            )
    parser.add_argument("--installed-root", action=checker._Once, type=Path, required=True)
    parser.add_argument(
        "--probe-reviewed-pair", action=_OptIn, nargs=0, default=False,
        help="execute reviewed packages only after both installation comparisons match",
    )
    return parser.parse_args(argv)


def _layout(args):
    """Constrain the import root, beyond the two individual wheel checks."""
    root = args.installed_root
    if not stat.S_ISDIR(root.lstat().st_mode):
        raise ValueError("expected a fresh installation directory")
    allowed = {"bin", "share", "lurebench", "lurescope"}
    for wheel in (args.bench_wheel, args.scope_wheel):
        allowed.add(wheel.name.removesuffix("-py3-none-any.whl") + ".dist-info")
    with os.scandir(root) as entries:
        for entry in entries:
            if entry.name == ".lock" and entry.is_file(follow_symlinks=False):
                continue
            if entry.name not in allowed or not entry.is_dir(follow_symlinks=False):
                raise ValueError("unexpected entry in the pair installation")
            if entry.name == "share":
                with os.scandir(entry.path) as shared:
                    for child in shared:
                        if child.name != "lurescope" or not child.is_dir(follow_symlinks=False):
                            raise ValueError("unexpected shared data entry")


def _inspect(args, checker, lock):
    _layout(args)
    locked = lock.locked_producer(args.scope_root / "uv.lock")
    installations = {}
    for package, root, wheel, pin in (
        ("lurebench", args.bench_root, args.bench_wheel, args.bench_sha256),
        ("lurescope", args.scope_root, args.scope_wheel, args.scope_sha256),
    ):
        installations[package] = checker.check_installation(
            wheel, root, package, site_packages=args.installed_root, expected_sha256=pin,
            data_root=args.installed_root if package == "lurescope" else None,
        )
    return {
        "schema": "lure-candidate-pair-v1",
        "installations": installations, "locked_producer": locked,
        "lock_wheel_matches": (
            args.bench_wheel.name == locked["filename"]
            and installations["lurebench"].get("wheel_sha256") == locked["sha256"]
        ),
        "probe": "not_requested", "release_authorized": False, "authenticated": False,
    }


def main(argv=None):
    try:
        # -B suppresses writes, not reads from a relocated cache. Reject it
        # before loading even the reviewed helper modules.
        if sys.pycache_prefix is not None or not (
            sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
        ):
            raise ValueError("isolated execution required")
        checker = _helper("check_installed_wheel")
        args = _arguments(checker, argv)
        lock = _helper("candidate_lock")
        result = _inspect(args, checker, lock)
        matches = all(row["matches"] for row in result["installations"].values())
        status = "not_requested"
        if args.probe_reviewed_pair:
            status = "blocked"
            if matches:
                probe = _helper("candidate_probe").probe
                status = "supported" if probe(args.installed_root) else "unsupported"
                if _inspect(args, checker, lock) != result:
                    raise ValueError("pair changed during probe")
        result["probe"] = status
        print(json.dumps(result, sort_keys=True, allow_nan=False))
        return 0 if (matches and result["lock_wheel_matches"]
                     and status in ("supported", "not_requested")) else 1
    except Exception:
        print("Pair inspection failed. Use -B -I -S and check arguments, lock and files.",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
