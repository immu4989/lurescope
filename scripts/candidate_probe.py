"""Execute the synthetic v5 check once, only for a reviewed, validated pair.

The caller supplies a fresh -B -I -S interpreter. This is not a sandbox.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

_PACKAGES = ("lurebench", "lurescope")
_COMPATIBILITY = "lurescope.compatibility"

# Pin the contract independently of the candidate's own list of probes.
_CAPABILITIES = (
    "exact-binomial-tails",
    "calibration-preflights",
    "bound-policy-roundtrip",
    "strict-moderation-results",
    "repeated-trial-accounting",
    "repeated-trial-comparison-v2",
    "private-trial-handoff",
    "operational-trial-groups",
    "operational-trial-group-comparison",
    "reference-label-sensitivity",
    "conditional-reference-rates",
    "private-label-review",
    "private-trial-review",
    "finite-population-audit",
)


def _local_origin(site: Path, name: str, origin: str | None) -> bool:
    if not origin:  # Includes namespace packages.
        return False
    package = name.partition(".")[0]
    directory = site / package
    path = Path(origin).resolve(strict=True)
    if name == package:
        return path == directory / "__init__.py" and path.is_file()
    return directory in path.parents and path.is_file()


def _local_imports(site: Path) -> bool:
    if not all(name in sys.modules for name in (*_PACKAGES, _COMPATIBILITY)):
        return False
    for name, module in tuple(sys.modules.items()):
        if name.partition(".")[0] not in _PACKAGES:
            continue
        if not _local_origin(site, name, module.__file__):
            return False
        if module.__spec__.origin != module.__file__:
            return False
        if hasattr(module, "__path__"):
            if list(module.__path__) != [str(Path(module.__file__).parent)]:
                return False
    return True


def probe(site: Path) -> bool:
    """Return only the verdict; leave candidate modules loaded until interpreter exit."""
    if sys.pycache_prefix is not None or any(
        name.partition(".")[0] in _PACKAGES for name in sys.modules
    ):
        return False
    original_path = sys.path
    try:
        site = site.resolve(strict=True)
        with (
            open(os.devnull, "w", encoding="utf-8") as sink,
            redirect_stdout(sink),
            redirect_stderr(sink),
        ):
            sys.path = [*original_path, str(site)]
            # Reject an earlier import candidate before executing its code.
            for name in (*_PACKAGES, _COMPATIBILITY):
                spec = importlib.util.find_spec(name)
                if spec is None or not _local_origin(site, name, spec.origin):
                    return False
            compatibility = importlib.import_module(_COMPATIBILITY)
            report = compatibility.check_compatibility()
            expected = [{"capability": name, "status": "supported"} for name in _CAPABILITIES]
            return (
                type(report) is dict
                and report.get("profile") == "lurescope-producer-capabilities-v5"
                and report.get("compatible") is True
                and report.get("checks") == expected
                and _local_imports(site)
            )
    except (Exception, SystemExit):
        return False
    finally:
        sys.path = original_path
