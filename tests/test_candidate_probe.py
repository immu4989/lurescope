"""Exercise the probe's own guards, independently of CLI installation checks."""

import subprocess
import sys
from pathlib import Path

import pytest
from candidate_pair_fixture import pair

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/candidate_probe.py"
PACKAGES = ("lurebench", "lurescope")


def check_probe(site, *, setup="", expected=False):
    code = f"""
import runpy, sys
from pathlib import Path
probe = runpy.run_path(sys.argv[1])["probe"]
site = Path(sys.argv[2])
{setup}
print(repr(probe(site)))
"""
    result = subprocess.run(
        [sys.executable, "-B", "-I", "-S", "-c", code, SCRIPT, site],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    assert result.stdout == f"{expected}\n"


def test_external_bytecode_cache_stops_before_import(tmp_path):
    site = Path(pair(tmp_path)["--installed-root"])
    check_probe(site, setup="sys.pycache_prefix = str(site.parent / 'cache')")
    assert not list(tmp_path.glob("*.executed"))


@pytest.mark.parametrize("package", PACKAGES)
def test_reject_preloaded_even_from_target(tmp_path, package):
    site = Path(pair(tmp_path)["--installed-root"])
    check_probe(site, setup=f"sys.path.append(str(site))\nimport {package}\nsys.path.pop()")
    assert list(tmp_path.glob("*.executed")) == [tmp_path / f"{package}.executed"]


@pytest.mark.parametrize("package", PACKAGES)
def test_reject_fallback_before_import(tmp_path, package):
    site = Path(pair(tmp_path)["--installed-root"])
    (site / package).rename(tmp_path / package)
    check_probe(site, setup="sys.path.append(str(site.parent))")
    assert not (tmp_path / f"{package}.executed").exists()


@pytest.mark.parametrize("package", PACKAGES)
def test_reject_fallback_submodule_after_import(tmp_path, package):
    site = Path(pair(tmp_path)["--installed-root"])
    # Both package origins and final search paths are local; only the child escaped.
    marker = tmp_path / "outside.executed"
    (tmp_path / "outside.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).touch()\n", encoding="utf-8"
    )
    with (site / package / "__init__.py").open("a", encoding="utf-8") as module:
        module.write(
            f"\n__path__.append({str(tmp_path)!r})\nfrom . import outside\n__path__.pop()\n"
        )
    check_probe(site)
    assert marker.is_file()


@pytest.mark.parametrize(
    "change",
    [
        "pass",
        'report["profile"] = "lurescope-producer-capabilities-v4"',
        'report["checks"][0]["capability"] = "unknown"',
        'report["checks"].reverse()',
        'report["checks"][0]["status"] = "missing"',
        'report["compatible"] = 1',
        'report["compatible"] = "true"',
        'raise SystemExit("private failure")',
    ],
)
def test_strict_quiet_verdict(tmp_path, change):
    site = Path(pair(tmp_path)["--installed-root"])
    with (site / "lurescope/compatibility.py").open("a", encoding="utf-8") as module:
        module.write(f"""
import sys
print("private import")
original = check_compatibility
def check_compatibility():
    report = original()
    print("private check", file=sys.stderr)
    {change}
    return report
""")
    check_probe(site, expected=change == "pass")
    for package in PACKAGES:
        assert (tmp_path / f"{package}.executed").is_file()
