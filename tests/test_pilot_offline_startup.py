"""Guard the cold import path, before any pilot or producer module runs."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

_START = """
import sys
events = []
def guard(event, args):
    if event.startswith(("socket.", "urllib.Request", "http.client.")):
        events.append(event)
        raise RuntimeError("unexpected network activity")
sys.addaudithook(guard)
import runpy
if "lurebench" in sys.modules or "lurescope" in sys.modules:
    raise RuntimeError("expected cold imports")
_, producer, scope, demo, *options = sys.argv
sys.path[:0] = [scope, producer]
sys.argv = [demo, *options]
try:
    runpy.run_module("scripts." + demo, run_name="__main__")
finally:
    if events:
        raise RuntimeError("pilot attempted network activity")
"""


@pytest.mark.parametrize("demo,options,key", [
    ("run_replication_demo", [], "reported"),
    ("run_replication_demo", ["--addendum"], "supplemented"),
    ("run_pilot_comparison_demo", [], "candidate"),
])
def test_offline_before_first_import(demo, options, key, tmp_path):
    import lurebench

    from scripts.run_pilot_comparison_demo import _supports_comparison
    from scripts.run_replication_demo import _supports_addendum, _supports_followup

    # Exercise the same imported producer as the parent, not a sibling chosen
    # just because it happens to be available on the filesystem.
    producer = Path(lurebench.__file__).resolve().parents[1]
    scope = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", _START, str(producer), str(scope), demo, *options],
        cwd=tmp_path, capture_output=True, timeout=60,
    )
    if demo == "run_pilot_comparison_demo":
        supported = _supports_comparison()
    else:
        supported = _supports_followup() and (not options or _supports_addendum())
    if not supported:
        assert result.returncode == 2 and not result.stdout
        assert b"reviewed LureBench" in result.stderr
    else:
        assert result.returncode == 0 and not result.stderr
        assert key in json.loads(result.stdout)
