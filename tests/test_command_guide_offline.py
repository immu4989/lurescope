"""Command discovery must work without a server, data files, or site packages."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CANARY = "PrivateCanary918"
BOOTSTRAP = """
import os
import sys

def blocked(reason):
    print(reason, file=sys.stderr)
    raise SystemExit(99)  # Do not mistake a blocked action for "no matches" (1).

class OfflineOnly:
    def find_spec(self, fullname, path, target=None):
        if fullname in {
            "lurebench", "lurescope.app", "lurescope.service", "lurescope.models",
            "lurescope.portable_tfidf", "lurescope.shadow", "uvicorn", "fastapi",
            "anyio", "pydantic", "cryptography", "sklearn", "joblib", "numpy",
            "torch", "requests", "httpx",
        }:
            blocked("unexpected import: " + fullname)

def offline(event, args):
    if event == "open":
        if args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC):
            blocked("unexpected writable open")
        if not str(args[0]).endswith((".py", ".pyc")):
            blocked("unexpected data read")
    if event.startswith("socket.") or event in {
        "urllib.Request", "subprocess.Popen", "os.system", "os.mkdir", "os.rename", "os.remove",
    }:
        blocked("unexpected action: " + event)

sys.meta_path.insert(0, OfflineOnly())
sys.addaudithook(offline)
sys.path.append(sys.argv.pop(1))
from lurescope.cli import main
sys.exit(main())
"""


def _run(cwd, *args):
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", BOOTSTRAP, ROOT, *args],
        cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15,
        env={key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR") if key in os.environ},
    )
    assert not list(cwd.iterdir())
    return result


@pytest.mark.parametrize(("args", "hint"), [
    (["--help"], "commands --find"),
    (["commands"], "audit-unrouted"),
    (["commands", "--help"], "--find"),
    (["commands", "--find", "referral"], "referral-shift"),
])
def test_plain_discovery_offline(tmp_path, args, hint):
    result = _run(tmp_path, *args)
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    assert hint in result.stdout


@pytest.mark.parametrize("query", [None, "offline", "publish", "serve", CANARY])
def test_json_discovery_never_runs_the_query(tmp_path, query):
    args = ["--find", query] if query else []
    result = _run(tmp_path, "commands", "--json", *args)
    assert not result.stderr
    guide = json.loads(result.stdout)
    assert guide["schema"] == "lure-command-guide-v1"
    assert guide["tool"] == "lurescope"
    names = [entry["name"] for entry in guide["commands"]]
    assert result.returncode == (0 if names else 1)
    if query in (None, "offline"):
        assert "commands" in names
    if query == CANARY:
        assert not names
        assert CANARY.lower() not in result.stdout.lower()


@pytest.mark.parametrize(("args", "status"), [
    (["--find", CANARY], 1),
    (["--find", f"/private/{CANARY}.eml"], 2),
    (["--json", "--find", f"--{CANARY}"], 2),
    (["--find", CANARY, "--find", "offline"], 2),
    (["--fi", CANARY], 2),
])
def test_search_failures_are_private(tmp_path, args, status):
    result = _run(tmp_path, "commands", *args)
    assert result.returncode == status
    output = result.stdout + result.stderr
    assert CANARY.lower() not in output.lower()
    assert str(tmp_path) not in output
    assert str(ROOT) not in output
