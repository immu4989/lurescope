"""Run the response guide from a relocated package with no other bundled data."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = """
import sys

class OfflineOnly:
    def find_spec(self, fullname, path, target=None):
        if fullname in {
            "lurebench", "lurescope.shadow", "lurescope.models", "lurescope.portable_tfidf",
            "lurescope.security", "lurescope.app", "lurescope.service", "sklearn", "joblib",
            "numpy", "scipy", "requests", "httpx", "urllib.request", "http.client",
            "socket", "_socket",
        }:
            raise SystemExit("unexpected import: " + fullname)

def offline(event, args):
    if event.startswith("socket.") or event in {"urllib.Request", "subprocess.Popen", "os.system"}:
        raise SystemExit("unexpected external action: " + event)

sys.meta_path.insert(0, OfflineOnly())
sys.addaudithook(offline)
sys.path.append(sys.argv.pop(1))
from lurescope.cli import main
sys.exit(main())
"""


def test_response_guide_standalone_copy(tmp_path):
    assert not tmp_path.resolve().is_relative_to(ROOT)
    package = tmp_path / "bundle" / "lurescope"
    (package / "static").mkdir(parents=True)
    source = ROOT / "lurescope"
    guide = "static/response.html"
    for name in ("__init__.py", "cli.py", "response_guide.py", "audit_io.py", "local_io.py", guide):
        shutil.copyfile(source / name, package / name)

    cwd = tmp_path / "reader"
    cwd.mkdir()
    output = cwd / "guide.html"
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", BOOTSTRAP, package.parent,
         "response-guide", "--out", output.name],
        cwd=cwd,
        env={key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR") if key in os.environ},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    assert output.read_bytes() == (source / guide).read_bytes()
