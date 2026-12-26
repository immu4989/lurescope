"""Exercise referral-worksheet from a standalone package without site packages."""

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

SOURCE = Path(__file__).resolve().parents[1] / "lurescope"
BOOTSTRAP = """
import os
import sys

def offline(event, args):
    if event.startswith("socket.") or event in {"subprocess.Popen", "os.system"}:
        raise SystemExit("unexpected external action: " + event)
    if event == "import" and args[0] in {"lurebench", "lurescope.app", "lurescope.models"}:
        raise SystemExit("unexpected import: " + args[0])

sys.addaudithook(offline)
sys.path.append(sys.argv.pop(1))
from lurescope.cli import main
os.umask(0)
sys.exit(main())
"""


@pytest.fixture
def worksheet(tmp_path):
    # Only the CLI, its I/O helpers and a byte-sensitive stand-in for the HTML.
    package = tmp_path / "bundle" / "lurescope"
    (package / "static").mkdir(parents=True)
    for name in ("__init__.py", "cli.py", "response_guide.py", "audit_io.py", "local_io.py"):
        shutil.copyfile(SOURCE / name, package / name)
    asset = package / "static/referrals.html"
    asset.write_bytes("<title>Referrals — worksheet</title>\r\n".encode())
    (tmp_path / "reader").mkdir()
    return asset


def _cli(tmp_path, *args):
    return subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", BOOTSTRAP, tmp_path / "bundle",
         "referral-worksheet", *args],
        cwd=tmp_path / "reader", stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
        env={key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR") if key in os.environ},
    )


def test_private_copy_and_exact_receipt(tmp_path, worksheet):
    raw = worksheet.read_bytes()
    output = tmp_path / "reader/private-worksheet copy.html"
    result = _cli(tmp_path, "--out", output.name)
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    assert list(output.parent.iterdir()) == [output]
    assert stat.S_ISREG(output.lstat().st_mode)
    assert stat.S_IMODE(output.lstat().st_mode) == 0o600
    assert not output.samefile(worksheet)
    assert output.read_bytes() == raw
    receipt = json.loads(result.stdout)
    assert receipt == {
        "schema": "lurescope-referral-worksheet-v1",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "languages": ["en"],
    }
    assert type(receipt["bytes"]) is int


def _reject(tmp_path, *args):
    result = _cli(tmp_path, *args)
    assert result.returncode == 2, result.stderr
    assert not result.stdout and result.stderr.strip()
    for marker in (b"private-", os.fsencode(tmp_path), b"Traceback"):
        assert marker not in result.stderr


@pytest.mark.parametrize("args", [
    (),
    ("--ou", "private-copy.html"),
    ("--out", "private-copy.HTML"),
    ("--out", "private-copy.html", "--source", "private-source.html"),
    ("--out", "private-copy.html", "--out=private-other.html"),
])
def test_invalid_flags_are_redacted_and_write_nothing(tmp_path, worksheet, args):
    _reject(tmp_path, *args)
    assert not list((tmp_path / "reader").iterdir())


def test_no_overwrite_or_symlink_redirect(tmp_path, worksheet):
    reader = tmp_path / "reader"
    existing = reader / "private-existing.html"
    existing.write_bytes(b"private-original")
    _reject(tmp_path, "--out", existing)
    assert existing.read_bytes() == b"private-original"
    alias = reader / "private-alias"
    alias.symlink_to(reader, target_is_directory=True)
    _reject(tmp_path, "--out", alias / "private-copy.html")
    assert set(reader.iterdir()) == {existing, alias}


def test_oversized_bundled_source_is_rejected(tmp_path, worksheet):
    worksheet.write_bytes(b"x" * (128 * 1024 + 1))
    _reject(tmp_path, "--out", "private-copy.html")
    assert not list((tmp_path / "reader").iterdir())
