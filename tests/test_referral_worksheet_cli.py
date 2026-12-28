"""Exercise both offline worksheet commands without site packages."""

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
pytestmark = pytest.mark.parametrize(("command", "asset_name"), [
    ("referral-worksheet", "referrals.html"),
    ("review-worksheet", "review.html"),
])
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
def worksheet(tmp_path, asset_name):
    # Only the CLI, its I/O helpers and a byte-sensitive stand-in for the HTML.
    package = tmp_path / "bundle" / "lurescope"
    (package / "static").mkdir(parents=True)
    for name in ("__init__.py", "cli.py", "response_guide.py", "audit_io.py", "local_io.py"):
        shutil.copyfile(SOURCE / name, package / name)
    asset = package / "static" / asset_name
    asset.write_bytes(f"<title>{asset.stem} — worksheet</title>\r\n".encode())
    (tmp_path / "reader").mkdir()
    return asset


def _cli(tmp_path, command, *args):
    return subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", BOOTSTRAP, tmp_path / "bundle", command, *args],
        cwd=tmp_path / "reader", stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
        env={key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR") if key in os.environ},
    )


def _unique_fields(pairs):
    fields = dict(pairs)
    assert len(fields) == len(pairs)
    return fields


@pytest.mark.parametrize("bundled", [False, True], ids=["byte-sensitive", "bundled"])
def test_private_copy_and_exact_receipt(tmp_path, worksheet, command, bundled):
    if bundled:
        shutil.copyfile(SOURCE / "static" / worksheet.name, worksheet)
    raw = worksheet.read_bytes()
    output = tmp_path / "reader/private-worksheet copy.html"
    result = _cli(tmp_path, command, "--out", output if bundled else output.name)
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    assert list(output.parent.iterdir()) == [output]
    assert stat.S_ISREG(output.lstat().st_mode)
    assert stat.S_IMODE(output.lstat().st_mode) == 0o600
    assert not output.samefile(worksheet)
    assert output.read_bytes() == raw
    receipt = json.loads(result.stdout, object_pairs_hook=_unique_fields)
    assert receipt == {
        "schema": f"lurescope-{command}-v1",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "languages": ["en"],
    }
    assert type(receipt["bytes"]) is int


def _reject(tmp_path, command, *args):
    result = _cli(tmp_path, command, *args)
    assert result.returncode == 2, result.stderr
    assert not result.stdout and result.stderr.strip()
    for marker in (b"private-", os.fsencode(tmp_path), b"Traceback"):
        assert marker not in result.stderr


@pytest.mark.parametrize("args", [
    (),
    ("--out",),
    ("--out", ""),
    ("--ou", "private-copy.html"),
    ("--out", "private-copy.HTML"),
    ("--out", "private-copy.html.txt"),
    ("--out", "private-copy.html/"),
    ("--out", "private-\ncopy.html"),
    ("--out", "private:copy.html"),
    ("--out", "../private-copy.html"),
    ("--out", "private-copy.html", "private-extra"),
    ("--out", "private-copy.html", "--help"),
    ("--out", "private-copy.html", "--extra", "2"),
    ("--out", "private-copy.html", "--out", "private-copy.html"),
    ("--out", "private-copy.html", "--out=private-other.html"),
])
def test_invalid_flags_are_redacted_and_write_nothing(tmp_path, worksheet, command, args):
    _reject(tmp_path, command, *args)
    assert not list((tmp_path / "reader").iterdir())
    assert not (tmp_path / "private-copy.html").exists()


def test_source_override_rejected_even_for_readable_html(tmp_path, worksheet, command):
    reader = tmp_path / "reader"
    source = reader / "private-source.html"
    source.write_bytes(b"<title>private-content</title>")
    _reject(tmp_path, command, "--out", "private-copy.html", "--source", source.name)
    assert list(reader.iterdir()) == [source]
    assert source.read_bytes() == b"<title>private-content</title>"


def test_no_overwrite_or_symlink_redirect(tmp_path, worksheet, command):
    reader = tmp_path / "reader"
    existing = reader / "private-existing.html"
    existing.write_bytes(b"private-original")
    before = existing.stat()
    _reject(tmp_path, command, "--out", existing)
    link = reader / "private-link.html"
    link.symlink_to(existing)
    _reject(tmp_path, command, "--out", link)
    assert link.readlink() == existing
    dangling = reader / "private-dangling.html"
    dangling.symlink_to("private-missing.html")
    _reject(tmp_path, command, "--out", dangling)
    assert dangling.readlink() == Path("private-missing.html")
    alias = reader / "private-alias"
    alias.symlink_to(reader, target_is_directory=True)
    _reject(tmp_path, command, "--out", alias / "private-copy.html")
    assert set(reader.iterdir()) == {existing, link, dangling, alias}
    assert existing.read_bytes() == b"private-original"
    assert existing.lstat().st_ino == before.st_ino
    assert existing.lstat().st_mode == before.st_mode


@pytest.mark.parametrize("kind", ["oversized", "empty", "symlink"])
def test_unsafe_bundled_source_is_rejected(tmp_path, worksheet, command, kind):
    if kind == "symlink":
        target = worksheet.rename(tmp_path / "private-source.html")
        worksheet.symlink_to(target)
    else:
        worksheet.write_bytes(b"x" * (128 * 1024 + 1) if kind == "oversized" else b"")
    _reject(tmp_path, command, "--out", "private-copy.html")
    assert not list((tmp_path / "reader").iterdir())
