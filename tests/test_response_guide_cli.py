"""Exercise the offline response-guide command outside the checkout, without site packages."""

import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "lurescope/static/response.html"
BOOTSTRAP = """
import os
import sys

def offline(event, args):
    if event.startswith("socket.") or event in {"subprocess.Popen", "os.system"}:
        raise SystemExit("unexpected external action: " + event)
    if event == "import" and args[0] in {
        "lurebench", "lurescope.app", "lurescope.service", "lurescope.security",
        "lurescope.models", "lurescope.portable_tfidf", "joblib", "sklearn",
    }:
        raise SystemExit("unexpected import: " + args[0])
    if event == "open" and not isinstance(args[0], int):
        path = os.fsdecode(args[0]).replace(os.sep, "/")
        if "models" in path.split("/") or path.endswith((".joblib", "model.json")):
            raise SystemExit("unexpected model access")

sys.addaudithook(offline)
sys.path.append(sys.argv.pop(1))
from lurescope.cli import main
os.umask(0)  # A restrictive caller umask must not mask overly broad output permissions.
sys.exit(main())
"""


def _cli(cwd, *args):
    return subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", BOOTSTRAP, ROOT, "response-guide", *args],
        cwd=cwd,
        env={key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR") if key in os.environ},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=15,
    )


def _unique_fields(pairs):
    # A duplicate field could hide a private value from a last-key-wins decoder.
    fields = dict(pairs)
    assert len(fields) == len(pairs)
    return fields


@pytest.mark.parametrize("absolute", [False, True])
def test_copy_is_private_byte_identical_and_has_only_the_public_receipt(tmp_path, absolute):
    output = tmp_path / "private-guide copy.html"
    result = _cli(tmp_path, "--out", output if absolute else output.name)
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    assert list(tmp_path.iterdir()) == [output]
    mode = output.lstat().st_mode
    assert stat.S_ISREG(mode)
    if os.name == "posix":
        assert stat.S_IMODE(mode) == 0o600
    assert not output.samefile(GUIDE)
    raw = GUIDE.read_bytes()
    assert raw and output.read_bytes() == raw
    receipt = json.loads(result.stdout, object_pairs_hook=_unique_fields)
    assert receipt == {
        "schema": "lurescope-response-guide-v1",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "languages": ["en", "es"],
    }
    assert type(receipt["bytes"]) is int


def test_copy_refuses_redirect_through_ancestor(tmp_path):
    destination = tmp_path / "private-destination"
    (destination / "nested").mkdir(parents=True)
    alias = tmp_path / "alias"
    try:
        alias.symlink_to(destination, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    result = _cli(tmp_path, "--out", "alias/nested/help.html")
    assert result.returncode == 2 and not result.stdout
    assert b"alias" not in result.stderr
    assert not list((destination / "nested").iterdir())


def test_missing_permission_control_is_redacted(tmp_path, monkeypatch, capsys):
    from lurescope import response_guide

    monkeypatch.chdir(tmp_path)
    monkeypatch.delattr(os, "fchmod", raising=False)
    assert response_guide.main(["--out", "private-name.html"]) == 2
    out, err = capsys.readouterr()
    assert not out and err and "private-name" not in err
    assert not list(tmp_path.iterdir())


def _snapshot(root):
    """Notice replacements, permission changes and leftover files without following links."""
    files = {}
    for path in root.rglob("*"):
        info = path.lstat()
        data = path.read_bytes() if stat.S_ISREG(info.st_mode) else None
        files[path] = (info.st_ino, info.st_mode, info.st_mtime_ns, data)
    return files


def _reject(cwd, *args):
    before = _snapshot(cwd)
    result = _cli(cwd, *args)
    assert result.returncode == 2, result.stderr
    assert not result.stdout
    assert result.stderr.strip()
    for marker in (b"private-", os.fsencode(cwd), b"Traceback"):
        assert marker not in result.stderr
    assert _snapshot(cwd) == before


@pytest.mark.parametrize("args", [
    (),
    ("--out",),
    ("--out", ""),
    ("--out", "private-guide.html", "--private-unknown", "private-value"),
    ("--out", "private-guide.html", "private-extra"),
    ("--out", "private-guide.html", "--out", "private-other.html"),
    ("--out", "private-guide.html", "--out=private-guide.html"),
    ("--ou", "private-guide.html"),
    ("--out", "private-guide"),
    ("--out", "private-guide.htm"),
    ("--out", "private-guide.HTML"),
    ("--out", "private-guide.html.txt"),
])
def test_invalid_arguments_are_redacted_and_write_nothing(tmp_path, args):
    _reject(tmp_path, *args)


@pytest.mark.parametrize("kind", ["existing", "directory", "symlink", "dangling", "linked-parent"])
def test_unsafe_destinations_are_not_replaced_or_followed(tmp_path, kind):
    output = tmp_path / "private-guide.html"
    target = tmp_path / "private-target.html"
    if kind == "existing":
        output.write_bytes(b"private-original")
    elif kind == "directory":
        output.mkdir()
    elif kind == "linked-parent":
        target.mkdir()
        alias = tmp_path / "private-alias"
        alias.symlink_to(target, target_is_directory=True)
        output = alias / output.name
    else:
        if kind == "symlink":
            target.write_bytes(b"private-original")
        output.symlink_to(target)
    _reject(tmp_path, "--out", output)
