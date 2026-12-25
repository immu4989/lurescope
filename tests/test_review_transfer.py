"""Independent delivery checks: a byte match is explicitly not a replay verdict."""
import hashlib
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from lurescope import review_transfer as transfer
from lurescope.cli import main

KINDS = ("sensitivity", "rates", "groups")
COMMON = ("dataset.jsonl", "baseline-plan.json", "baseline-outcomes.json",
          "candidate-plan.json", "candidate-outcomes.json", "report.json")


def _names(kind):
    return COMMON + (("baseline-slices.json", "candidate-slices.json")
                     if kind == "groups" else ("evidence.json",))


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _write(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)
    return _digest(raw)


def _bind(root, kind):
    files = {}
    for name in _names(kind):
        data = (root / name).read_bytes()
        files[name] = {"bytes": len(data), "sha256": _digest(data)}
    if kind == "groups":
        doc = {"schema": "lurebench-trial-review-bundle-v1",
               "profile": "operational-group-comparison-v1",
               "limitations": transfer.TRIAL_LIMITATIONS}
    else:
        doc = {"schema": "lurebench-label-review-bundle-v1", "kind": kind,
               "limitations": transfer.LABEL_LIMITATIONS}
    doc.update(files=files, contains_private_source=True)
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    return _write(root / "manifest.json", raw)


def _delivery(root, kind):
    root.mkdir(mode=0o700)
    for name in _names(kind):
        # Deliberately not valid UTF-8 or valid study inputs: the transfer layer
        # must not interpret messages or imply the contents are usable.
        _write(root / name, b"\xffprivate-canary-" + name.encode())
    return _bind(root, kind)


def _check(root, kind, digest):
    return transfer.check_review_transfer(root, kind=kind, expected_manifest_sha256=digest)


def _args(root, kind, digest):
    return ["check-review-transfer", "--bundle", str(root), "--kind", kind,
            "--expected-manifest-sha256", digest]


@pytest.mark.parametrize("kind", KINDS)
def test_exact_private_delivery_has_no_semantic_or_authentication_claims(
    tmp_path, monkeypatch, capsys, kind,
):
    def forbidden(*args, **kwargs):
        pytest.fail("transfer check attempted network access")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    root = tmp_path / "private-receiver"
    digest = _delivery(root, kind)

    def snapshot():
        return {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in root.iterdir()}

    before = snapshot()
    assert main(_args(root, kind, digest)) == 0
    captured = capsys.readouterr()
    assert not captured.err
    result = json.loads(captured.out)
    assert result == _check(root, kind, digest)
    assert result["status"] == "bytes_match" and result["matches_transfer"] is True
    assert result["source_replayed"] is False and result["origin_authenticated"] is False
    assert result["kind"] == kind and result["schema"] == "lurescope-review-transfer-v1"
    for token in (digest, str(tmp_path), "private-canary", "private-receiver", *_names(kind)):
        assert token not in captured.out
    assert snapshot() == before


@pytest.mark.parametrize("kind", KINDS)
def test_wrong_pin_never_opens_payload_even_if_delivery_is_consistent(
    tmp_path, kind, monkeypatch, capsys,
):
    root = tmp_path / "bundle"
    old = _delivery(root, kind)
    _write(root / "report.json", b"replacement report")
    fresh = _bind(root, kind)
    assert fresh != old and _check(root, kind, fresh)["matches_transfer"]
    read = transfer.read_regular_file

    def only_manifest(path, **kwargs):
        assert path == root / "manifest.json"
        return read(path, **kwargs)

    monkeypatch.setattr(transfer, "read_regular_file", only_manifest)
    assert main(_args(root, kind, old)) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "manifest_pin_mismatch"
    assert result["matches_transfer"] is False


@pytest.mark.parametrize("kind,name", [(k, n) for k in KINDS for n in _names(k)])
def test_match_requires_every_actual_payload(tmp_path, kind, name):
    root = tmp_path / "bundle"
    digest = _delivery(root, kind)
    path = root / name
    data = path.read_bytes()
    _write(path, b"!" + data[1:])  # same length
    assert _check(root, kind, digest)["status"] == "bundle_mismatch"
    _write(path, data + b" ")
    assert _check(root, kind, digest)["matches_transfer"] is False


@pytest.mark.parametrize("bad", [b"", b"\xff", b"{}", b'{"files":{"../private":{}}}'])
def test_even_pinned_malformed_manifest_never_selects_paths(tmp_path, bad, monkeypatch):
    root = tmp_path / "bundle"
    _delivery(root, "rates")
    pin = _write(root / "manifest.json", bad)
    read = transfer.read_regular_file

    def guarded(path, **kwargs):
        assert path.parent == root and path.name in (*_names("rates"), "manifest.json")
        return read(path, **kwargs)

    monkeypatch.setattr(transfer, "read_regular_file", guarded)
    assert _check(root, "rates", pin)["status"] == "bundle_mismatch"


@pytest.mark.parametrize("change", ["whitespace", "wrong_kind", "bool", "extra", "limit", "size"])
def test_pinning_does_not_override_canonical_contract(tmp_path, change):
    root = tmp_path / "bundle"
    _delivery(root, "sensitivity")
    path = root / "manifest.json"
    doc = json.loads(path.read_bytes())
    if change == "wrong_kind":
        doc["kind"] = "rates"
    elif change == "bool":
        doc["contains_private_source"] = 1
    elif change == "extra":
        doc["path"] = "somewhere"
    elif change == "limit":
        doc["limitations"].pop()
    elif change == "size":
        doc["files"]["dataset.jsonl"]["bytes"] = float(doc["files"]["dataset.jsonl"]["bytes"])
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    pin = _write(path, raw + (b" " if change == "whitespace" else b""))
    assert not _check(root, "sensitivity", pin)["matches_transfer"]


@pytest.mark.parametrize("mutation", [
    "extra", "missing", "symlink", "directory", "root-link", "parent-link",
    "private-root", "private-child", "fifo", "empty", "oversize", "manifest-limit",
])
def test_unsafe_layout_is_rejected_without_echo(tmp_path, mutation, capsys):
    if os.name != "posix" and mutation in {"private-root", "private-child", "fifo"}:
        pytest.skip("POSIX-only layout")
    root = tmp_path / "private-transfer"
    pin = _delivery(root, "groups")
    child = root / "baseline-slices.json"
    if mutation == "extra":
        _write(root / "other", b"private")
    elif mutation == "root-link":
        root.rename(tmp_path / "moved")
        root.symlink_to(tmp_path / "moved", target_is_directory=True)
    elif mutation == "parent-link":
        alias = tmp_path / "alias"
        alias.symlink_to(tmp_path, target_is_directory=True)
        root = alias / root.name
    elif mutation.startswith("private-"):
        (root if mutation == "private-root" else child).chmod(0o755)
    elif mutation == "manifest-limit":
        pin = _write(root / "manifest.json", b"a" * 16_385)
    elif mutation in {"empty", "oversize"}:
        _write(child, b"" if mutation == "empty" else b"a" * 65_537)
    else:
        child.rename(tmp_path / "original")
        if mutation == "symlink":
            child.symlink_to(tmp_path / "original")
        elif mutation == "directory":
            child.mkdir()
        elif mutation == "fifo":
            os.mkfifo(child, 0o600)
    assert main(_args(root, "groups", pin)) == 2
    captured = capsys.readouterr()
    assert not captured.out and captured.err
    assert "private-transfer" not in captured.err and pin not in captured.err


@pytest.mark.parametrize("name", ["manifest.json", "dataset.jsonl", "extra"])
def test_changed_during_check_refuses_a_verdict(tmp_path, monkeypatch, name):
    root = tmp_path / "bundle"
    digest = _delivery(root, "rates")
    rebuild = transfer._rebuild

    def changed(*args):
        result = rebuild(*args)
        _write(root / name, b"changed")
        return result

    monkeypatch.setattr(transfer, "_rebuild", changed)
    with pytest.raises(ValueError):
        _check(root, "rates", digest)


@pytest.mark.parametrize("value", [None, True, 1, b"a" * 64, "a" * 63, "A" * 64, "z" * 64,
                                    "a" * 64 + "\n", "sha256:" + "a" * 64])
def test_invalid_pin_rejects_before_filesystem_access(value):
    with pytest.raises(ValueError, match="SHA-256"):
        _check(None, "groups", value)


@pytest.mark.parametrize("extra", [["--kind", "groups"], ["--bundle", "private-value"],
                                    ["--expected-manifest-sha256", "b" * 64],
                                    ["--expected", "private-value"], ["private-value"]])
def test_argument_errors_do_not_leak_values_or_accept_ambiguous_options(extra, capsys):
    with pytest.raises(SystemExit) as error:
        main([*_args("private-value", "rates", "a" * 64), *extra])
    assert error.value.code == 2
    assert "private-value" not in capsys.readouterr().err


def test_transfer_runs_without_site_packages_or_producer(tmp_path):
    root = tmp_path / "bundle"
    pin = _delivery(root, "rates")
    code = """
import sys
sys.path.insert(0, sys.argv[1])
from lurescope.cli import main
assert main(sys.argv[2:]) == 0
assert not any(m.split('.')[0] == 'lurebench' for m in sys.modules)
"""
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-S", "-c", code, str(Path(__file__).resolve().parents[1]),
         *_args(root, "rates", pin)], cwd=tmp_path, capture_output=True, timeout=15, check=True,
    )
    assert json.loads(result.stdout)["status"] == "bytes_match"
