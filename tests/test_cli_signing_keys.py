"""CLI private-key input must not bypass the common evidence file boundary."""

import ast
import os
from pathlib import Path

import pytest

import lurescope.cli as cli


def test_no_key_is_optional_but_empty_path_is_not_unsigned_fallback():
    assert cli._read_signing_key(None) is None
    with pytest.raises(ValueError):
        cli._read_signing_key("")


def test_private_regular_key_read_and_oversize_rejection(tmp_path):
    path = tmp_path / "synthetic-key.pem"
    path.write_bytes(b"synthetic test bytes, not a real credential")
    path.chmod(0o600)
    assert cli._read_signing_key(str(path)) == path.read_bytes()
    with path.open("wb") as stream:
        stream.truncate(64 * 1024 + 1)
    with pytest.raises(ValueError, match="bounded size"):
        cli._read_signing_key(str(path))


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission checks")
@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644, 0o660])
def test_exposed_private_keys_rejected_before_content_read(tmp_path, monkeypatch, mode):
    path = tmp_path / "synthetic-key.pem"
    path.write_bytes(b"synthetic")
    path.chmod(mode)
    monkeypatch.setattr(os, "fdopen", lambda *a: pytest.fail("key read before permission check"))
    with pytest.raises(ValueError, match="group or world"):
        cli._read_signing_key(str(path))


def test_symlink_key_rejected(tmp_path):
    path = tmp_path / "synthetic-key.pem"
    path.write_bytes(b"synthetic")
    path.chmod(0o600)
    link = tmp_path / "key-link.pem"
    link.symlink_to(path)
    with pytest.raises(ValueError, match="non-symlink"):
        cli._read_signing_key(str(link))


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFO")
def test_fifo_key_rejected_without_waiting(tmp_path):
    path = tmp_path / "key.fifo"
    os.mkfifo(path)
    with pytest.raises(ValueError, match="regular"):
        cli._read_signing_key(str(path))


def test_cli_has_no_direct_private_key_read_bytes_calls():
    tree = ast.parse(Path(cli.__file__).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "read_bytes":
                assert not any(isinstance(child, ast.Attribute)
                               and child.attr in {"signing_key", "registry_signing_key"}
                               for child in ast.walk(node))


def test_cli_has_no_direct_public_key_read_bytes_calls():
    tree = ast.parse(Path(cli.__file__).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "read_bytes":
                assert not any(isinstance(child, ast.Attribute)
                               and child.attr.endswith("public_key")
                               for child in ast.walk(node))
    for node in ast.walk(tree):
        if isinstance(node, ast.ListComp) and any(
            isinstance(child, ast.Attribute) and child.attr.endswith("public_key")
            for child in ast.walk(node)
        ):
            assert not any(isinstance(child, ast.Attribute) and child.attr == "read_bytes"
                           for child in ast.walk(node))


@pytest.mark.parametrize("command", ["receipt", "monitor", "key-id"])
def test_public_key_cli_bounds_before_unbounded_content_read(
    tmp_path, monkeypatch, capsys, command,
):
    key = tmp_path / "synthetic-large-key.pem"
    key.write_bytes(b" " * (64 * 1024 + 1))
    out = tmp_path / "output"
    arguments = {
        "receipt": ["lureeval", "verify", str(tmp_path / "missing.json"), "--public-key", str(key)],
        "monitor": ["monitor", "init", "--out", str(out), "--signer-public-key", str(key)],
        "key-id": ["attest", "key-id", str(key)],
    }
    original = Path.read_bytes

    def forbidden(path):
        if path == key:
            pytest.fail("unbounded public-key read")
        return original(path)

    monkeypatch.setattr(Path, "read_bytes", forbidden)
    assert cli.main(arguments[command]) == 2
    assert "bounded size" in capsys.readouterr().err
    assert not out.exists()


def test_public_key_allows_public_permissions_and_exact_size_limit(tmp_path, monkeypatch):
    assert cli._read_public_key(None) is None
    key = tmp_path / "public.pem"
    raw = b"x" * (64 * 1024)
    key.write_bytes(raw)
    key.chmod(0o644)
    assert cli._read_public_key(str(key)) == raw
    key.write_bytes(raw + b"x")
    monkeypatch.setattr(os, "fdopen", lambda *a: pytest.fail("oversized public key read"))
    with pytest.raises(ValueError, match="bounded size"):
        cli._read_public_key(str(key))


@pytest.mark.parametrize("kind", ["empty", "directory", "symlink", "parent_symlink", "fifo"])
def test_public_key_refuses_nonregular_or_empty_inputs(tmp_path, kind):
    path = tmp_path / "public.pem"
    if kind == "empty":
        path.write_bytes(b"")
    elif kind == "directory":
        path.mkdir()
    elif kind == "symlink":
        target = tmp_path / "target.pem"
        target.write_bytes(b"synthetic")
        path.symlink_to(target)
    elif kind == "parent_symlink":
        directory = tmp_path / "directory"
        directory.mkdir()
        (directory / "public.pem").write_bytes(b"synthetic")
        path.symlink_to(directory, target_is_directory=True)
        path = path / "public.pem"
    else:
        if not hasattr(os, "mkfifo"):
            pytest.skip("POSIX FIFO")
        os.mkfifo(path)
    with pytest.raises(ValueError):
        cli._read_public_key(str(path))


@pytest.mark.parametrize("kind", ["oversized", "symlink", "fifo"])
def test_attest_parameter_commitment_uses_bounded_regular_input(tmp_path, monkeypatch, kind):
    from lurescope.permit import MAX_ARTIFACT_BYTES

    source = tmp_path / "parameters.json"
    if kind == "oversized":
        with source.open("wb") as stream:
            stream.truncate(MAX_ARTIFACT_BYTES + 1)
    elif kind == "symlink":
        target = tmp_path / "target.json"
        target.write_text("{}")
        source.symlink_to(target)
    else:
        if not hasattr(os, "mkfifo"):
            pytest.skip("POSIX FIFO")
        os.mkfifo(source)
    original = Path.read_bytes

    def forbidden(path):
        if path == source:
            pytest.fail("unbounded parameter commitment read")
        return original(path)

    monkeypatch.setattr(Path, "read_bytes", forbidden)
    assert cli.main(["attest", "commit-external-parameters", str(source)]) == 2


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission checks")
def test_proof_cli_rejects_exposed_key_without_creating_output(tmp_path, capsys):
    source = tmp_path / "synthetic.eml"
    source.write_bytes(b"Subject: Synthetic test\n\nTest message.")
    key = tmp_path / "synthetic.pem"
    key.write_bytes(b"synthetic")
    key.chmod(0o644)
    output = tmp_path / "proof.json"
    assert cli.main(["proof", str(source), "--out", str(output), "--signing-key", str(key)]) == 2
    assert "group or world" in capsys.readouterr().err
    assert not output.exists()
