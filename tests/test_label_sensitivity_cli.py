"""CLI routing/privacy boundary, separate from independent report validation."""
import json
import sys
from types import SimpleNamespace

import pytest

from lurescope.cli import main


def install_validator(monkeypatch, validator):
    monkeypatch.setitem(sys.modules, "lurescope.label_sensitivity",
                        SimpleNamespace(validate_label_sensitivity_report=validator))


def test_inspection_reads_only_the_explicit_report(tmp_path, monkeypatch, capsys):
    path = tmp_path / "private-report.json"
    path.write_bytes(b'{"synthetic":"fixture"}')
    seen = []
    def inspect(raw):
        seen.append(raw)
        return {"status": "reported_unverified", "source_verified": False}
    install_validator(monkeypatch, inspect)
    assert main(["inspect-label-sensitivity", str(path)]) == 0
    assert seen == [path.read_bytes()]
    output = capsys.readouterr()
    assert json.loads(output.out) == {"status": "reported_unverified", "source_verified": False}
    assert str(path) not in output.out + output.err


@pytest.mark.parametrize("error", [ValueError, TypeError, RuntimeError])
def test_inspection_redacts_validator_failures(tmp_path, monkeypatch, capsys, error):
    path = tmp_path / "private-name.json"
    path.write_bytes(b"invalid fixture")
    def fail(raw):
        raise error("secret fixture name and text")
    install_validator(monkeypatch, fail)
    assert main(["inspect-label-sensitivity", str(path)]) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert "secret fixture" not in captured.err and str(path) not in captured.err


@pytest.mark.parametrize("kind", ["missing", "symlink", "directory", "oversize"])
def test_unsafe_or_unreadable_input_does_not_reach_parser(tmp_path, monkeypatch, capsys, kind):
    def forbidden(raw):
        pytest.fail("unsafe evidence reached parser")
    install_validator(monkeypatch, forbidden)
    path = tmp_path / "private-report"
    if kind == "symlink":
        target = tmp_path / "target"
        target.write_bytes(b"{}")
        path.symlink_to(target)
    elif kind == "directory":
        path.mkdir()
    elif kind == "oversize":
        with path.open("wb") as stream:
            stream.truncate(8 * 1024 * 1024 + 1)
    assert main(["inspect-label-sensitivity", str(path)]) == 2
    captured = capsys.readouterr()
    assert str(path) not in captured.out + captured.err
