"""Pilot demos must not report success or expose exceptions on output failure."""

import os
import subprocess
import sys
from io import BytesIO, StringIO, TextIOWrapper
from pathlib import Path

import pytest

from scripts import run_pilot_comparison_demo as comparison
from scripts import run_replication_demo as replication

_ERROR = "Cannot write pilot demo output.\n"


@pytest.fixture(params=[(replication, []), (replication, ["--addendum"]), (comparison, []),
                        (replication, ["--help"])],
                ids=["replication", "addendum", "comparison", "help"])
def run_demo(request, monkeypatch):
    # Exercise the output path even when the installed producer lacks pilot support.
    demo, args = request.param
    monkeypatch.setattr(replication, "_supports_followup", lambda: True)
    monkeypatch.setattr(replication, "_supports_addendum", lambda: True)
    monkeypatch.setattr(comparison, "_supports_comparison", lambda: True)
    monkeypatch.setattr(demo, "_run", lambda root, **kwargs: {"synthetic": True})
    return lambda: demo.main(args)


@pytest.mark.parametrize("failure", ["absent", "closed", "short", "write", "flush"])
def test_stdout_failure_is_private(run_demo, failure, monkeypatch, capsys):
    class Output(StringIO):
        def write(self, text):
            if failure == "write":
                raise BrokenPipeError("PRIVATE write")
            return super().write(text[:-2] if failure == "short" else text)

        def flush(self):
            if failure == "flush":
                raise OSError("PRIVATE flush")
            super().flush()

    output = Output()
    if failure == "closed":
        output.close()
    with monkeypatch.context() as patch:
        patch.setattr(sys, "stdout", None if failure == "absent" else output)
        assert run_demo() == 2
    assert output.closed == (failure == "closed")
    assert capsys.readouterr().err == _ERROR


def test_short_binary_write_is_not_hidden_by_text_wrapper(run_demo, monkeypatch, capsys):
    class ShortBuffer(BytesIO):
        def write(self, data):
            return super().write(data[:-2])

    with TextIOWrapper(ShortBuffer(), encoding="utf-8") as output:
        with monkeypatch.context() as patch:
            patch.setattr(sys, "stdout", output)
            assert run_demo() == 2
        assert not output.closed
    assert capsys.readouterr().err == _ERROR


@pytest.mark.parametrize(("demo", "supports"), [
    (replication, replication._supports_followup),
    (comparison, comparison._supports_comparison),
], ids=["replication", "comparison"])
@pytest.mark.parametrize("flags", [(), ("-u",)], ids=["buffered", "unbuffered"])
def test_closed_pipe_exits_cleanly(demo, supports, flags):
    if not supports():
        pytest.skip("paired LureBench with pilot support required")
    # Close the reader before starting Python so even the first flush must fail.
    reader, writer = os.pipe()
    os.close(reader)
    with os.fdopen(writer, "wb") as pipe:
        result = subprocess.run(
            [sys.executable, "-B", *flags, "-m", demo.__name__],
            cwd=Path(__file__).resolve().parents[1],
            stdout=pipe, stderr=subprocess.PIPE, timeout=30,
        )
    assert result.returncode == 2
    assert result.stderr == _ERROR.encode()
