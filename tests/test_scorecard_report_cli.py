"""Offline scorecard-report CLI contract using only synthetic measurements."""

import hashlib
import json
import stat
from pathlib import Path
from unittest.mock import Mock

import pytest

from lurescope import cli
from lurescope.scorecard_metrics import MEASUREMENT_VERSION, clean_summary, summarize_attacked
from lurescope.scorecard_report_cli import main

CARD = Path("private-card.json")
OUTPUT = Path("private-report.html")
RAW = b'{ "name": "private-identifier" }\n'
PIN = hashlib.sha256(RAW).hexdigest()
HTML = "<p>Résumé</p>".encode()
LIMIT = 4 * 1024 * 1024
ARGS = (str(CARD), "--out", str(OUTPUT))


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    CARD.write_bytes(RAW)


@pytest.fixture
def renderer(monkeypatch):
    render = Mock(return_value=HTML)
    monkeypatch.setattr("lurescope.scorecard_report.render_card", render)
    return render


@pytest.mark.parametrize("show_names", [False, True])
def test_private_report_and_exact_receipt(capsys, show_names):
    _, row = clean_summary([0.9, None], 0.5)
    row["attacks"] = {"private-test": summarize_attacked([0.1], 0.5)}
    raw = (json.dumps({
        "measurement_version": MEASUREMENT_VERSION, "threshold": 0.5, "n_fraud": 2,
        "attacks": ["private-test"], "detectors": {"private-detector": row},
        "experiment": {"note": "private-metadata"},
    }) + "\n").encode()
    CARD.write_bytes(raw)
    pin = hashlib.sha256(raw).hexdigest()
    args = list(ARGS)
    if show_names:
        args = [str(CARD.absolute()), "--out", str(OUTPUT.absolute()),
                "--expected-sha256", pin, "--show-names"]
    assert cli.main(["scorecard-report", *args]) == 0
    out, err = capsys.readouterr()
    assert not err and "private-" not in out
    html = OUTPUT.read_bytes()
    assert html.startswith(b"<!doctype html>") and b"private-metadata" not in html
    for name in (b"private-test", b"private-detector"):
        assert (name in html) is show_names
    receipt = json.loads(out)
    assert receipt == {
        "schema": "lurescope-scorecard-report-v1",
        "source_sha256": pin,
        "html_sha256": hashlib.sha256(html).hexdigest(),
        "bytes": len(html),
        "show_names": show_names,
    }
    assert receipt["show_names"] is show_names
    assert stat.S_IMODE(OUTPUT.stat().st_mode) == 0o600
    assert CARD.read_bytes() == raw
    assert set(Path.cwd().iterdir()) == {CARD.absolute(), OUTPUT.absolute()}


def _reject(capsys, *args):
    assert main(list(args)) == 2
    out, err = capsys.readouterr()
    assert not out and err.strip()
    for marker in ("private-", "Traceback", str(Path.cwd()), PIN):
        assert marker not in err


@pytest.mark.parametrize("args", [
    (), (str(CARD),), ("--out", str(OUTPUT)), (*ARGS, str(CARD)),
    (*ARGS, "--out=private-other.html"), (*ARGS, "--show-names", "--show-names"),
    (*ARGS, "--expected-sha256", PIN, f"--expected-sha256={PIN}"),
    (*ARGS, "--expected-sha256", "0" * 64), (*ARGS, "--expected-sha256", PIN.upper()),
    (*ARGS, "--expected-sha256="), (*ARGS, "--expected-sha256", "private-pin"),
    (*ARGS, "--show-n"), (*ARGS, "--private-option"),
])
def test_invalid_arguments_do_not_render_or_publish(renderer, capsys, args):
    _reject(capsys, *args)
    renderer.assert_not_called()
    assert list(Path(".").iterdir()) == [CARD]


@pytest.mark.parametrize("raw", [
    b"", b"\xff", b"{", b'{"private-key": 1, "private-key": 2}', b'{"value": NaN}',
    b"1e999", b"[" * 129 + b"]" * 129, b"{}" + b" " * (LIMIT - 1),
], ids=["empty", "encoding", "syntax", "duplicate", "nan", "overflow", "deep", "oversize"])
def test_requires_bounded_strict_json(renderer, capsys, raw):
    CARD.write_bytes(raw)
    _reject(capsys, *ARGS)
    renderer.assert_not_called()
    assert not OUTPUT.exists()


def test_four_mib_inclusive_limits(renderer):
    CARD.write_bytes(RAW.ljust(LIMIT))
    renderer.return_value = HTML.ljust(LIMIT)
    assert main(ARGS) == 0
    assert OUTPUT.read_bytes() == renderer.return_value


def test_invalid_card_stays_private(capsys):
    _reject(capsys, *ARGS, "--show-names")
    assert not OUTPUT.exists()


def test_render_failure_or_invalid_size_stays_private(renderer, capsys):
    for html in (b"", b"x" * (LIMIT + 1)):
        renderer.return_value = html
        _reject(capsys, *ARGS)
        assert not OUTPUT.exists()
    renderer.side_effect = RuntimeError("private-identifier")
    _reject(capsys, *ARGS, "--show-names")
    assert not OUTPUT.exists()


def test_post_link_failure_warns_without_exposing_or_removing_output(renderer, capsys, monkeypatch):
    def unavailable(*args, **kwargs):
        raise OSError("private-verification-path")

    monkeypatch.setattr("lurescope.audit_io.read_regular_file", unavailable)
    assert main([*ARGS, "--show-names"]) == 2
    out, err = capsys.readouterr()
    assert not out and "file may remain" in err and "private-" not in err
    assert OUTPUT.read_bytes() == HTML
    assert stat.S_IMODE(OUTPUT.stat().st_mode) == 0o600


def test_source_is_rechecked_even_without_pin(renderer, capsys):
    def change_source(card, *, show_names):
        CARD.write_bytes(RAW.replace(b"private", b"changed"))
        return HTML

    renderer.side_effect = change_source
    _reject(capsys, *ARGS)
    renderer.assert_called_once()
    assert not OUTPUT.exists()


@pytest.mark.parametrize("name", [
    "private-card.JSON", "private-card.txt", "private:name.json", "private-\nname.json",
    "private-card.json/", "private-dir/../private-card.json", r"\\private-host.json",
])
def test_unsafe_source_path(renderer, capsys, name):
    Path("private-dir").mkdir()
    Path(name).write_bytes(RAW)
    _reject(capsys, name, "--out", str(OUTPUT))
    renderer.assert_not_called()
    assert not OUTPUT.exists()


@pytest.mark.parametrize("name", [
    "private-report.HTML", "private-report.htm", "private:name.html", "private-\nname.html",
    "private-report.html/", "private-dir/../private-report.html", r"\\private-host.html",
])
def test_unsafe_output_path(renderer, capsys, name):
    Path("private-dir").mkdir()
    _reject(capsys, str(CARD), "--out", name)
    assert not Path(name).exists()


def test_refuses_existing_output_and_symlinks(renderer, capsys):
    OUTPUT.write_bytes(b"private-original")
    _reject(capsys, *ARGS)
    assert OUTPUT.read_bytes() == b"private-original"
    alias = Path("private-alias.json")
    alias.symlink_to(CARD)
    link = Path("private-alias.html")
    link.symlink_to("private-missing.html")
    _reject(capsys, str(alias), "--out", "private-new.html")
    _reject(capsys, str(CARD), "--out", str(link))
    assert link.is_symlink() and not link.exists()
    assert not Path("private-new.html").exists()


def test_refuses_symlinked_ancestors_in_both_paths(renderer, capsys):
    nested = Path("private-dir/nested")
    nested.mkdir(parents=True)
    (nested / CARD).write_bytes(RAW)
    alias = Path("private-alias")
    alias.symlink_to(nested.parent, target_is_directory=True)
    _reject(capsys, str(alias / "nested" / CARD), "--out", str(OUTPUT))
    _reject(capsys, str(CARD), "--out", str(alias / "nested" / OUTPUT))
    assert not OUTPUT.exists() and not (nested / OUTPUT).exists()


def test_output_ancestor_is_rechecked_after_render(renderer, capsys):
    nested = Path("private-dir/nested")
    nested.mkdir(parents=True)

    def redirect(card, *, show_names):
        nested.parent.rename("private-moved")
        nested.parent.symlink_to("private-moved", target_is_directory=True)
        return HTML

    renderer.side_effect = redirect
    _reject(capsys, str(CARD), "--out", str(nested / OUTPUT))
    renderer.assert_called_once()
    assert not (nested / OUTPUT).exists()
