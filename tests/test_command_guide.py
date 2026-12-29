"""Public command discovery must stay in sync with LureScope's first-token dispatch."""

import ast
import inspect
import json
import sys
from itertools import groupby
from operator import itemgetter
from pathlib import Path
from unittest.mock import Mock

import pytest

from lurescope import cli


def _run(capsys, *argv, status=0):
    try:
        code = cli.main(list(argv))
    except SystemExit as exc:  # argparse help and parse errors
        code = exc.code
    out, err = capsys.readouterr()
    assert code == status, (out, err)
    if status == 2:
        assert not out and err.strip()
        return err
    assert out.strip() and not err
    return out


def _unique_fields(pairs):
    fields = dict(pairs)
    assert len(fields) == len(pairs)
    return fields


def _rows(capsys, *args, status=0):
    raw = _run(capsys, "commands", *args, "--json", status=status)
    doc = json.loads(raw, object_pairs_hook=_unique_fields)
    rows = doc["commands"]
    assert doc == {"schema": "lure-command-guide-v1", "tool": "lurescope", "commands": rows}
    assert isinstance(rows, list)
    for row in rows:
        assert set(row) == {"name", "group", "summary"}
        assert all(isinstance(value, str) and value.strip() for value in row.values())
    assert len({row["name"] for row in rows}) == len(rows)
    assert rows == sorted(rows, key=itemgetter("group", "name"))
    return rows


def test_index_matches_explicit_dispatch_exactly_once(capsys):
    names = []
    for node in ast.walk(ast.parse(inspect.getsource(cli.main))):
        if not isinstance(node, ast.Compare) or ast.unparse(node.left) != "args[0]":
            continue
        value = ast.literal_eval(node.comparators[0])
        if isinstance(node.ops[0], ast.Eq):
            names.append(value)
        elif isinstance(node.ops[0], ast.In):
            names.extend(value)

    assert "commands" in names
    assert len(names) == len(set(names))
    assert sorted(row["name"] for row in _rows(capsys)) == sorted(names)


@pytest.mark.parametrize("args", [(), ("--find", "ReFeRrAl"), ("--find", "MiSSeD-fRauD  AuDiT")])
def test_plain_groups_and_summaries_match_deterministic_json(capsys, args):
    raw = _run(capsys, "commands", *args, "--json")
    assert _run(capsys, "commands", "--json", *args) == raw
    text = _run(capsys, "commands", *args)
    assert _run(capsys, "commands", *args) == text
    hints, _, listing = text.partition("\n\n")
    assert "--help" in hints and "\x1b" not in text
    if args:
        assert args[-1] not in raw + text

    # Ignore padding and wrapping, including summaries below long command names.
    expected = []
    for group, rows in groupby(_rows(capsys, *args), key=itemgetter("group")):
        expected.append(group)
        for row in rows:
            expected.extend((row["name"], row["summary"]))
    assert expected and listing.split() == " ".join(expected).split()


@pytest.mark.parametrize("query,required", [
    ("audit missed fraud", "audit-unrouted"),
    ("compare labels", "shadow"),
    ("offline triage", "triage"),
    ("email", "inbox"),
    ("export sarif", "runtime"),
    ("export sarif", "revoke"),
    ("export sarif", "identity"),
    ("export sarif", "mandate"),
    ("referral", "referral-shift"),
    ("payment dollars", "payment-exposure"),
    ("payment review budget", "payment-exposure"),
    ("payment burden", "payment-exposure"),
    ("payment partial", "payment-followup"),
    ("pilot replication", "pilot-attempt"),
    ("pilot compatibility", "check-compatibility"),
    ("pilot preflight", "check-compatibility"),
    ("payment gaps", "reconcile-payments"),
    ("offline", "commands"),
    ("print scorecard", "scorecard-report"),
])
def test_task_search_returns_all_visible_hits_and_synonyms(capsys, query, required):
    rows = _rows(capsys)
    hits = _rows(capsys, "--find", query)
    assert required in {row["name"] for row in hits}
    assert all(hit in rows for hit in hits)
    for row in rows:
        visible = " ".join(row.values()).lower()
        if all(term in visible for term in query.split()):
            assert row in hits


def test_pilot_search_distinguishes_diagnostics_from_recording_attempts(capsys):
    diagnostic = _rows(capsys, "--find", "pilot diagnostics")[0]
    assert diagnostic["name"] == "check-compatibility"
    assert "--pilot" in diagnostic["summary"]
    assert _rows(capsys, "--find", "pilot replication")[0]["name"] == "pilot-attempt"


def test_terms_are_case_insensitive_substrings_combined_with_and(capsys):
    audit = _rows(capsys, "--find", "UDIT")
    missed = _rows(capsys, "--find", "iSSeD")
    both = _rows(capsys, "--find", "  iSSeD--  uDiT  ")
    assert both == [row for row in audit if row in missed]
    assert "audit-unrouted" in {row["name"] for row in both}
    assert both != audit and both != missed


def test_group_and_summary_are_searchable(capsys):
    row = next(row for row in _rows(capsys) if row["name"] == "commands")
    for field in ("group", "summary"):
        words = row[field].lower().split()
        terms = (word for word in words if word.isalpha() and word not in row["name"])
        term = max(terms, key=len)
        assert row in _rows(capsys, "--find", term)


def test_no_match_at_length_limit_is_private_and_distinct_from_invalid_input(capsys):
    query = "audit PrivateQuery918".ljust(100)
    text = _run(capsys, "commands", "--find", query, status=1)
    assert "match" in text.lower() and "privatequery" not in text.lower()
    assert _rows(capsys, "--find", query, status=1) == []


@pytest.mark.parametrize("args", [
    ("--help", "--jso"), ("--help", "--help"), ("--json", "-h"),
    ("-hh",), ("-hh", "--fin", "PrivateQuery918"),
    ("--find",), ("--find", "--json"), ("--find", ""), ("--find", "   "), ("--find", " - - "),
    ("--find", "PrivateQuery918".ljust(101)), ("--find", "PrivateQuery918\tword"),
    ("--find", "PrivateQuery918\n"), ("--find", "PrivateQuery918_abc"),
    ("--find", "PrivateQuery918é"), ("--find", "PrivateQuery918K"),
    ("--find", "PrivateQuery918９"), ("--json", "--find", "/private/PrivateQuery918.eml"),
    ("--find", "audit", "PrivateQuery918"), ("--find", "PrivateQuery918", "--find", "offline"),
    ("--find", "offline", "--find=PrivateQuery918"), ("--json", "--json"),
    ("--json=PrivateQuery918",), ("--fin", "PrivateQuery918"), ("--jso",), ("--hel",),
    ("--PrivateQuery918",), ("PrivateQuery918",),
])
def test_invalid_arguments_are_redacted(capsys, args):
    error = _run(capsys, "commands", *args, status=2)
    for marker in ("privatequery", "/private/", "traceback", str(Path.cwd()).lower()):
        assert marker not in error.lower()


def test_root_and_guide_help(capsys):
    root = _run(capsys, "--help")
    assert "lurescope commands --find " in root
    for flag in ("--host", "--port", "--reload"):
        assert root.index("commands --find") < root.rindex(flag)
    guide = _run(capsys, "commands", "--help")
    assert "lurescope commands" in guide and "--find" in guide and "--json" in guide


@pytest.mark.parametrize("args,host,port,reload", [
    ([], "127.0.0.1", 8000, False),
    (["--host", "localhost", "--port", "8765", "--reload"], "localhost", 8765, True),
])
def test_no_command_still_serves(monkeypatch, args, host, port, reload):
    server = Mock(spec=["run"])
    monkeypatch.setitem(sys.modules, "uvicorn", server)
    assert cli.main(args) == 0
    server.run.assert_called_once_with("lurescope.app:app", host=host, port=port, reload=reload)
