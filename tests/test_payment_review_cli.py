"""Opt-in review bounds and private worklists on synthetic payment registers."""

import hashlib
import json
import re
import stat
from pathlib import Path
from unittest.mock import Mock

import pytest

from lurescope import cli, payment_exposure, payment_exposure_cli

SOURCE = Path("private-register.json")
OUTPUT = Path("private-review.json")
CELLS = Path("private-cells.json")
A, B, C, D, E = (digit * 32 for digit in "abcde")
RAW = json.dumps({
    "schema": "lurescope-payment-register-v1",
    "payments": [
        {"id": A, "usd_cents": 40, "baseline": "referred",
         "candidate": "not_referred", "label": "unresolved"},
        {"id": C, "usd_cents": 20, "baseline": "unknown",
         "candidate": "unknown", "label": "fraud"},
        {"id": E, "usd_cents": 5000, "baseline": "unknown",
         "candidate": "unknown", "label": "benign"},
        {"id": B, "usd_cents": 20, "baseline": "unknown",
         "candidate": "unknown", "label": "unresolved"},
        {"id": D, "usd_cents": 100, "baseline": "not_referred",
         "candidate": "unknown", "label": "fraud"},
    ],
}, indent=2).encode()
PIN = hashlib.sha256(RAW).hexdigest()
ARGS = [str(SOURCE), "--expected-sha256", PIN]
BUDGET = ["--review-budget", "2"]
SAVE = ["--review-list-out", str(OUTPUT)]
EXPORT = ["--cells-out", str(CELLS)]
LIMIT = 512 * 1024


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    monkeypatch.chdir(tmp_path)
    SOURCE.touch(mode=0o600)
    SOURCE.write_bytes(RAW)


def _encode(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _report(capsys, *args):
    assert cli.main(["payment-exposure", *args]) == 0
    out, err = capsys.readouterr()
    assert not err
    for marker in (A, B, C, D, E, PIN, "private-", str(Path.cwd())):
        assert marker not in out
    return json.loads(out)


def _reject(capsys, *args):
    assert cli.main(["payment-exposure", *args]) == 2
    out, err = capsys.readouterr()
    assert not out and err.strip()
    assert not re.search(r"[0-9a-fA-F]{32}", err)
    for marker in ("private-", str(Path.cwd()), "Traceback"):
        assert marker not in err


def _exact(payments, cents):
    return {"payments": {"low": payments, "high": payments},
            "usd_cents": {"low": cents, "high": cents}}


def _worklist(budget, ids, pin=PIN):
    return _encode({
        "schema": "lurescope-payment-review-list-v1",
        "register_sha256": pin, "budget": budget, "ids": ids,
    })


def test_default_receipt_has_only_the_original_fields(capsys):
    cells, report = payment_exposure.payment_exposure(json.loads(RAW))
    assert _report(capsys, *ARGS) == {
        **report, "cells_sha256": hashlib.sha256(_encode(cells)).hexdigest(),
    }
    assert list(Path(".").iterdir()) == [SOURCE]


# B and C each remove two counts; D removes only one but the most cents.
# At 40 cents each, B and C precede A by width, then B precedes C by ID.
@pytest.mark.parametrize(("budget", "payments", "cents", "ids"), [
    (0, 0, 0, []), (1, 2, 100, [D]), (2, 4, 140, [D, B]),
    (3, 5, 180, [D, B, C]), (10000, 6, 220, [D, B, C, A]),
])
def test_review_is_additive_and_ids_only_go_to_private_file(capsys, budget, payments, cents, ids):
    default = _report(capsys, *ARGS)
    summary = _report(capsys, *ARGS, "--review-budget", str(budget))
    assert summary == {**default, "review": {
        "schema": "lure-payment-review-v1", "basis": "register",
        "budget": budget, "informative": 4, "selected": len(ids),
        "initial_width": {"payments": 6, "usd_cents": 220},
        "best_reduction": _exact(payments, cents),
        "remaining_width": _exact(6 - payments, 220 - cents),
    }}
    assert list(Path(".").iterdir()) == [SOURCE]
    receipt = _report(capsys, *ARGS, f"--review-list-out={OUTPUT.absolute()}",
                      f"--review-budget={budget}")
    raw = _worklist(budget, ids)
    assert OUTPUT.read_bytes() == raw
    assert receipt == {**summary, "review_list_sha256": hashlib.sha256(raw).hexdigest()}
    info = OUTPUT.lstat()
    assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
    assert info.st_nlink == 1
    assert SOURCE.read_bytes() == RAW
    assert set(Path(".").iterdir()) == {SOURCE, OUTPUT}


@pytest.mark.parametrize("target", ["-3", "3", "4"])
def test_review_is_unconditional_and_cells_unchanged_even_if_infeasible(capsys, target):
    options = ["--missed-change", target]
    original = Path("private-original.json")
    tradeoff = _report(capsys, *ARGS, *options, "--cells-out", str(original))
    assert tradeoff["tradeoff"]["feasible"] is (target != "4")
    review = _report(capsys, *ARGS, *BUDGET)["review"]
    combined = _report(capsys, *ARGS, *options, *BUDGET, *EXPORT)
    assert combined == {**tradeoff, "review": review}
    assert CELLS.read_bytes() == original.read_bytes()
    assert combined["cells_sha256"] == hashlib.sha256(CELLS.read_bytes()).hexdigest()
    receipt = _report(capsys, *ARGS, *BUDGET, *SAVE, *options)
    raw = _worklist(2, [D, B])
    assert OUTPUT.read_bytes() == raw
    assert receipt == {**combined, "review_list_sha256": hashlib.sha256(raw).hexdigest()}


def test_help_must_stand_alone(capsys):
    with pytest.raises(SystemExit) as exited:
        cli.main(["payment-exposure", "--help"])
    assert exited.value.code == 0
    out, err = capsys.readouterr()
    assert not err and "--review-budget" in out and "--review-list-out" in out
    _reject(capsys, *ARGS, *BUDGET, *SAVE, "--help")
    assert list(Path(".").iterdir()) == [SOURCE]


@pytest.mark.parametrize("value", [
    "", "+1", "-1", "-0", "00", "01", " 1", "1 ", "1\n", "1.0", "1e0", "1_0",
    "１", "1٢", "10001", "private-value",
])
def test_budget_must_be_canonical_and_bounded_before_export(capsys, value):
    _reject(capsys, *ARGS, *EXPORT, "--review-budget", value)
    assert list(Path(".").iterdir()) == [SOURCE]


@pytest.mark.parametrize("options", [
    ["--review-budget"], ["--review-budget="], ["--review-budge", "2"],
    ["--review-budget=0", *BUDGET], [*BUDGET, "--review-budget=2"],
    SAVE, [*SAVE, "--missed-change=1"], [*BUDGET, "--review-list-out"],
    [*BUDGET, "--review-list-out="], [*BUDGET, "--review-list-o", str(OUTPUT)],
    [*BUDGET, *SAVE, "--review-list-out=private-other.json"],
    [*BUDGET, *SAVE, *EXPORT], [*EXPORT, "--review-budget=0", *SAVE],
])
def test_missing_abbreviated_duplicate_or_conflicting_options(capsys, options):
    _reject(capsys, *ARGS, *options)
    assert list(Path(".").iterdir()) == [SOURCE]


def test_list_requires_exact_lowercase_pin_before_decoding(capsys, monkeypatch):
    decode = Mock()
    monkeypatch.setattr(payment_exposure_cli, "strict_json_loads", decode)
    _reject(capsys, str(SOURCE), *BUDGET, *SAVE)
    _reject(capsys, *ARGS[:-1], PIN.upper(), *BUDGET, *SAVE)
    SOURCE.write_bytes(RAW + b"\n")
    _reject(capsys, *ARGS, *BUDGET, *SAVE)
    decode.assert_not_called()
    assert list(Path(".").iterdir()) == [SOURCE]


@pytest.mark.parametrize("raw", [
    RAW.replace(A.encode(), B.encode()), b'{"payments":[],' + RAW[1:],
], ids=["duplicate-id", "duplicate-key"])
def test_even_pinned_invalid_register_cannot_produce_a_list(capsys, raw):
    SOURCE.write_bytes(raw)
    _reject(capsys, *ARGS[:-1], hashlib.sha256(raw).hexdigest(), *BUDGET, *SAVE)
    assert list(Path(".").iterdir()) == [SOURCE]


@pytest.mark.parametrize("name", [
    "private-review.JSON", "private-review.txt", "private-review.json/",
    "private:name.json", "private-\nname.json", r"\\private-host.json",
    "private-dir/../private-review.json", "private-missing/private-review.json", str(SOURCE),
])
def test_worklist_must_be_a_new_local_json_file(capsys, name):
    directory = Path("private-dir")
    directory.mkdir(mode=0o700)
    _reject(capsys, *ARGS, *BUDGET, "--review-list-out", name)
    assert set(Path(".").rglob("*")) == {SOURCE, directory}
    assert SOURCE.read_bytes() == RAW


@pytest.mark.parametrize("problem", ["permissions", "link", "ancestor"])
def test_worklist_requires_private_parent_and_no_symlinks(capsys, monkeypatch, problem):
    directory = Path("private-dir/nested")
    directory.mkdir(mode=0o700, parents=True)
    if problem == "permissions":
        directory.chmod(0o750)
    else:
        link = directory if problem == "link" else directory.parent
        target = link.rename("private-real")
        link.symlink_to(target.absolute(), target_is_directory=True)
    decode = Mock()
    monkeypatch.setattr(payment_exposure_cli, "strict_json_loads", decode)
    _reject(capsys, *ARGS, *BUDGET, "--review-list-out", str(directory / OUTPUT))
    decode.assert_not_called()
    assert not (directory / OUTPUT).exists()


@pytest.mark.parametrize("problem", ["permissions", "hardlink", "symlink"])
def test_worklist_still_requires_a_private_single_link_register(capsys, problem):
    alias = Path("private-alias.json")
    if problem == "permissions":
        SOURCE.chmod(0o640)
    elif problem == "hardlink":
        alias.hardlink_to(SOURCE)
    else:
        SOURCE.rename(alias)
        SOURCE.symlink_to(alias)
    _reject(capsys, *ARGS, *BUDGET, *SAVE)
    assert not OUTPUT.exists()


@pytest.mark.parametrize("kind", ["existing", "hardlink", "symlink", "dangling"])
def test_worklist_never_overwrites_or_follows_links(capsys, kind):
    original = Path("private-original.json")
    if kind != "dangling":
        original.touch(mode=0o600)
        original.write_bytes(b"private-original")
    if kind == "existing":
        original.rename(OUTPUT)
    elif kind == "hardlink":
        OUTPUT.hardlink_to(original)
    else:
        OUTPUT.symlink_to(original)
    before = OUTPUT.lstat()
    _reject(capsys, *ARGS, *BUDGET, *SAVE)
    assert OUTPUT.lstat().st_ino == before.st_ino
    if kind == "dangling":
        assert OUTPUT.is_symlink() and not original.exists()
    else:
        assert OUTPUT.read_bytes() == b"private-original"


@pytest.mark.parametrize("change", ["register", "directory"])
def test_rechecks_register_and_destination_after_ranking(capsys, monkeypatch, change):
    from lurescope import payment_review

    directory = Path("private-dir")
    directory.mkdir(mode=0o700)
    rank = payment_review.review_list

    def change_after_ranking(*args, **kwargs):
        result = rank(*args, **kwargs)
        if change == "register":
            SOURCE.write_bytes(RAW + b" ")
        else:
            directory.chmod(0o750)
        return result

    changed = Mock(side_effect=change_after_ranking)
    monkeypatch.setattr(payment_review, "review_list", changed)
    _reject(capsys, *ARGS, *BUDGET, "--review-list-out", str(directory / OUTPUT))
    changed.assert_called_once()
    assert not list(directory.iterdir())


def test_worklist_can_exceed_aggregate_limit_with_all_ten_thousand_ids(capsys):
    ids = [f"{i:032x}" for i in range(10000)]
    row = json.loads(RAW)["payments"][0]
    raw = _encode({
        "schema": "lurescope-payment-register-v1",
        "payments": [{**row, "id": token} for token in reversed(ids)],
    })
    SOURCE.write_bytes(raw)
    pin = hashlib.sha256(raw).hexdigest()
    report = _report(capsys, *ARGS[:-1], pin, "--review-budget=10000", *SAVE)
    payload = _worklist(10000, ids, pin)
    assert 16 * 1024 < len(payload) <= LIMIT
    assert OUTPUT.read_bytes() == payload
    assert report["review"]["selected"] == 10000
    assert report["review_list_sha256"] == hashlib.sha256(payload).hexdigest()


@pytest.mark.parametrize(("schema", "limit"), [
    ("lurescope-payment-review-list-v1", LIMIT),
    ("lure-payment-cells-v1", 16 * 1024),
    ("lure-payment-exposure-v1", 16 * 1024),
])
def test_size_checks_precede_worklist_publication(capsys, monkeypatch, schema, limit):
    def oversize(data):
        raw = _encode(data)
        return raw.ljust(limit + 1) if data["schema"] == schema else raw

    publish = Mock()
    monkeypatch.setattr(payment_exposure_cli, "_encode", oversize)
    monkeypatch.setattr(payment_exposure_cli, "_publish", publish)
    _reject(capsys, *ARGS, *BUDGET, *SAVE)
    publish.assert_not_called()
    assert list(Path(".").iterdir()) == [SOURCE]


def test_competing_writer_wins_without_disclosing_a_receipt(capsys, monkeypatch):
    publish = payment_exposure_cli._publish

    def competing_writer(path, raw, **kwargs):
        path.write_bytes(b"private-original")
        publish(path, raw, **kwargs)

    monkeypatch.setattr(payment_exposure_cli, "_publish", competing_writer)
    _reject(capsys, *ARGS, *BUDGET, *SAVE)
    assert OUTPUT.read_bytes() == b"private-original"
    assert set(Path(".").iterdir()) == {SOURCE, OUTPUT}


def test_failed_write_leaves_no_list_or_staging_file(capsys, monkeypatch):
    fail = Mock(side_effect=OSError("private-write " + D))
    monkeypatch.setattr("lurescope.audit_io.os.fsync", fail)
    _reject(capsys, *ARGS, *BUDGET, *SAVE)
    fail.assert_called_once()
    assert list(Path(".").iterdir()) == [SOURCE]
    assert SOURCE.read_bytes() == RAW


def test_failed_readback_withholds_receipt_but_preserves_private_list(capsys, monkeypatch):
    fail = Mock(side_effect=OSError("private-read " + PIN))
    monkeypatch.setattr("lurescope.audit_io.read_regular_file", fail)
    _reject(capsys, *ARGS, *BUDGET, *SAVE)
    fail.assert_called_once_with(OUTPUT, maximum=LIMIT, private=True, allow_empty=False)
    assert OUTPUT.read_bytes() == _worklist(2, [D, B])
    assert stat.S_IMODE(OUTPUT.lstat().st_mode) == 0o600
    assert set(Path(".").iterdir()) == {SOURCE, OUTPUT}
