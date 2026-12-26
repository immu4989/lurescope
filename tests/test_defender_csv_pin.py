"""Bind offline Defender imports to the exact approved CSV bytes."""

import hashlib
from codecs import BOM_UTF8

import pytest

from lurescope import defender
from lurescope.cli import main

FLAG = "--expected-csv-sha256"
CSV = (
    b"NetworkMessageId,ThreatTypes,DeliveryAction,DeliveryLocation\r\n"
    b"private-message-id,None,Delivered,Inbox\r\n"
)
PIN = hashlib.sha256(CSV).hexdigest()
# Same parsed rows, different source bytes.
STALE = hashlib.sha256(BOM_UTF8 + CSV).hexdigest()
BAD_PINS = [
    pytest.param(STALE, id="wrong-export"),
    pytest.param("", id="empty"),
    pytest.param("private-invalid-pin", id="malformed"),
    pytest.param("g" * 64, id="non-hex"),
    pytest.param(PIN.upper(), id="uppercase"),
    pytest.param(PIN[:-1], id="short"),
    pytest.param(PIN + "0", id="long"),
    pytest.param(PIN + "\n", id="trailing-newline"),
]


@pytest.fixture
def guarded_import(tmp_path, monkeypatch):
    export = tmp_path / "private-export.csv"
    export.write_bytes(CSV)
    messages = tmp_path / "private-mailbox"
    messages.mkdir()
    bundle = tmp_path / "private-output"

    def forbidden(*args, **kwargs):
        pytest.fail("unapproved CSV reached mailbox discovery, scoring or materialization")

    monkeypatch.setattr(defender, "discover_shadow_messages", forbidden)
    monkeypatch.setattr(defender, "materialize_shadow_discovery", forbidden)
    monkeypatch.setattr(defender.service, "_detector", forbidden)
    yield export, messages, bundle
    assert not bundle.exists()


@pytest.mark.parametrize("pin", BAD_PINS)
def test_import_rejects_bad_csv_pin_before_discovery(guarded_import, pin):
    export, messages, bundle = guarded_import
    with pytest.raises(ValueError) as exc:
        defender.import_defender_shadow(export, [messages], bundle, expected_csv_sha256=pin)
    for secret in ("private-", PIN, pin):
        if secret:
            assert secret not in str(exc.value)


def test_unpinned_errors_are_private(guarded_import, capsys):
    export, _, bundle = guarded_import
    export.unlink()
    _reject_cli(guarded_import, capsys)
    assert main(["defender", "report", str(bundle)]) == 2
    out, err = capsys.readouterr()
    assert not out and err and "private-" not in err and str(bundle.parent) not in err


def test_pin_checks_the_captured_export_not_a_separate_path_read(guarded_import, monkeypatch):
    export, messages, bundle = guarded_import
    export.write_bytes(BOM_UTF8 + CSV)
    captured = defender.load_defender_csv(export)
    export.write_bytes(CSV)
    monkeypatch.setattr(defender, "load_defender_csv", lambda path: captured)

    with pytest.raises(ValueError):
        defender.import_defender_shadow(export, [messages], bundle, expected_csv_sha256=PIN)


def _reject_cli(guarded_import, capsys, *options):
    export, messages, bundle = guarded_import
    args = ["defender", "import", str(export), str(messages), "--out", str(bundle)]

    assert main([*args, *options]) == 2
    out, err = capsys.readouterr()
    assert not out and err.strip()
    for secret in ("private-", str(export.parent), "Traceback", PIN, STALE, *options):
        if secret and secret != FLAG:
            assert secret not in err


@pytest.mark.parametrize("pin", BAD_PINS)
def test_cli_rejects_bad_pin_privately(guarded_import, capsys, pin):
    _reject_cli(guarded_import, capsys, FLAG, pin)


@pytest.mark.parametrize(
    "options",
    [
        pytest.param([FLAG], id="missing-value"),
        pytest.param(["--expect-csv-sha256", PIN], id="misspelled-option"),
        pytest.param(["--expected-csv-sha", PIN], id="abbreviated-option"),
        pytest.param([FLAG, PIN, f"{FLAG}={PIN}"], id="duplicate-valid"),
        pytest.param([FLAG, STALE, FLAG, PIN], id="conflicting-correct-last"),
        pytest.param([FLAG, PIN, FLAG, STALE], id="conflicting-correct-first"),
    ],
)
def test_cli_requires_one_value_if_pin_supplied(guarded_import, capsys, options):
    _reject_cli(guarded_import, capsys, *options)


@pytest.mark.parametrize("mode", ["keyword", "cli", "explicit-none"])
def test_import_retains_source_digest_and_pairing(tmp_path, capsys, mode):
    from test_defender import _fixture

    export, messages = _fixture(tmp_path)
    bundle = tmp_path / "paired-pilot"
    pin = hashlib.sha256(export.read_bytes()).hexdigest()
    if mode == "cli":
        args = ["defender", "import", str(export), str(messages), "--out", str(bundle)]
        assert main([*args, FLAG, pin]) == 0
        out, err = capsys.readouterr()
        assert "paired 2/3 messages" in out
        assert pin not in out + err and str(bundle) not in out + err
    else:
        result = defender.import_defender_shadow(
            export, [messages], bundle, expected_csv_sha256=None if mode == "explicit-none" else pin
        )
        assert result["run"].failed_count == 0

    record = defender.load_defender_import(bundle)
    assert record["source_csv_sha256"] == pin
    assert record["matched_message_count"] == record["matched_source_row_count"] == 2
    assert record["message_count"] == record["source_row_count"] == 3
