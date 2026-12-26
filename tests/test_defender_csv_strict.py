"""Strict parsing of synthetic offline Defender EmailEvents exports."""

import csv
import hashlib
from codecs import BOM_UTF8
from pathlib import Path

import pytest

from lurescope.defender import MAX_CSV_FIELD_BYTES, load_defender_csv

_REQUIRED = b"NetworkMessageId,ThreatTypes,DeliveryAction,DeliveryLocation"
_HEADER = _REQUIRED + b",UserLevelAction,Subject"
_BENIGN = b"first,,Delivered,Inbox/Folder,,"


def _export(tmp_path: Path, payload: bytes) -> Path:
    # DictWriter would pad missing cells and hide truncation.
    path = tmp_path / "EmailEvents.csv"
    path.write_bytes(payload)
    return path


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("bom", [b"", BOM_UTF8], ids=["utf8", "utf8-bom"])
def test_complete_empty_cells_and_quoted_subjects(tmp_path, newline, bom):
    quoted = b'second,"",Delivered,Inbox/Folder,"","Team, ""update""' + newline + b'continued"'
    payload = bom + newline.join([_HEADER, _BENIGN, quoted, b"third,,,,,", b""])

    parsed = load_defender_csv(_export(tmp_path, payload))

    assert parsed.source_sha256 == hashlib.sha256(payload).hexdigest()
    assert [event.identifiers for event in parsed.events] == [
        ("network:first",),
        ("network:second",),
        ("network:third",),
    ]
    assert all(event.signals == () for event in parsed.events)


@pytest.mark.parametrize(
    ("header", "row"),
    [
        pytest.param(_HEADER, b"second", id="only-identifier-at-eof"),
        pytest.param(_REQUIRED, b"second,,Delivered\n", id="missing-delivery-location"),
        pytest.param(_HEADER, b"second,,Delivered,Inbox/Folder\n", id="missing-optional-cells"),
        pytest.param(_HEADER, b"second,,Delivered,Inbox/Folder,", id="missing-ignored-subject"),
        pytest.param(
            _REQUIRED + b",UserLevelAction",
            b"second,,Delivered,Inbox/Folder",
            id="missing-user-action-at-eof",
        ),
    ],
)
def test_short_row_is_not_treated_as_an_empty_cell(tmp_path, header, row):
    path = _export(tmp_path, header + b"\n" + row)
    with pytest.raises(ValueError, match="Defender CSV row 2 has fewer fields"):
        load_defender_csv(path)


def test_short_row_rejects_entire_export_even_after_valid_row(tmp_path):
    path = _export(tmp_path, b"\r\n".join([_HEADER, _BENIGN, b"second,,Delivered,Inbox,,", b""]))
    assert len(load_defender_csv(path).events) == 2
    path = _export(tmp_path, b"\r\n".join([_HEADER, _BENIGN, b"second,,Delivered,Inbox,", b""]))
    with pytest.raises(ValueError, match="Defender CSV row 3 has fewer fields"):
        load_defender_csv(path)


@pytest.mark.parametrize(
    ("row", "error"),
    [
        (b"second,,Delivered,Inbox/Folder,,,", "more fields"),
        (b",,Delivered,Inbox/Folder,,", "no message identifier"),
    ],
)
def test_invalid_complete_or_overlong_row(tmp_path, row, error):
    path = _export(tmp_path, _HEADER + b"\n" + row)
    with pytest.raises(ValueError, match=f"Defender CSV row 2 has {error}"):
        load_defender_csv(path)


@pytest.mark.parametrize(
    "subject",
    [
        pytest.param(b'"private', id="unterminated-at-eof"),
        pytest.param(b'"private"junk\r\n', id="text-after-closing-quote"),
        pytest.param(b'"private\nsecond,,Delivered,Inbox/Folder,,\n', id="swallowed-next-row"),
    ],
)
def test_malformed_quoting_in_ignored_field_is_not_silently_accepted(tmp_path, subject):
    path = _export(tmp_path, _HEADER + b"\n" + _BENIGN + subject)
    with pytest.raises(ValueError, match="Defender CSV is malformed") as exc:
        load_defender_csv(path)
    assert "private" not in str(exc.value)


def test_invalid_utf8_after_bom_is_rejected(tmp_path):
    path = _export(tmp_path, BOM_UTF8 + _HEADER + b"\n" + _BENIGN + b"\xff")
    with pytest.raises(ValueError, match="Defender CSV must be UTF-8"):
        load_defender_csv(path)


def test_malformed_header_quoting_is_rejected(tmp_path):
    path = _export(tmp_path, _REQUIRED + b',UserLevelAction,"Subject"junk\n' + _BENIGN)
    with pytest.raises(ValueError, match="Defender CSV is malformed"):
        load_defender_csv(path)


def test_field_limit_is_inclusive_and_restored_on_success_and_error(tmp_path):
    previous = csv.field_size_limit()
    payload = _HEADER + b"\n" + _BENIGN + b"x" * MAX_CSV_FIELD_BYTES
    parsed = load_defender_csv(_export(tmp_path, payload))
    assert len(parsed.events) == 1
    assert csv.field_size_limit() == previous

    with pytest.raises(ValueError, match="Defender CSV is malformed: field larger"):
        load_defender_csv(_export(tmp_path, payload + b"x"))
    assert csv.field_size_limit() == previous
