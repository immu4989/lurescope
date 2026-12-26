"""Synthetic round trips through the shared Defender CSV scanner."""

import csv
import io
from unittest.mock import Mock, call, patch

import pytest

from lurescope.defender_csv import scan

_HEADER = ("NetworkMessageId", "ThreatTypes", "DeliveryAction", "DeliveryLocation", "Subject")
_EVENT = ("  MÉSSAGE  ", "", "Delivered", "Inbox")


def _export(*rows):
    output = io.StringIO(newline="")
    writer = csv.writer(output, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writerows((_HEADER, *rows))
    return output.getvalue().encode("utf-8-sig")


@pytest.mark.parametrize("split", ["🌍", "\r\n", '"'], ids=["utf8", "crlf", "doubled-quote"])
def test_quoted_records_across_read_boundaries(split):
    # Count encoded bytes, including the BOM and opening quote. Put the first
    # byte of the sequence at the end of a typical 8 KiB TextIOWrapper read.
    prefix = _export((*_EVENT, "")).removesuffix(b'"\r\n')
    subject = "x" * (8191 - len(prefix)) + split + 'a,"b"\rc\nd\r\ne'
    first = (*_EVENT, subject)
    last = ("NEXT", "", "Delivered", "Inbox", "終")
    raw = _export(first, last).removesuffix(b"\r\n")
    visit = Mock()

    assert scan(raw, visit, max_rows=2) == (True, False)
    assert visit.call_args_list == [
        call(2, dict(zip(_HEADER, first, strict=True)), ("network:méssage",)),
        call(3, dict(zip(_HEADER, last, strict=True)), ("network:next",)),
    ]


def test_invalid_utf8_in_late_record():
    raw = _export((*_EVENT, "x" * 20000), (*_EVENT, "bad-byte"))
    with pytest.raises(ValueError, match="^Defender CSV must be UTF-8$"):
        scan(raw.replace(b"bad-byte", b"\xff"), Mock())


def test_scan_does_not_buffer_decoded_export_in_stringio():
    raw = _export((*_EVENT, "synthetic"))
    with patch("io.StringIO", wraps=io.StringIO) as string_io:
        scan(raw, Mock())
    string_io.assert_not_called()
