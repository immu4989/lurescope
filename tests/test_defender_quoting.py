"""Quote boundaries in synthetic Defender EmailEvents exports."""

import csv

import pytest

from lurescope.defender import load_defender_csv

_COLUMNS = ("NetworkMessageId", "ThreatTypes", "DeliveryAction", "DeliveryLocation")


@pytest.mark.parametrize(
    ("extra_header", "row"),
    [
        pytest.param('private"column', "id,,Delivered,Inbox,ok", id="header"),
        pytest.param("Subject", 'private"id,,Delivered,Inbox,ok', id="identifier"),
        pytest.param("Subject", 'id,,Blo"cked,Inbox,private', id="delivery-action"),
        pytest.param("Subject", 'id,,Delivered,Inbox,private"note', id="ignored-field"),
        pytest.param("Subject", 'id,,Delivered,Inbox,private""note', id="unquoted-pair"),
        pytest.param("Subject", 'id,,Delivered,Inbox,private"', id="quote-at-eof"),
    ],
)
def test_rejects_quotes_inside_unquoted_fields(tmp_path, extra_header, row):
    # Even strict csv.reader treats these quotes as literal data.
    path = tmp_path / "EmailEvents.csv"
    header = ",".join((*_COLUMNS, extra_header))
    path.write_bytes(f"{header}\r\n{row}".encode("utf-8"))

    with pytest.raises(ValueError, match="Defender CSV is malformed") as exc:
        load_defender_csv(path)
    assert "private" not in str(exc.value)


@pytest.mark.parametrize("quoting", [csv.QUOTE_MINIMAL, csv.QUOTE_ALL], ids=["minimal", "all"])
def test_writer_quoted_identifiers_round_trip(tmp_path, quoting):
    cells = ("", "plain", '"', 'a"b', 'a""b', "a,b", "a\nb", "a\r\nb", 'café, "雪"')
    path = tmp_path / "EmailEvents.csv"
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, quoting=quoting)
        writer.writerow((*_COLUMNS, 'Note "A"', "InternetMessageId"))
        for index, cell in enumerate(cells):
            writer.writerow((cell, "", "Blocked", "Inbox", cell, f"fallback-{index}"))

    events = load_defender_csv(path).events

    for index, (cell, event) in enumerate(zip(cells, events, strict=True)):
        network = (f"network:{cell}",) if cell else ()
        assert event.identifiers == (*network, f"internet:fallback-{index}")
        assert event.signals == ("delivery_action_intervened",)
