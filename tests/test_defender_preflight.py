"""Read-only preflight of synthetic, untrusted EmailEvents CSV files."""

import csv
import hashlib
import io
import json
from codecs import BOM_UTF8

import pytest

from lurescope.defender import load_defender_csv
from lurescope.defender_csv import MAX_CSV_FIELD_BYTES
from lurescope.defender_preflight import inspect_csv

_CLEAR = {
    "NetworkMessageId": "private-network-id",
    "InternetMessageId": "<private-message@example.invalid>",
    "RecipientEmailAddress": "private-recipient@example.invalid",
    "Subject": 'private, "résumé"\r\ncontinued',
    "ThreatTypes": "",
    "OriginalThreatTypes": "None",
    "DeliveryAction": "Delivered",
    "DeliveryLocation": "Inbox/Folder",
    "LatestDeliveryAction": "",
    "LatestDeliveryLocation": "",
    "UserLevelAction": "",
}


def _csv(*events, omit=()):
    stream = io.StringIO(newline="")
    headers = [key for key in _CLEAR if key not in omit]
    writer = csv.DictWriter(stream, headers)
    writer.writeheader()
    for event in events:
        row = _CLEAR | event
        writer.writerow({key: row[key] for key in headers})
    return stream.getvalue().encode("utf-8-sig")


def test_mixed_events_count_rows_not_identifiers_and_only_return_aggregates(tmp_path):
    # All rows have the same two IDs. Even byte-identical rows count separately.
    payload = _csv(
        {"DeliveryAction": "Blocked", "LatestDeliveryLocation": "Junk"},  # both
        {"OriginalThreatTypes": "private-original"},  # original only
        {"DeliveryLocation": " JuNk ", "LatestDeliveryLocation": "JUNK"},
        {"LatestDeliveryAction": "Replaced"},  # v1 only
        {"LatestDeliveryLocation": " Junk   Folder "},
        {"LatestDeliveryAction": "Blocked", "LatestDeliveryLocation": "Quarantine"},
        {"LatestDeliveryLocation": "Failed", "UserLevelAction": "Delete"},
        {"LatestDeliveryLocation": " Junk "},  # neither
        {},
        {},
        {"OriginalThreatTypes": ""},  # unknown, with and without v1 attention
        {
            "OriginalThreatTypes": "Unknown",
            "ThreatTypes": "private-current",
            "LatestDeliveryAction": "Junked",
        },
    )
    path = tmp_path / "private-export.csv"
    path.write_bytes(payload)

    report = inspect_csv(path)

    expected = {
        "schema": "lurescope-defender-preflight-v1",
        "unit": "event_rows_not_messages",
        "source_csv_sha256": hashlib.sha256(payload).hexdigest(),
        "rows": 12,
        "attention_v1": 6,
        "latest_dependent": 3,
        "junk_extra": 2,
        "original_fields_present": True,
        "original_comparison": {
            "both": 1, "original_only": 2, "v1_only": 4, "neither": 3, "unknown": 2,
        },
    }
    # JSON comparison distinguishes booleans from integer counts.
    encoded = json.dumps(report, sort_keys=True)
    assert "private" not in encoded
    assert encoded == json.dumps(expected, sort_keys=True)
    imported = load_defender_csv(path)
    assert report["source_csv_sha256"] == imported.source_sha256
    assert report["rows"] == len(imported.events)
    assert report["attention_v1"] == sum(bool(event.signals) for event in imported.events)


@pytest.mark.parametrize(
    "omit",
    [
        ("OriginalThreatTypes",),
        ("DeliveryAction",),
        ("DeliveryLocation",),
        ("OriginalThreatTypes", "DeliveryAction", "DeliveryLocation"),
    ],
    ids=["no-original-threats", "no-original-action", "no-original-location", "latest-only"],
)
def test_missing_original_headers_make_every_comparison_unknown(tmp_path, omit):
    path = tmp_path / "events.csv"
    payload = _csv(
        {
            "ThreatTypes": "Phish",
            "OriginalThreatTypes": "Phish",
            "DeliveryAction": "Blocked",
            "DeliveryLocation": "Failed",
        },
        {"LatestDeliveryAction": "Junked"},
        {"LatestDeliveryLocation": "Junk"},
        omit=omit,
    )
    path.write_bytes(payload)

    report = inspect_csv(path)

    assert report["original_fields_present"] is False
    assert report["original_comparison"] == {
        "both": 0, "original_only": 0, "v1_only": 0, "neither": 0, "unknown": 3,
    }
    assert report["rows"] == 3
    assert report["attention_v1"] == 2
    assert report["latest_dependent"] == 1
    assert report["junk_extra"] == 1


def test_byte_binding_changes_even_when_parsed_events_do_not(tmp_path):
    path = tmp_path / "events.csv"
    raw = _csv(
        {"OriginalThreatTypes": "", "DeliveryAction": "", "DeliveryLocation": ""},
        omit=("NetworkMessageId", "LatestDeliveryAction", "LatestDeliveryLocation"),
    )
    reports = []
    for payload in (raw, raw.removeprefix(BOM_UTF8), raw.replace(b"\r\n", b"\n")):
        path.write_bytes(payload)
        report = inspect_csv(path)
        assert report.pop("source_csv_sha256") == hashlib.sha256(payload).hexdigest()
        reports.append(report)
    assert reports[0] == reports[1] == reports[2]
    assert reports[0]["original_fields_present"] is True
    assert reports[0]["original_comparison"]["unknown"] == 1


_HEADER = b"NetworkMessageId,ThreatTypes,DeliveryAction,DeliveryLocation,Subject\n"
_VALID = _HEADER + b"private-id,,Delivered,Inbox,private-subject\n"


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param(b"", id="empty"),
        pytest.param(_HEADER, id="no-events"),
        pytest.param(_csv({}, omit=("NetworkMessageId", "InternetMessageId")), id="no-id-column"),
        pytest.param(_csv({}, omit=("ThreatTypes",)), id="original-threats-do-not-suffice"),
        pytest.param(_csv({}, omit=("DeliveryAction", "LatestDeliveryAction")), id="no-action"),
        pytest.param(
            _csv({}, omit=("DeliveryLocation", "LatestDeliveryLocation")), id="no-location"
        ),
        pytest.param(_VALID.replace(b"Subject", b"ThreatTypes"), id="duplicate-header"),
        pytest.param(_VALID.replace(b"Subject", b" "), id="empty-header"),
        pytest.param(_VALID + b"  ,,Delivered,Inbox,private", id="blank-id"),
        pytest.param(_VALID + b"private,,Delivered,Inbox", id="truncated-ignored-cell"),
        pytest.param(_VALID + b"private,,Delivered,Inbox,,extra", id="extra-cell"),
        pytest.param(_VALID + b'private,,Delivered,Inbox,raw"quote', id="unquoted-quote"),
        pytest.param(_VALID + b'private,,Delivered,Inbox,"open', id="unclosed-quote"),
        pytest.param(_VALID + b"private,,Delivered,Inbox,\xff", id="invalid-utf8"),
        pytest.param(
            _VALID + b"private,,Delivered,Inbox," + "é".encode() * (MAX_CSV_FIELD_BYTES // 2 + 1),
            id="oversized-utf8-bytes-not-characters",
        ),
    ],
)
def test_rejects_entire_malformed_export_like_import(tmp_path, payload):
    path = tmp_path / "private-export.csv"
    path.write_bytes(payload)
    previous = csv.field_size_limit()
    for parse in (inspect_csv, load_defender_csv):
        with pytest.raises(ValueError) as error:
            parse(path)
        assert "private" not in str(error.value)
        assert csv.field_size_limit() == previous


def test_rejects_missing_directory_and_symlink_inputs(tmp_path):
    path = tmp_path / "events.csv"
    with pytest.raises((OSError, ValueError)):
        inspect_csv(path)
    with pytest.raises(ValueError):
        inspect_csv(tmp_path)
    path.write_bytes(_VALID)
    link = tmp_path / "alias.csv"
    link.symlink_to(path)
    with pytest.raises(ValueError):
        inspect_csv(link)


@pytest.mark.parametrize("malformed", [False, True])
def test_silent_read_only_on_success_or_failure(tmp_path, monkeypatch, capfd, malformed):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "private-export.csv"
    payload = _VALID + (b"private-truncated" if malformed else b"")
    path.write_bytes(payload)
    before = path.stat()
    previous = csv.field_size_limit()

    if malformed:
        with pytest.raises(ValueError):
            inspect_csv(path)
    else:
        assert inspect_csv(path)["rows"] == 1

    assert capfd.readouterr() == ("", "")
    assert csv.field_size_limit() == previous
    assert list(tmp_path.iterdir()) == [path]
    assert path.read_bytes() == payload
    after = path.stat()
    assert (after.st_ino, after.st_mode, after.st_mtime_ns) == (
        before.st_ino, before.st_mode, before.st_mtime_ns,
    )
