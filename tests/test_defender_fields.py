"""Synthetic event rows: original fields are a proxy, not a contact-time verdict."""

import pytest

from lurescope.defender_fields import classify

_CLEAR = {
    "ThreatTypes": "None",
    "OriginalThreatTypes": "None",
    "DeliveryAction": "Delivered",
    "DeliveryLocation": "Inbox",
}
_LATEST = {"LatestDeliveryAction": "Blocked", "LatestDeliveryLocation": "Quarantine"}


@pytest.mark.parametrize(
    ("current", "original", "v1", "bucket"),
    [
        ("Phish", "None", True, "v1_only"),
        (" uNkNoWn ", "Phish", False, "original_only"),
        (" No  Threats\tFound ", "Unlisted category", False, "original_only"),
        ("Malware", "Spam", True, "both"),
        ("", "None", False, "neither"),
        ("Unlisted category", "Unknown", True, "unknown"),
    ],
)
def test_current_and_original_threats_are_independent(current, original, v1, bucket):
    row = _CLEAR | {"ThreatTypes": current, "OriginalThreatTypes": original}
    assert classify(row, True) == (v1, False, False, bucket)


def test_original_threat_alone_overrides_incomplete_delivery_evidence_but_never_drives_v1():
    row = {
        "ThreatTypes": "",
        "OriginalThreatTypes": "Phish",
        "DeliveryAction": "",
        "DeliveryLocation": "",
    }
    assert classify(row, True) == (False, False, False, "original_only")
    assert classify(row | _LATEST, True) == (True, True, False, "both")


def test_lookalike_signals_in_other_fields_do_not_count():
    row = _CLEAR | {
        "LatestDeliveryAction": "Quarantine",
        "LatestDeliveryLocation": "Blocked",
        "UserLevelAction": "Junked",
        "Subject": "Phish",
    }
    assert classify(row, True) == (False, False, False, "neither")


@pytest.mark.parametrize("threat", [" nOnE ", " No\tThreats  FOUND "])
@pytest.mark.parametrize("location", [" INBOX ", "Inbox/Folder", "On-Premises/External"])
def test_explicit_original_clear_is_independent_of_latest_fields(threat, location):
    row = _CLEAR | {
        "OriginalThreatTypes": threat,
        "DeliveryAction": " deLIVered ",
        "DeliveryLocation": location,
    }
    assert classify(row, True) == (False, False, False, "neither")
    assert classify(row | _LATEST, True) == (True, True, False, "v1_only")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("OriginalThreatTypes", ""),
        ("OriginalThreatTypes", " \t "),
        ("OriginalThreatTypes", " UnKnown "),
        ("DeliveryAction", ""),
        ("DeliveryAction", "Allowed"),
        ("DeliveryLocation", ""),
        ("DeliveryLocation", "External"),
        ("DeliveryLocation", "Junk Mail"),
    ],
)
def test_inconclusive_original_fields_stay_unknown_regardless_of_v1(field, value):
    row = _CLEAR | {
        field: value,
        "LatestDeliveryAction": "Delivered",
        "LatestDeliveryLocation": "Inbox",
    }
    assert classify(row, True) == (False, False, False, "unknown")
    assert classify(row | _LATEST, True) == (True, True, False, "unknown")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("DeliveryAction", " bLoCkEd "),
        ("DeliveryAction", "Junked"),
        ("DeliveryAction", "Replaced"),
        ("DeliveryLocation", "Deleted  Items"),
        ("DeliveryLocation", "Dropped"),
        ("DeliveryLocation", "Failed"),
        ("DeliveryLocation", " JuNk\tFolder "),
        ("DeliveryLocation", "Quarantine"),
    ],
)
def test_each_v1_intervention_in_delivery_vs_latest_columns(field, value):
    # Any positive original field is sufficient even if the others are blank.
    row = {
        "ThreatTypes": "",
        "OriginalThreatTypes": "",
        "DeliveryAction": "",
        "DeliveryLocation": "",
    }
    row[field] = value
    assert classify(row, True) == (True, False, False, "both")
    assert classify(row | _LATEST, True) == (True, False, False, "both")
    assert classify(_CLEAR | {"Latest" + field: value}, True) == (True, True, False, "v1_only")


@pytest.mark.parametrize(
    "signal",
    [
        {"ThreatTypes": "Phish"},
        {"UserLevelAction": "Blocked Sender"},
        {"UserLevelAction": "Delete"},
        {"UserLevelAction": "Deleted"},
        {"UserLevelAction": "Move to Junk"},
        {"UserLevelAction": " mOvEd  to\tJunk "},
    ],
)
def test_dropping_both_latest_fields_keeps_threats_and_user_actions(signal):
    row = _CLEAR | signal
    assert classify(row, True) == (True, False, False, "v1_only")
    assert classify(row | _LATEST, True) == (True, False, False, "v1_only")


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"DeliveryLocation": " jUnK "}, (False, False, True, "original_only")),
        ({"LatestDeliveryLocation": " JUNK "}, (False, False, True, "neither")),
        (
            {"DeliveryLocation": "Junk", "LatestDeliveryLocation": "Junk"},
            (False, False, True, "original_only"),
        ),
        (
            {"DeliveryLocation": "Junk", "LatestDeliveryAction": "Blocked"},
            (True, True, False, "both"),
        ),
        ({"DeliveryLocation": "Junk", "ThreatTypes": "Spam"}, (True, False, False, "both")),
        (
            {"LatestDeliveryLocation": "Junk", "UserLevelAction": "Delete"},
            (True, False, False, "v1_only"),
        ),
        (
            {"DeliveryAction": "Junk", "LatestDeliveryLocation": "Junked"},
            (False, False, False, "unknown"),
        ),
    ],
)
def test_bare_junk_only_adds_v1_negative_location_hits(changes, expected):
    assert classify(_CLEAR | changes, True) == expected


@pytest.mark.parametrize(
    ("missing", "changes", "expected"),
    [
        ("OriginalThreatTypes", {}, (False, False, False, "unknown")),
        ("OriginalThreatTypes", {"DeliveryAction": "Blocked"}, (True, False, False, "unknown")),
        (
            "DeliveryAction",
            {"OriginalThreatTypes": "Phish", "LatestDeliveryAction": "Delivered"},
            (False, False, False, "unknown"),
        ),
        ("DeliveryLocation", {"LatestDeliveryLocation": "Junk"}, (False, False, True, "unknown")),
        ("DeliveryLocation", _LATEST, (True, True, False, "unknown")),
    ],
)
def test_missing_original_headers_only_disable_the_proxy(missing, changes, expected):
    row = _CLEAR | changes
    del row[missing]
    assert classify(row, False) == expected
