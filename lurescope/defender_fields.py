"""Row-level comparisons for the offline Defender preflight."""

from .defender_csv import (
    _ACTION_INTERVENTIONS,
    _EMPTY_THREATS,
    _LOCATION_INTERVENTIONS,
    _event_signals,
    _normalized,
)


def classify(row: dict[str, str], original_fields_present: bool) -> tuple[bool, bool, bool, str]:
    """Compare v1 attention with an original-fields proxy for one event row."""
    v1 = bool(_event_signals(row))
    latest_dependent = v1 and not _event_signals(
        {
            key: value
            for key, value in row.items()
            if key not in {"LatestDeliveryAction", "LatestDeliveryLocation"}
        }
    )
    location = _normalized(row.get("DeliveryLocation"))
    junk_extra = not v1 and (
        location == "junk" or _normalized(row.get("LatestDeliveryLocation")) == "junk"
    )
    if not original_fields_present:
        return v1, latest_dependent, junk_extra, "unknown"

    threats = _normalized(row.get("OriginalThreatTypes"))
    action = _normalized(row.get("DeliveryAction"))
    if (
        threats not in _EMPTY_THREATS
        or action in _ACTION_INTERVENTIONS
        or location in _LOCATION_INTERVENTIONS
        or location == "junk"
    ):
        bucket = "both" if v1 else "original_only"
    elif (
        threats in {"none", "no threats found"}
        and action == "delivered"
        and location in {"inbox", "inbox/folder", "on-premises/external"}
    ):
        bucket = "v1_only" if v1 else "neither"
    else:
        bucket = "unknown"
    return v1, latest_dependent, junk_extra, bucket
