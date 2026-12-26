"""Inspect event-row signal sensitivity offline before any mailbox pairing."""

from __future__ import annotations

import hashlib
from pathlib import Path

from .defender_csv import MAX_CSV_BYTES, scan
from .defender_fields import classify
from .local_io import read_regular_file

_ORIGINAL = {"OriginalThreatTypes", "DeliveryAction", "DeliveryLocation"}


def inspect_csv(path: Path) -> dict:
    """Count event rows, not unique messages. No identifiers in the result."""
    raw = read_regular_file(Path(path), maximum=MAX_CSV_BYTES, label="Defender CSV")
    comparison = dict.fromkeys(("both", "original_only", "v1_only", "neither", "unknown"), 0)
    rows = attention = latest = junk = 0
    original = False

    def count(_number, row, _identifiers):
        nonlocal rows, attention, latest, junk, original
        if not rows:
            original = _ORIGINAL <= row.keys()
        native, depends, extra, bucket = classify(row, original)
        comparison[bucket] += 1
        rows += 1
        attention += native
        latest += depends
        junk += extra

    scan(raw, count)
    return {
        "schema": "lurescope-defender-preflight-v1",
        "unit": "event_rows_not_messages",
        "source_csv_sha256": hashlib.sha256(raw).hexdigest(),
        "rows": rows,
        "attention_v1": attention,
        "latest_dependent": latest,
        "junk_extra": junk,
        "original_fields_present": original,
        "original_comparison": comparison,
    }
