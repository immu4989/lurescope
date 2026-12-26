"""Local full-cohort comparison for pinned Defender and Shadow Inbox evidence."""

from pathlib import Path

from .audit_io import _pin
from .defender import _capture
from .defender_ranges import project


def build_impact(bundle: Path, *, expected_import_sha256: str,
                 expected_labels_sha256: str) -> dict:
    """Bound changes across unique messages, not export rows or only matched labels."""
    _pin(expected_import_sha256)
    _pin(expected_labels_sha256)
    evidence = _capture(Path(bundle), private=True)
    if (evidence.bindings["defender_import_sha256"] != expected_import_sha256
            or evidence.bindings["labels_sha256"] != expected_labels_sha256):
        raise ValueError("Defender evidence does not match the retained pins")

    rows = []
    for case in evidence.cases:
        key = case["case_id"]
        entry = evidence.entries[key]
        candidate = None
        if entry["status"] == "processed":
            candidate = entry["risk_tier"] in {"review", "high"}
        label = evidence.labels.get(key, {}).get("label")
        fraud = {"benign": False, "fraud": True, "uncertain": None, None: None}[label]
        rows.append((case["native_attention"], candidate, fraud))
    result = project(rows)
    evidence.recheck()
    return result
