"""Exercise exact-buffer and reread guarantees on locally generated evidence."""

import pytest
from test_defender import _fixture

from lurescope import defender


@pytest.mark.parametrize("changed", [
    "shadow-run.json", "summary.json", "manifest.jsonl",
    "defender-import.json", "defender-cases.jsonl", "analyst-labels.jsonl",
])
def test_observed_drift_invalidates_matched_report(tmp_path, monkeypatch, changed):
    export, messages = _fixture(tmp_path)
    bundle = tmp_path / "pilot"
    defender.import_defender_shadow(export, [messages], bundle)
    original = defender.read_regular_file
    reads = 0

    def read(path, **kwargs):
        nonlocal reads
        raw = original(path, **kwargs)
        if path.name == changed:
            reads += 1
            if reads == 2:
                return raw + b" "
        return raw

    monkeypatch.setattr(defender, "read_regular_file", read)
    with pytest.raises(ValueError, match="changed during processing"):
        defender.build_defender_report(bundle)
    assert reads == 2


def test_field_limit_counts_utf8_bytes_not_just_characters(tmp_path, monkeypatch):
    export = tmp_path / "events.csv"
    monkeypatch.setattr(defender, "MAX_CSV_FIELD_BYTES", 32)
    headers = "NetworkMessageId,ThreatTypes,DeliveryAction,DeliveryLocation,Note\n"
    for length in (16, 17):
        export.write_text(headers + "test,,Delivered,Inbox," + "é" * length, encoding="utf-8")
        if length == 16:
            assert len(defender.load_defender_csv(export).events) == 1
        else:
            with pytest.raises(ValueError, match="field byte limit"):
                defender.load_defender_csv(export)
